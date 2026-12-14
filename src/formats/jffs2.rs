use crate::extractors::{self, Chroot, ExtractionResult};
use crate::signatures::{CONFIDENCE_HIGH, SignatureError, SignatureResult};
use crate::structures::{Endianness, StructureError, dyn_endian};
use crc32fast::Hasher;
use jeffers::fs::EntryKind;
use jeffers::fs::inode::InodeView;
use log::{error, warn};
use memchr::memmem;
use std::path::{Path, PathBuf};
use zerocopy::{FromBytes, Immutable, KnownLayout, Unaligned};

/// Human readable description
pub const DESCRIPTION: &str = "JFFS2 filesystem";

/// JFFS2 magic bytes
pub fn jffs2_magic() -> Vec<Vec<u8>> {
    /*
     * Big and little endian patterns to search for.
     * These assume that the first JFFS2 node will be a directory, inode, or clean marker type.
     * Longer signatures are less prone to false positive matches.
     */
    vec![
        b"\x19\x85\xe0\x01".to_vec(),
        b"\x19\x85\xe0\x02".to_vec(),
        b"\x19\x85\x20\x03".to_vec(),
        b"\x85\x19\x01\xe0".to_vec(),
        b"\x85\x19\x02\xe0".to_vec(),
        b"\x85\x19\x03\x20".to_vec(),
    ]
}

/// Parse and validate a JFFS2 image
pub fn jffs2_parser(file_data: &[u8], offset: usize) -> Result<SignatureResult, SignatureError> {
    // Useful constants
    const MAX_PAGE_SIZE: usize = 0x20000;
    const MIN_VALID_NODE_COUNT: usize = 2;
    const JFFS2_BIG_ENDIAN_MAGIC: &[u8; 2] = b"\x19\x85";
    const JFFS2_LITTLE_ENDIAN_MAGIC: &[u8; 2] = b"\x85\x19";

    let mut result = SignatureResult {
        size: 0,
        offset,
        description: DESCRIPTION.to_string(),
        confidence: CONFIDENCE_HIGH,
        ..Default::default()
    };

    // Parse this first JFFS2 node header to ensure correctness
    if let Ok(first_node_header) = parse_jffs2_node_header(&file_data[offset..]) {
        // The known end of JFFS2 data in the raw file data. This will be updated as we find more nodes.
        let mut jffs2_eof: usize = offset + roundup(first_node_header.size);

        // Make sure that jffs2_eof is sane
        if jffs2_eof < file_data.len() {
            // Start searching for subsequent JFFS2 nodes at the end of this node's data
            let grep_offset: usize = jffs2_eof;

            // Keep a count of how many valid nodes were found
            let mut node_count: usize = 1;

            // Determine which node magic bytes to search for based on the first node's endianness
            let node_magic = match first_node_header.endianness {
                Endianness::Big => JFFS2_BIG_ENDIAN_MAGIC,
                Endianness::Little => JFFS2_LITTLE_ENDIAN_MAGIC,
            };

            // Find all matching JFFS2 node magic bytes
            for magic_start in memmem::find_iter(&file_data[grep_offset..], node_magic) {
                // Calculate the start and end of the node header inside the file data
                let header_start: usize = grep_offset + magic_start;
                let header_end: usize = header_start + JFFS2_NODE_STRUCT_SIZE;

                // This is a false positive that is inside the node data of a previously validated node
                if header_start < jffs2_eof {
                    continue;
                }

                // If we haven't found a valid header within MAX_PAGE_SIZE bytes, quit
                if (header_start - jffs2_eof) > MAX_PAGE_SIZE {
                    break;
                }

                // Get the node header's raw bytes
                match file_data.get(header_start..header_end) {
                    None => {
                        break;
                    }
                    Some(node_header_data) => {
                        // Parse this node's header
                        if let Ok(this_node_header) = parse_jffs2_node_header(node_header_data) {
                            node_count += 1;
                            // Clamp to the file so an inflated node size cannot push
                            // the reported end past EOF and mask following nodes.
                            jffs2_eof = header_start
                                .saturating_add(roundup(this_node_header.size))
                                .min(file_data.len());
                        }
                    }
                }
            }

            // Make sure we've processed at least a few JFFS2 nodes
            if node_count > MIN_VALID_NODE_COUNT {
                result.size = jffs2_eof - result.offset;
                result.description = format!(
                    "{}, {}, nodes: {}, total size: {} bytes",
                    result.description, first_node_header.endianness, node_count, result.size
                );
                return Ok(result);
            }
        }
    }

    Err(SignatureError)
}

/// JFFS2 nodes are padded to a 4 byte boundary
fn roundup(num: usize) -> usize {
    let base: f64 = 4.0;
    let number: f64 = num as f64;
    let div: f64 = number / base;
    (base * div.ceil()) as usize
}

/// JFFS2 node header size
pub const JFFS2_NODE_STRUCT_SIZE: usize = 12;

/// Structure for storing useful JFFS node info
#[derive(Debug, Clone)]
pub struct JFFS2Node {
    pub size: usize,
    pub endianness: Endianness,
}

#[derive(FromBytes, KnownLayout, Unaligned, Immutable)]
#[repr(C, packed)]
struct JFFS2NodeBytes {
    magic: dyn_endian::U16,
    node_type: dyn_endian::U16,
    size: dyn_endian::U32,
    crc: dyn_endian::U32,
}

/// Parse a JFFS2 node header
pub fn parse_jffs2_node_header(node_data: &[u8]) -> Result<JFFS2Node, StructureError> {
    // Expected JFFS2 node magic
    const MAGIC: u16 = 0x1985;
    const LITTLE_ENDIAN_MAGIC: dyn_endian::U16 = dyn_endian::U16::new(MAGIC, Endianness::Little);
    const BIG_ENDIAN_MAGIC: dyn_endian::U16 = dyn_endian::U16::new(MAGIC, Endianness::Big);

    // Number of header bytes over which the header CRC is calculated
    const JFFS2_HEADER_CRC_SIZE: usize = 8;

    // Parse the node header
    let (node_header, _) =
        JFFS2NodeBytes::ref_from_prefix(node_data).map_err(|_| StructureError)?;

    let endianness = match node_header.magic {
        LITTLE_ENDIAN_MAGIC => Endianness::Little,
        BIG_ENDIAN_MAGIC => Endianness::Big,
        _ => return Err(StructureError),
    };

    // Calculate the node header CRC
    let node_calculated_crc = jffs2_node_crc(&node_data[0..JFFS2_HEADER_CRC_SIZE]);

    // Validate the node header CRC
    if node_calculated_crc == node_header.crc.get(endianness) {
        return Ok(JFFS2Node {
            size: node_header.size.get(endianness) as usize,
            endianness,
        });
    }

    Err(StructureError)
}

/// CRC calculation for JFFS
fn jffs2_node_crc(file_data: &[u8]) -> u32 {
    let mut hasher = Hasher::new_with_initial(0xFFFFFFFF);
    hasher.update(file_data);
    hasher.finalize() ^ 0xFFFFFFFF
}

/// Describes the internal extractor for JFFS2 file systems
///
/// ```
/// use binwalk_ng::extractors::ExtractorType;
/// use binwalk_ng::formats::jffs2::jffs2_extractor;
///
/// match jffs2_extractor().utility {
///     ExtractorType::None => panic!("Invalid extractor type of None"),
///     ExtractorType::Internal(func) => println!("Internal extractor OK: {:?}", func),
///     ExtractorType::External(cmd) => panic!("Unexpected external extractor '{cmd}'"),
/// }
/// ```
pub fn jffs2_extractor() -> extractors::Extractor {
    extractors::Extractor {
        utility: extractors::ExtractorType::Internal(extract_jffs2),
        ..Default::default()
    }
}

/// Internal extractor: reconstructs a JFFS2 filesystem with the `jeffers` crate.
///
/// `jeffers` scans the image and resolves the dirent tree and inode data extents
/// (including decompression); the reconstructed entries are written through the
/// chroot-safe [`Chroot`] API, like the tar and QNX IFS extractors, so paths
/// cannot escape the output directory, symlinks stay contained within it, and
/// device nodes are recorded as placeholder files rather than real device nodes.
/// When `output_directory` is `None`, this performs a dry run (the image is
/// scanned and validated, but nothing is written to disk).
fn extract_jffs2(
    file_data: &[u8],
    offset: usize,
    output_directory: Option<&Path>,
) -> ExtractionResult {
    let mut result = ExtractionResult::default();

    // Bound the scan to the extent the signature parser validated. The
    // extractor API receives only the match offset, not the parser-reported
    // size, and scanning the unbounded remainder of the file could pick up
    // stray JFFS2 node magics belonging to data that follows this filesystem
    // (the previous external extractor was likewise handed a carved file of
    // exactly the parser-reported size).
    let parsed = match jffs2_parser(file_data, offset) {
        Ok(parsed) => parsed,
        Err(_) => {
            error!("JFFS2 extractor failed to re-parse image at offset {offset:#X}");
            return result;
        }
    };
    let Some(image) = file_data.get(offset..offset.saturating_add(parsed.size)) else {
        error!("JFFS2 extractor received invalid offset/size at offset {offset:#X}");
        return result;
    };

    let index = match jeffers::scan(image, jeffers::detect_endian(image)) {
        Ok(index) => index,
        Err(e) => {
            error!("Failed to scan JFFS2 image at offset {offset:#X}: {e}");
            return result;
        }
    };
    let tree = jeffers::fs::build_tree(&index);

    result.size = Some(image.len());

    if tree.entries.is_empty() {
        warn!("JFFS2 image at offset {offset:#X} contains no extractable entries");
        return result;
    }

    // Dry run: the image scanned and resolved to entries; write nothing.
    let Some(output_directory) = output_directory else {
        result.success = true;
        return result;
    };

    // Only the CRC policy and size limits in these options are consulted by
    // `read_inode_data`/`write_inode_to_file`; the lenient CRC policy and
    // default size limits match `jeffers`' own defaults (and Jefferson's
    // non-fatal data-CRC handling).
    let options = jeffers::ExtractOptions::default();
    let chroot = Chroot::new(output_directory);
    let mut extracted_something = false;
    // Directory modes/ownership are applied after all contents are in place,
    // so a restrictive directory mode cannot block writing its own contents.
    let mut deferred_dir_metadata: Vec<(PathBuf, u32, u32, u32)> = Vec::new();

    for entry in &tree.entries {
        let Some(path) = entry_path(&entry.path) else {
            warn!(
                "Skipping JFFS2 entry {}: path cannot be represented",
                jeffers::extract::format_path(&entry.path)
            );
            continue;
        };

        let extracted = extract_entry(
            &chroot,
            image,
            &index,
            entry,
            &path,
            &options,
            &mut deferred_dir_metadata,
        );

        if extracted {
            extracted_something = true;
        } else {
            warn!("Failed to extract JFFS2 entry {}", path.display());
        }
    }

    // Apply directory metadata deepest-first: `jeffers` lists parents before
    // children, so setting a restrictive mode (e.g. 000) on a parent first
    // would make the later metadata operations on its children fail.
    deferred_dir_metadata
        .sort_by_key(|(path, _, _, _)| std::cmp::Reverse(path.components().count()));
    for (path, mode, uid, gid) in &deferred_dir_metadata {
        chroot.set_ownership(path, *uid, *gid);
        chroot.set_mode(path, *mode);
    }

    // Individual entry failures are non-fatal, mirroring the old external
    // extractor (which accepted exit codes 0, 1, and 2): success requires at
    // least one entry to have been extracted.
    result.success = extracted_something;
    result
}

/// Extracts a single tree entry into the chroot; returns true on success.
///
/// Directory metadata is deferred by the caller (see the `Directory` arm);
/// ownership and mode are applied here for every other entry kind except
/// symlinks, which only receive ownership (a chmod would follow the link).
#[allow(clippy::too_many_arguments)]
fn extract_entry(
    chroot: &Chroot,
    image: &[u8],
    index: &jeffers::NodeIndex,
    entry: &jeffers::fs::Entry,
    path: &Path,
    options: &jeffers::ExtractOptions,
    deferred_dir_metadata: &mut Vec<(PathBuf, u32, u32, u32)>,
) -> bool {
    let Some(nodes) = index.inodes_for(entry.ino) else {
        warn!(
            "Skipping JFFS2 entry {}: missing inode {}",
            path.display(),
            entry.ino
        );
        return false;
    };
    let Some(view) = InodeView::new(nodes) else {
        return false;
    };
    let latest = view.latest;

    let extracted = match entry.kind {
        EntryKind::Directory => {
            let created = chroot.create_directory(path);
            if created {
                deferred_dir_metadata.push((
                    path.to_path_buf(),
                    latest.mode & 0o7777,
                    u32::from(latest.uid),
                    u32::from(latest.gid),
                ));
            }
            created
        }
        EntryKind::File => extract_regular_file(chroot, image, &view, path, options),
        EntryKind::Symlink => {
            ensure_parent(chroot, path) && extract_symlink(chroot, image, &view, path, options)
        }
        EntryKind::CharDevice | EntryKind::BlockDevice => {
            ensure_parent(chroot, path)
                && extract_device(chroot, image, index, &view, path, entry.kind, options)
        }
        EntryKind::Fifo => ensure_parent(chroot, path) && chroot.create_fifo(path),
        EntryKind::Socket => ensure_parent(chroot, path) && chroot.create_socket(path),
        EntryKind::Unknown => {
            warn!(
                "Skipping JFFS2 entry {}: unknown inode type (mode {:#o})",
                path.display(),
                latest.mode
            );
            false
        }
    };

    if extracted {
        // Ownership first: chown can clear setuid/setgid bits, so mode follows.
        chroot.set_ownership(path, u32::from(latest.uid), u32::from(latest.gid));
        if entry.kind != EntryKind::Directory && entry.kind != EntryKind::Symlink {
            chroot.set_mode(path, latest.mode & 0o7777);
        }
    }

    extracted
}

/// Extracts a regular file by streaming its reconstruction into the output
/// file, rather than buffering the full logical size in memory (sparse gaps
/// stay as holes on filesystems that support them, and `write_inode_to_file`
/// applies the same size limit via `check_size`). On failure the partial
/// file is removed, preserving the previous all-or-nothing outcome.
fn extract_regular_file(
    chroot: &Chroot,
    image: &[u8],
    view: &InodeView,
    path: &Path,
    options: &jeffers::ExtractOptions,
) -> bool {
    if !ensure_parent(chroot, path) {
        return false;
    }
    let Some(mut file) = chroot.create_file_writer(path) else {
        return false;
    };
    if jeffers::fs::write_inode_to_file(
        &mut file,
        image,
        view.nodes,
        u64::from(view.latest.isize),
        options,
    )
    .is_err()
    {
        drop(file);
        if !chroot.remove_file(path) {
            warn!("Failed to remove partial JFFS2 file {}", path.display());
        }
        return false;
    }
    true
}

/// Extracts a symlink entry. The link target must fit `jeffers`' own symlink
/// limit and must not contain a NUL byte.
fn extract_symlink(
    chroot: &Chroot,
    image: &[u8],
    view: &InodeView,
    path: &Path,
    options: &jeffers::ExtractOptions,
) -> bool {
    let size = view.special_payload_size(true);
    if size > jeffers::MAX_SYMLINK_TARGET {
        warn!(
            "Skipping symlink {}: target size {size} exceeds limit {}",
            path.display(),
            jeffers::MAX_SYMLINK_TARGET
        );
        return false;
    }

    let Ok(data) = jeffers::fs::read_inode_data(image, view.nodes, size, options) else {
        return false;
    };
    if data.contains(&0) {
        warn!(
            "Skipping symlink {}: target contains a NUL byte",
            path.display()
        );
        return false;
    }
    let Some(target) = path_from_bytes(&data) else {
        warn!(
            "Skipping symlink {}: target cannot be represented on this platform",
            path.display()
        );
        return false;
    };

    chroot.create_symlink(path, &target)
}

/// Extracts a device node entry as a placeholder file recording the device
/// type and major/minor numbers, following binwalk's convention for other
/// archive extractors (real device nodes are never created).
fn extract_device(
    chroot: &Chroot,
    image: &[u8],
    index: &jeffers::NodeIndex,
    view: &InodeView,
    path: &Path,
    kind: EntryKind,
    options: &jeffers::ExtractOptions,
) -> bool {
    let size = view.special_payload_size(false);
    if size > jeffers::MAX_DEVICE_PAYLOAD {
        warn!(
            "Skipping device {}: payload size {size} exceeds limit {}",
            path.display(),
            jeffers::MAX_DEVICE_PAYLOAD
        );
        return false;
    }

    let Ok(data) = jeffers::fs::read_inode_data(image, view.nodes, size, options) else {
        return false;
    };
    let Some(device) = jeffers::node::decode_device(&data, index.endian) else {
        warn!("Skipping device {}: invalid device payload", path.display());
        return false;
    };

    match kind {
        EntryKind::CharDevice => {
            chroot.create_character_device(path, device.major as usize, device.minor as usize)
        }
        EntryKind::BlockDevice => {
            chroot.create_block_device(path, device.major as usize, device.minor as usize)
        }
        _ => false,
    }
}

/// Joins an entry's path components into a relative path, or returns `None`
/// if any component cannot be represented safely on this platform.
fn entry_path(components: &[&[u8]]) -> Option<PathBuf> {
    let mut path = PathBuf::new();
    for component in components {
        path.push(component_path(component)?);
    }
    Some(path)
}

/// Converts a single path component, rejecting empty, `.` and `..` components
/// and components containing a path separator or NUL byte. On Unix the stored
/// bytes are kept verbatim; on non-Unix platforms non-UTF-8 components (and
/// backslash separators on Windows) are rejected.
fn component_path(component: &[u8]) -> Option<PathBuf> {
    if component.is_empty()
        || component == b"."
        || component == b".."
        || component.contains(&0)
        || component.contains(&b'/')
    {
        return None;
    }

    #[cfg(windows)]
    if component.contains(&b'\\') {
        return None;
    }

    path_from_bytes(component)
}

/// Convert stored path bytes to a [`PathBuf`].
///
/// On Unix, paths are byte strings, so the stored bytes are kept verbatim;
/// valid UTF-8 yields an identical path on every platform. On non-Unix
/// platforms, non-UTF-8 bytes are not representable; `None` lets callers skip
/// the entry instead of extracting a renamed one.
fn path_from_bytes(raw: &[u8]) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Some(PathBuf::from(std::ffi::OsStr::from_bytes(raw)))
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(raw).ok().map(PathBuf::from)
    }
}

fn ensure_parent(chroot: &Chroot, path: &Path) -> bool {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => chroot.create_directory(parent),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The shared test fixture: the samples repo's JFFS2 image (see that
    /// repo's generate_samples.py: an `fs/` tree with `readme.txt` holding
    /// the reference payload and a `docs/` directory, packaged with
    /// `mkfs.jffs2 --pad=0x20000`).
    const FIXTURE: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/testdata/samples/jffs2.image"
    ));

    #[test]
    fn dry_run_validates_fixture() {
        let result = extract_jffs2(FIXTURE, 0, None);
        assert!(result.success);
        // The reported size is the extent the signature parser validated.
        assert_eq!(result.size, Some(jffs2_parser(FIXTURE, 0).unwrap().size));
    }

    #[test]
    fn extraction_recovers_fixture_files() {
        let output_directory = tempfile::tempdir().unwrap();
        let result = extract_jffs2(FIXTURE, 0, Some(output_directory.path()));
        assert!(result.success);

        let reference = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/testdata/scripts/data/extraction_reference.txt"
        ));
        assert_eq!(
            std::fs::read(output_directory.path().join("readme.txt")).unwrap(),
            reference
        );
        assert_eq!(
            std::fs::read(output_directory.path().join("docs/install.txt")).unwrap(),
            b"installed documentation\n".repeat(20)
        );
    }

    #[test]
    fn extractor_rejects_non_jffs2_data() {
        assert!(!extract_jffs2(b"not a jffs2 image, just garbage padding", 0, None).success);
        assert!(!extract_jffs2(FIXTURE, FIXTURE.len(), None).success);
    }

    #[test]
    fn entry_path_rejects_unsafe_components() {
        assert!(entry_path(&[b"etc", b"passwd"]).is_some());
        assert!(entry_path(&[b"..", b"etc", b"passwd"]).is_none());
        assert!(entry_path(&[b"."]).is_none());
        assert!(entry_path(&[b""]).is_none());
        assert!(entry_path(&[b"a/b"]).is_none());
        assert!(entry_path(&[b"a\0b"]).is_none());
    }
}
