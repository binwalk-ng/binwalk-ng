use crate::common::epoch_to_string;
use crate::extractors::{Chroot, ExtractionResult, Extractor, ExtractorType};
use crate::signatures::{CONFIDENCE_HIGH, SignatureError, SignatureResult};
use crate::structures::StructureError;
use crc32c::crc32c_append;
use erofs_rs::EroFS;
use erofs_rs::backend::SliceImage;
use erofs_rs::types::DirentFileType;
use log::{debug, error, warn};
use std::path::Path;
use zerocopy::{FromBytes, Immutable, KnownLayout, LE, Unaligned};

/// Human readable description
pub const DESCRIPTION: &str = "EROFS filesystem";

/// EROFS magic bytes (little-endian 0xE0F5E1E2) at the start of the superblock
pub fn erofs_magic() -> Vec<Vec<u8>> {
    vec![b"\xE2\xE1\xF5\xE0".to_vec()]
}

/// Offset of the EROFS superblock from the start of the image
const SUPERBLOCK_OFFSET: usize = 1024;

/// Minimum superblock size in bytes
const SUPERBLOCK_SIZE: usize = 128;

/// Minimum supported block size bits (512 bytes)
const MIN_BLOCK_BITS: u8 = 9;

/// Maximum sane block size bits (64 KiB)
const MAX_BLOCK_BITS: u8 = 16;

/// feature_compat: superblock checksum is present
const EROFS_FEATURE_COMPAT_SB_CHKSUM: u32 = 0x0000_0001;

/// Parse and validate an EROFS image
pub fn erofs_parser(file_data: &[u8], offset: usize) -> Result<SignatureResult, SignatureError> {
    // Magic matches before SUPERBLOCK_OFFSET cannot be a valid superblock.
    if offset < SUPERBLOCK_OFFSET {
        return Err(SignatureError);
    }

    let mut result = SignatureResult {
        description: DESCRIPTION.to_string(),
        confidence: CONFIDENCE_HIGH,
        ..Default::default()
    };

    result.offset = offset - SUPERBLOCK_OFFSET;

    if let Some(erofs_data) = file_data.get(result.offset..)
        && let Ok(header) = parse_erofs_header(erofs_data)
    {
        let available_data = file_data.len() - result.offset;
        if let Some(image_size) = header.image_size {
            if image_size == 0 || image_size > available_data {
                return Err(SignatureError);
            }
            result.size = image_size;
        }

        let volume_name = if header.volume_name.is_empty() {
            String::new()
        } else {
            format!(", volume name: \"{}\"", header.volume_name)
        };

        let build_time = if header.build_time > 0 {
            format!(", build time: {}", epoch_to_string(header.build_time))
        } else {
            String::new()
        };

        let size_info = header
            .image_size
            .map_or_else(String::new, |size| format!(", total size: {} bytes", size));

        result.description = format!(
            "{}, {} block size, block count: {}, inode count: {}{}{}{}",
            result.description,
            header.block_size,
            header.block_count,
            header.inode_count,
            volume_name,
            build_time,
            size_info
        );

        return Ok(result);
    }

    Err(SignatureError)
}

/// Stores useful EROFS header information
#[derive(Debug, Default, Clone)]
pub struct EROFSHeader {
    pub block_size: usize,
    pub block_count: usize,
    /// Total image size in bytes, when known.
    pub image_size: Option<usize>,
    pub inode_count: u64,
    pub build_time: i64,
    pub volume_name: String,
}

#[derive(FromBytes, KnownLayout, Unaligned, Immutable)]
#[repr(C, packed)]
struct EROFSSuperBlock {
    magic: zerocopy::U32<LE>,
    checksum: zerocopy::U32<LE>,
    feature_compat: zerocopy::U32<LE>,
    blkszbits: u8,
    sb_extslots: u8,
    root_nid: zerocopy::U16<LE>,
    inos: zerocopy::U64<LE>,
    build_time: zerocopy::I64<LE>,
    build_time_nsec: zerocopy::U32<LE>,
    blocks: zerocopy::U32<LE>,
    meta_blkaddr: zerocopy::U32<LE>,
    xattr_blkaddr: zerocopy::U32<LE>,
    uuid: [u8; 16],
    volume_name: [u8; 16],
    feature_incompat: zerocopy::U32<LE>,
    compr_algs: zerocopy::U16<LE>,
    extra_devices: zerocopy::U16<LE>,
    devt_slotoff: zerocopy::U16<LE>,
    dirblkbits: u8,
    xattr_prefix_count: u8,
    xattr_prefix_start: zerocopy::U32<LE>,
    packed_nid: zerocopy::U64<LE>,
    xattr_filter_reserved: u8,
    reserved: [u8; 3],
    build_time_add: zerocopy::U32<LE>,
    root_nid_wide: zerocopy::U64<LE>,
    reserved2: zerocopy::U64<LE>,
}

// The on-disk superblock is 128 bytes; pin the struct to the layout the format
// specifies so reshuffling the fields cannot silently change it.
const _: () = assert!(
    std::mem::size_of::<EROFSSuperBlock>() == SUPERBLOCK_SIZE,
    "Superblock struct must match the on-disk EROFS superblock size"
);

/// Parse an EROFS superblock
pub fn parse_erofs_header(erofs_data: &[u8]) -> Result<EROFSHeader, StructureError> {
    const EXPECTED_MAGIC: u32 = 0xE0F5_E1E2;

    let sb_offset_end = SUPERBLOCK_OFFSET + SUPERBLOCK_SIZE;
    let sb_data = erofs_data
        .get(SUPERBLOCK_OFFSET..sb_offset_end)
        .ok_or(StructureError)?;

    let (sb, _) = EROFSSuperBlock::ref_from_prefix(sb_data).map_err(|_| StructureError)?;

    if sb.magic.get() != EXPECTED_MAGIC {
        return Err(StructureError);
    }

    if !(MIN_BLOCK_BITS..=MAX_BLOCK_BITS).contains(&sb.blkszbits) {
        return Err(StructureError);
    }

    let block_size = 1usize << sb.blkszbits;
    let block_count = sb.blocks.get() as usize;

    // `blocks` may be 0 in dynamically generated images; size is then unknown.
    let image_size = if block_count == 0 {
        None
    } else {
        let size = block_count.checked_mul(block_size).ok_or(StructureError)?;
        if size <= SUPERBLOCK_OFFSET + SUPERBLOCK_SIZE {
            return Err(StructureError);
        }
        Some(size)
    };

    // Verify the superblock checksum only when the feature bit is set.
    // EROFS stores a CRC32C over the superblock region through the end of the
    // first filesystem block (with the checksum field zeroed) as !crc32c(bytes).
    if sb.feature_compat.get() & EROFS_FEATURE_COMPAT_SB_CHKSUM != 0 {
        let checksum_len = if block_size > SUPERBLOCK_OFFSET {
            block_size - SUPERBLOCK_OFFSET
        } else {
            block_size
        };

        if let Some(size) = image_size
            && SUPERBLOCK_OFFSET + checksum_len > size
        {
            return Err(StructureError);
        }

        let checksum_data = erofs_data
            .get(SUPERBLOCK_OFFSET..SUPERBLOCK_OFFSET + checksum_len)
            .ok_or(StructureError)?;
        let mut checksum = crc32c_append(0, &checksum_data[..4]);
        checksum = crc32c_append(checksum, &[0, 0, 0, 0]);
        checksum = crc32c_append(checksum, &checksum_data[8..]);
        if !checksum != sb.checksum.get() {
            return Err(StructureError);
        }
    }

    let volume_name = parse_volume_name(&sb.volume_name);

    Ok(EROFSHeader {
        block_size,
        block_count,
        image_size,
        inode_count: sb.inos.get(),
        build_time: sb.build_time.get(),
        volume_name,
    })
}

/// Permission bits of an inode. `erofs-rs` returns `std::fs::Permissions`
/// (mode via `PermissionsExt` on Unix), unlike other formats' raw `u32` modes.
#[cfg(unix)]
fn inode_mode(inode: &erofs_rs::types::Inode) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    inode.permissions().mode()
}

#[cfg(not(unix))]
fn inode_mode(_inode: &erofs_rs::types::Inode) -> u32 {
    0
}

fn parse_volume_name(raw: &[u8; 16]) -> String {
    let name = crate::common::get_cstring(raw);
    if name.chars().all(|c| !c.is_control()) {
        name
    } else {
        String::new()
    }
}

/// Describes the internal extractor for EROFS images
///
/// ```
/// use binwalk_ng::extractors::ExtractorType;
/// use binwalk_ng::formats::erofs::erofs_extractor;
///
/// match erofs_extractor().utility {
///     ExtractorType::None => panic!("Invalid extractor type of None"),
///     ExtractorType::Internal(func) => println!("Internal extractor OK: {:?}", func),
///     ExtractorType::External(cmd) => panic!("Unexpected external extractor '{}'", cmd),
/// }
/// ```
pub fn erofs_extractor() -> Extractor {
    Extractor {
        utility: ExtractorType::Internal(extract_erofs),
        ..Default::default()
    }
}

/// Extract the contents of an EROFS image
pub fn extract_erofs(
    file_data: &[u8],
    offset: usize,
    output_directory: Option<&Path>,
) -> ExtractionResult {
    const OUT_DIR: &str = "erofs-root";

    let mut result = ExtractionResult::default();

    let Some(erofs_data) = file_data.get(offset..) else {
        return result;
    };

    let Ok(header) = parse_erofs_header(erofs_data) else {
        return result;
    };

    let Some(image_size) = header.image_size else {
        return result;
    };

    if image_size > erofs_data.len() {
        return result;
    }
    result.size = Some(image_size);

    let image = &erofs_data[..image_size];
    let fs = match EroFS::new(SliceImage::new(image)) {
        Ok(fs) => fs,
        Err(e) => {
            error!("Failed to open EROFS image: {e}");
            return result;
        }
    };

    // Dry run: parsing/opening was successful.
    let Some(output_directory) = output_directory else {
        result.success = true;
        return result;
    };

    let chroot = Chroot::new(output_directory);
    if !chroot.create_directory(OUT_DIR) {
        return result;
    }

    let walker = match fs.walk_dir("/") {
        Ok(w) => w,
        Err(e) => {
            error!("Failed to walk EROFS image: {e}");
            return result;
        }
    };

    let mut had_error = false;

    for entry in walker {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                warn!("Failed to read EROFS directory entry: {e}");
                had_error = true;
                continue;
            }
        };

        let dir_entry = &entry.dir_entry;
        let inode = entry.inode;

        let rel_path = dir_entry.path();
        let rel_str = rel_path.to_string_lossy();
        let rel_str = rel_str.trim_start_matches('/');
        if rel_str.is_empty() {
            continue;
        }

        if rel_str.split('/').any(|c| c == "..") {
            warn!("Skipping EROFS path with unsafe component: {rel_str}");
            had_error = true;
            continue;
        }
        let out_path = chroot.safe_path_join(OUT_DIR, rel_str);

        match dir_entry.file_type() {
            DirentFileType::Directory => {
                if !chroot.create_directory(out_path.as_path()) {
                    had_error = true;
                }
            }
            DirentFileType::RegularFile => {
                let mut file = match fs.open_inode_file(inode) {
                    Ok(f) => f,
                    Err(e) => {
                        warn!("Failed to open EROFS file {}: {e}", out_path.display());
                        had_error = true;
                        continue;
                    }
                };

                let mut writer = match chroot.create_file_writer(out_path.as_path()) {
                    Some(w) => w,
                    None => {
                        had_error = true;
                        continue;
                    }
                };

                if let Err(e) = std::io::copy(&mut file, &mut writer) {
                    warn!("Failed to extract EROFS file {}: {e}", out_path.display());
                    had_error = true;
                    continue;
                }

                let mode = inode_mode(&inode);
                if mode != 0 {
                    chroot.set_mode(out_path.as_path(), mode);
                }
            }
            DirentFileType::Symlink => {
                let target = match fs.read_link_inode(inode) {
                    Ok(t) => t,
                    Err(e) => {
                        warn!("Failed to read EROFS symlink {}: {e}", out_path.display());
                        had_error = true;
                        continue;
                    }
                };
                let target_str = target.to_string_lossy();
                if !chroot.create_symlink(out_path.as_path(), target_str.as_ref()) {
                    had_error = true;
                }
            }
            DirentFileType::Fifo => {
                if !chroot.create_fifo(out_path.as_path()) {
                    had_error = true;
                }
            }
            DirentFileType::CharacterDevice | DirentFileType::BlockDevice => {
                let Some((major, minor)) = inode.device() else {
                    warn!(
                        "EROFS device node missing device ids: {}",
                        out_path.display()
                    );
                    had_error = true;
                    continue;
                };

                let created = if dir_entry.file_type() == DirentFileType::CharacterDevice {
                    chroot.create_character_device(
                        out_path.as_path(),
                        major as usize,
                        minor as usize,
                    )
                } else {
                    chroot.create_block_device(out_path.as_path(), major as usize, minor as usize)
                };

                if !created {
                    had_error = true;
                }
            }
            DirentFileType::Socket => {
                if !chroot.create_socket(out_path.as_path()) {
                    had_error = true;
                }
            }
            DirentFileType::Unknown => {
                debug!("Skipping unknown EROFS entry: {}", out_path.display());
            }
        }
    }

    result.success = !had_error;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The shared test fixture: the samples repo's EROFS image
    /// `erofs.image` (see that repo's generate_samples.py: `mkfs.erofs`
    /// with a pinned UUID and build time over a fixed `docs/` tree).
    const FIXTURE: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/testdata/samples/erofs.image"
    ));

    #[test]
    fn parse_fixture_superblock_with_checksum() {
        // The fixture's stored checksum was computed by mkfs.erofs, so
        // accepting it validates the checksum algorithm (range and
        // inversion) against a real image, not against this module's
        // own formula.
        let header = parse_erofs_header(FIXTURE).expect("valid erofs header");
        assert_eq!(header.block_size, 4096);
        assert_eq!(header.block_count, 105);
        assert_eq!(header.image_size, Some(430_080));
        assert_eq!(header.inode_count, 5);
        assert_eq!(header.volume_name, "testvol");
        assert_eq!(header.build_time, 1_746_027_123);
    }

    #[test]
    fn parse_fixture_without_checksum_feature() {
        // Clear EROFS_FEATURE_COMPAT_SB_CHKSUM in feature_compat
        // (superblock offset 8), leaving the stored checksum untouched:
        // verification must be skipped rather than fail.
        let mut img = FIXTURE.to_vec();
        let feature_offset = SUPERBLOCK_OFFSET + 8;
        let feature =
            u32::from_le_bytes(img[feature_offset..feature_offset + 4].try_into().unwrap());
        img[feature_offset..feature_offset + 4]
            .copy_from_slice(&(feature & !EROFS_FEATURE_COMPAT_SB_CHKSUM).to_le_bytes());

        let header = parse_erofs_header(&img).expect("valid erofs header without checksum feature");
        assert_eq!(header.image_size, Some(430_080));
        assert_eq!(header.volume_name, "testvol");
    }

    #[test]
    fn parse_rejects_corrupted_superblock() {
        let mut img = FIXTURE.to_vec();
        // Flip a byte in the volume name (inside the checksummed range,
        // outside the checksum field): the stored checksum must no
        // longer match.
        img[SUPERBLOCK_OFFSET + 64] ^= 0xFF;
        assert!(parse_erofs_header(&img).is_err());
    }

    #[test]
    fn parse_rejects_truncated_image() {
        // The checksum range spans the first filesystem block, so an
        // image cut short inside it must be rejected.
        assert!(parse_erofs_header(&FIXTURE[..2000]).is_err());
    }

    #[test]
    fn parser_finds_embedded_offset() {
        let mut img = vec![0u8; 512];
        img.extend_from_slice(FIXTURE);

        let result =
            erofs_parser(&img, 512 + SUPERBLOCK_OFFSET).expect("should parse embedded erofs");
        assert_eq!(result.offset, 512);
        assert_eq!(result.size, 430_080);
        assert!(result.description.contains("EROFS filesystem"));
        assert!(result.description.contains("volume name: \"testvol\""));
    }

    #[test]
    fn parser_rejects_bad_magic() {
        let mut img = FIXTURE.to_vec();
        img[SUPERBLOCK_OFFSET] = 0x00;
        assert!(parse_erofs_header(&img).is_err());
    }
}
