use crate::common::epoch_to_string;
use crate::extractors::{Chroot, ExtractionResult, Extractor, ExtractorType};
use crate::signatures::{CONFIDENCE_HIGH, SignatureError, SignatureResult};
use crate::structures::StructureError;
use crc32c::crc32c;
use erofs_rs::EroFS;
use erofs_rs::backend::SliceImage;
use erofs_rs::types::DirentFileType;
use log::debug;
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
    // The magic lives SUPERBLOCK_OFFSET bytes into the image; a match any earlier
    // cannot be a valid EROFS superblock (and would underflow the subtraction below).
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

        let build_time = if header.build_time == 0 {
            String::new()
        } else {
            format!(
                ", build time: {}",
                epoch_to_string(header.build_time as i64)
            )
        };

        let size_info = header
            .image_size
            .map_or_else(String::new, |size| format!(", total size: {} bytes", size));

        result.description = format!(
            "{}, {} block size, {} blocks, {} inodes{}{}{}",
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
pub struct ErofsHeader {
    pub block_size: usize,
    pub block_count: usize,
    /// Total image size in bytes, when known.
    pub image_size: Option<usize>,
    pub inode_count: u64,
    pub build_time: u64,
    pub volume_name: String,
}

#[derive(FromBytes, KnownLayout, Unaligned, Immutable)]
#[repr(C, packed)]
struct ErofsSuperBlock {
    magic: zerocopy::U32<LE>,
    checksum: zerocopy::U32<LE>,
    feature_compat: zerocopy::U32<LE>,
    blkszbits: u8,
    sb_extslots: u8,
    root_nid: zerocopy::U16<LE>,
    inos: zerocopy::U64<LE>,
    build_time: zerocopy::U64<LE>,
    build_time_nsec: zerocopy::U32<LE>,
    blocks: zerocopy::U32<LE>,
    meta_blkaddr: zerocopy::U32<LE>,
    xattr_blkaddr: zerocopy::U32<LE>,
    uuid: [u8; 16],
    volume_name: [u8; 16],
    feature_incompat: zerocopy::U32<LE>,
    union1: zerocopy::U16<LE>,
    extra_devices: zerocopy::U16<LE>,
    devt_slotoff: zerocopy::U16<LE>,
    dirblkbits: u8,
    xattr_prefix_count: u8,
    xattr_prefix_start: zerocopy::U32<LE>,
    packed_nid: zerocopy::U64<LE>,
    xattr_filter_reserved: u8,
    reserved: [u8; 3],
    build_time_epoch: zerocopy::U64<LE>,
    rootnid_8b: zerocopy::U64<LE>,
    reserved2: zerocopy::U32<LE>,
}

const _: () = assert!(std::mem::size_of::<ErofsSuperBlock>() == SUPERBLOCK_SIZE);

/// Parse an EROFS superblock
pub fn parse_erofs_header(erofs_data: &[u8]) -> Result<ErofsHeader, StructureError> {
    const EXPECTED_MAGIC: u32 = 0xE0F5_E1E2;

    let sb_offset_end = SUPERBLOCK_OFFSET + SUPERBLOCK_SIZE;
    let sb_data = erofs_data
        .get(SUPERBLOCK_OFFSET..sb_offset_end)
        .ok_or(StructureError)?;

    let (sb, _) = ErofsSuperBlock::ref_from_prefix(sb_data).map_err(|_| StructureError)?;

    if sb.magic.get() != EXPECTED_MAGIC {
        return Err(StructureError);
    }

    if !(MIN_BLOCK_BITS..=MAX_BLOCK_BITS).contains(&sb.blkszbits) {
        return Err(StructureError);
    }

    let block_size = 1usize << sb.blkszbits;
    let block_count = sb.blocks.get() as usize;

    // blocks may be 0 for dynamically generated images; accept for detection
    // but only report a size when it is known and sane.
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

        // The checksum range must fit within the reported image when known.
        if let Some(size) = image_size
            && SUPERBLOCK_OFFSET + checksum_len > size
        {
            return Err(StructureError);
        }

        let checksum_data = erofs_data
            .get(SUPERBLOCK_OFFSET..SUPERBLOCK_OFFSET + checksum_len)
            .ok_or(StructureError)?;
        let mut bytes = checksum_data.to_vec();
        bytes[4..8].fill(0);
        if !crc32c(&bytes) != sb.checksum.get() {
            return Err(StructureError);
        }
    }

    let volume_name = parse_volume_name(&sb.volume_name);

    Ok(ErofsHeader {
        block_size,
        block_count,
        image_size,
        inode_count: sb.inos.get(),
        build_time: sb.build_time.get(),
        volume_name,
    })
}

fn parse_volume_name(raw: &[u8; 16]) -> String {
    let name = crate::common::get_cstring(raw);
    if name.chars().all(|c| !c.is_control()) {
        name
    } else {
        String::new()
    }
}

/// Internal extractor for EROFS images.
pub fn erofs_extractor() -> Extractor {
    Extractor {
        do_not_recurse: false,
        utility: ExtractorType::Internal(erofs_extractor_internal),
        ..Default::default()
    }
}

fn erofs_extractor_internal(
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
        // Dynamically generated image with unknown size: detected, but not extractable.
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
            debug!("Failed to open EROFS image: {e}");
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
            debug!("Failed to walk EROFS image: {e}");
            return result;
        }
    };

    let mut had_error = false;

    for entry in walker {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                debug!("Failed to read EROFS directory entry: {e}");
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
            debug!("Skipping EROFS path with unsafe component: {rel_str}");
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
                        debug!("Failed to open EROFS file {}: {e}", out_path.display());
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
                    debug!("Failed to extract EROFS file {}: {e}", out_path.display());
                    had_error = true;
                    continue;
                }

                // Best-effort permission preservation on Unix platforms.
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = inode.permissions().mode();
                    if mode != 0 {
                        let _ = chroot.set_mode(out_path.as_path(), mode);
                    }
                }
            }
            DirentFileType::Symlink => {
                let target = match fs.read_link_inode(inode) {
                    Ok(t) => t,
                    Err(e) => {
                        debug!("Failed to read EROFS symlink {}: {e}", out_path.display());
                        had_error = true;
                        continue;
                    }
                };
                let target_str = target.to_string_lossy();
                // Chroot API: create_symlink(symlink_path, target_path)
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
                    debug!(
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

    fn make_image(
        block_size: usize,
        blocks: u32,
        feature_compat: u32,
        volume_name: &[u8],
    ) -> Vec<u8> {
        let mut img = vec![0u8; block_size * blocks as usize];
        let blkszbits = (block_size as u32).trailing_zeros() as u8;
        // superblock at offset 1024
        let sb = &mut img[SUPERBLOCK_OFFSET..SUPERBLOCK_OFFSET + SUPERBLOCK_SIZE];
        sb[0..4].copy_from_slice(&0xE0F5_E1E2u32.to_le_bytes()); // magic
        sb[4..8].copy_from_slice(&0u32.to_le_bytes()); // checksum placeholder
        sb[8..12].copy_from_slice(&feature_compat.to_le_bytes());
        sb[12] = blkszbits;
        sb[13] = 0; // sb_extslots
        sb[16..24].copy_from_slice(&2u64.to_le_bytes()); // inos
        sb[24..32].copy_from_slice(&1_700_000_000u64.to_le_bytes()); // build_time
        sb[36..40].copy_from_slice(&blocks.to_le_bytes());
        let name_len = volume_name.len().min(16);
        sb[64..64 + name_len].copy_from_slice(&volume_name[..name_len]);

        if feature_compat & EROFS_FEATURE_COMPAT_SB_CHKSUM != 0 {
            let checksum_len = block_size - SUPERBLOCK_OFFSET;
            let mut bytes = img[SUPERBLOCK_OFFSET..SUPERBLOCK_OFFSET + checksum_len].to_vec();
            bytes[4..8].fill(0);
            let checksum = !crc32c(&bytes);
            img[SUPERBLOCK_OFFSET + 4..SUPERBLOCK_OFFSET + 8]
                .copy_from_slice(&checksum.to_le_bytes());
        }

        img
    }

    #[test]
    fn parse_valid_superblock_with_checksum() {
        let img = make_image(4096, 2, EROFS_FEATURE_COMPAT_SB_CHKSUM, b"testvol");
        let header = parse_erofs_header(&img).expect("valid erofs header");
        assert_eq!(header.block_size, 4096);
        assert_eq!(header.block_count, 2);
        assert_eq!(header.image_size, Some(8192));
        assert_eq!(header.volume_name, "testvol");
        assert_eq!(header.build_time, 1_700_000_000);
    }

    #[test]
    fn parse_valid_superblock_without_checksum_feature() {
        let img = make_image(4096, 2, 0, b"nocsum");
        let header = parse_erofs_header(&img).expect("valid erofs header without checksum feature");
        assert_eq!(header.image_size, Some(8192));
        assert_eq!(header.volume_name, "nocsum");
    }

    #[test]
    fn parse_rejects_bad_checksum() {
        let mut img = make_image(4096, 2, EROFS_FEATURE_COMPAT_SB_CHKSUM, b"bad");
        // corrupt checksum
        img[SUPERBLOCK_OFFSET + 4] ^= 0xFF;
        assert!(parse_erofs_header(&img).is_err());
    }

    #[test]
    fn parse_rejects_truncated_image() {
        let img = make_image(4096, 2, EROFS_FEATURE_COMPAT_SB_CHKSUM, b"trunc");
        // truncate so checksum range / image is incomplete
        let truncated = &img[..2000];
        // checksum range requires 3072 bytes from offset 1024 => 4096 total
        assert!(parse_erofs_header(truncated).is_err());
    }

    #[test]
    fn parser_finds_embedded_offset() {
        let mut img = vec![0u8; 512];
        img.extend_from_slice(&make_image(
            4096,
            1,
            EROFS_FEATURE_COMPAT_SB_CHKSUM,
            b"embed",
        ));
        let result =
            erofs_parser(&img, 512 + SUPERBLOCK_OFFSET).expect("should parse embedded erofs");
        assert_eq!(result.offset, 512);
        assert_eq!(result.size, 4096);
        assert!(result.description.contains("EROFS filesystem"));
        assert!(result.description.contains("volume name: \"embed\""));
    }

    #[test]
    fn parser_rejects_bad_magic() {
        let mut img = make_image(4096, 1, 0, b"badmagic");
        img[SUPERBLOCK_OFFSET] = 0x00;
        assert!(parse_erofs_header(&img).is_err());
    }
}
