//! Config-block → manifest-block conversion.

use base64::Engine;

use super::BuildContext;
use crate::config::parse_mbr_type;
use crate::error::{Error, Result};
use crate::install::{BLOCK_SIZE, GPT_SECTOR_SIZE, MBR_FIRST_USABLE_LBA, MBR_SECTOR_SIZE};
use crate::model::config::{
    ConfigBlock, ConfigBlockFs, ConfigBlockGpt, ConfigBlockImage, ConfigBlockLuks, ConfigBlockLvm,
    ConfigBlockMbr, ConfigGptPartition, ConfigLvmPartition, ConfigMbrPartition,
    ConfigPartitionSize, ConfigPartitionType, KnownGptPartitionType,
};
use crate::model::manifest::{
    ManifestBlock, ManifestBlockFs, ManifestBlockGpt, ManifestBlockImage, ManifestBlockLuks,
    ManifestBlockLvm, ManifestBlockMbr, ManifestGptPartition, ManifestHybridMbr,
    ManifestLvmPartition, ManifestLvmVg, ManifestMbrPartition, ManifestMirroredPartition,
    ManifestPartitionSize,
};
use crate::model::shared::Guid;
use crate::size::{align_size, size_to_bytes, to_manifest_partition_size};

/// LVM physical extent size (4 MiB) and first-PE offset (1 MiB), matching
/// the LVM2 on-disk defaults.
const LVM_DEFAULT_PE_SIZE: u64 = 4 * 1024 * 1024;
const LVM_DEFAULT_PE_START: u64 = 1024 * 1024;

/// Resolve a [`ConfigPartitionType`] (a well-known alias or an explicit GUID)
/// into the binary [`Guid`] stored in the manifest.
pub fn resolve_gpt_partition_type(t: &ConfigPartitionType) -> Guid {
    match t {
        ConfigPartitionType::Guid(g) => *g,
        ConfigPartitionType::Named(n) => match n {
            KnownGptPartitionType::Efi => Guid::EFI_SYSTEM,
            KnownGptPartitionType::Linux => Guid::LINUX_FILESYSTEM,
            KnownGptPartitionType::Swap => Guid::LINUX_SWAP,
            KnownGptPartitionType::Lvm => Guid::LINUX_LVM,
            KnownGptPartitionType::Raid => Guid::LINUX_RAID,
            KnownGptPartitionType::Luks => Guid::LINUX_LUKS,
        },
    }
}

/// Convert a config block into a manifest block, computing `sizeMin`
/// recursively over nested content.
///
/// The partition type GUID (e.g. EFI System Partition) has **no** influence on
/// how the content is processed — neither at build time (size computation) nor
/// at install time (filesystem formatting). A FAT block is always treated the
/// same regardless of which partition it ends up in.
pub fn process_block(ctx: &BuildContext, block: &ConfigBlock) -> Result<ManifestBlock> {
    Ok(match block {
        ConfigBlock::Gpt(b) => ManifestBlock::Gpt(process_gpt(ctx, b)?),
        ConfigBlock::Mbr(b) => ManifestBlock::Mbr(process_mbr(ctx, b)?),
        ConfigBlock::Ext4(b) => ManifestBlock::Ext4(process_fs(ctx, b, false)?),
        ConfigBlock::Fat(b) => ManifestBlock::Fat(process_fs(ctx, b, true)?),
        ConfigBlock::Luks(b) => ManifestBlock::Luks(process_luks(ctx, b)?),
        ConfigBlock::Lvm(b) => ManifestBlock::Lvm(process_lvm_block(ctx, b)?),
        ConfigBlock::Image(b) => ManifestBlock::Image(process_image(ctx, b)?),
    })
}

fn process_fs(ctx: &BuildContext, block: &ConfigBlockFs, is_fat: bool) -> Result<ManifestBlockFs> {
    // Default block size: 4096 for ext4, 512 (one sector) for FAT. For FAT the
    // cluster size is auto-selected by the formatter when `block_size` is
    // `None`; 512 is used only for the on-disk size approximation.
    let block_size = block.block_size.unwrap_or(if is_fat { 512 } else { 4096 }) as u64;
    if !is_fat && block_size < 1024 {
        return Err(Error::msg(format!(
            "ext4 blockSize must be at least 1024 (got {block_size})"
        )));
    }

    let mut archive_file = None;
    let mut tree_key = None;
    let mut content_size: u64 = 0;
    let mut content_size_on_disk: u64 = 0;
    let mut file_count: u64 = 0;
    let mut dir_count: u64 = 0;

    if let Some(files) = &block.files {
        let mut format = block
            .archive_format
            .or(ctx.config.cpio.format)
            .unwrap_or(crate::model::config::ArchiveFormat::Cpio);
        let level = ctx.config.cpio.compression_level;

        // Resolve inputs (build: dispatch, ${VAR} substitution) and collect the
        // file tree once — used both for size measurement and archive/tree output.
        let resolved = super::artifacts::resolve_files_set(ctx, files)?;
        let root = crate::archive::collect_tree_with_temp_directory(
            &resolved,
            Some(&ctx.build_temp_directory),
        )?;

        // CPIO's newc format cannot carry extended attributes. When the tree
        // has any and the format was only defaulted, use tar (whose PAX records
        // do) so a filesystem install does not silently lose them. An explicit
        // cpio request is still honoured, with a warning.
        if !ctx.is_build_time_render()
            && format == crate::model::config::ArchiveFormat::Cpio
            && crate::archive::tree_has_xattrs(&root)
        {
            if block.archive_format.is_some() || ctx.config.cpio.format.is_some() {
                eprintln!(
                    "warning: cpio cannot represent extended attributes; \
                     xattrs will be lost (use archiveFormat: tar to preserve them)"
                );
            } else {
                eprintln!(
                    "note: filesystem content has extended attributes; \
                     using tar instead of cpio so they are preserved"
                );
                format = crate::model::config::ArchiveFormat::Tar;
            }
        }

        let sizes = crate::archive::compute_sizes_from_tree(&root, block_size);
        content_size = sizes.total_size;
        content_size_on_disk = sizes.size_on_disk;
        file_count = sizes.file_count;
        dir_count = sizes.dir_count;

        if ctx.is_build_time_render() {
            // Build-time mini-install: store the in-memory tree and skip the
            // compress/decompress round-trip. The tree is written directly
            // into the filesystem at install time via `tree_resolver`.
            tree_key = Some(ctx.store_tree(root));
        } else {
            let temp = ctx.create_temp_file();
            crate::archive::build_archive_from_tree(&root, format, &temp, level)?;
            let entry = ctx.add_output_file(&temp)?;
            archive_file = Some(crate::model::manifest::ManifestArchive {
                file: entry.hash_file_name,
                format,
                size: content_size,
                size_on_disk: content_size_on_disk,
            });
        }
    }

    let empty = match &block.empty_space {
        Some(s) => size_to_bytes(s)?,
        None => 0,
    };

    let size_min = if is_fat {
        // A FAT volume needs room for its own metadata (reserved sectors, FAT
        // tables, root directory) in addition to the file content. The overhead
        // — and even the FAT type / cluster size — depends on the volume size
        // itself, so it is solved iteratively (see [`fat_min_size`]). The FAT
        // type is auto-selected by the formatter; the partition type GUID has
        // no influence here.
        fat_min_size(
            empty + content_size,
            file_count,
            dir_count,
            block.block_size,
            block.fat_version.unwrap_or_default(),
        )
    } else {
        // ext4: the content occupies `size_on_disk` bytes of data blocks, plus
        // the empty-space reserve, plus the filesystem's own metadata overhead
        // (superblock + backups, block-group descriptors, block/inode bitmaps,
        // inode table, root directory). Without that overhead an empty ext4
        // (no files, no emptySpace) would compute sizeMin = 0 and fail to
        // format at install time. [`ext4_min_size`] mirrors the geometry used
        // by `rust-fs-ext4::mkfs::format_block_groups` and solves iteratively
        // because the metadata grows with the number of block groups.
        ext4_min_size(empty + content_size_on_disk, block_size)
    };

    Ok(ManifestBlockFs {
        size_min,
        archive: archive_file,
        tree_key,
        block_size: block.block_size,
        fat_version: block.fat_version,
    })
}

/// Minimum size (in bytes) of a FAT volume able to hold `data_size` bytes of
/// file content, including the filesystem metadata overhead (reserved
/// sectors, FAT tables, root directory).
///
/// This mirrors the options used at install time by `format_fat`: 512-byte
/// sectors, two FAT copies, auto FAT-type selection. When `block_size` is
/// given it is used as the cluster size (via `sectors_per_cluster`); otherwise
/// the cluster size is auto-selected by the formatter.
///
/// Because the metadata overhead — and even the FAT type / cluster size —
/// depends on the volume size, the result is found by iterating to a fixed
/// point with `hadris_fat::format::calculate_params`.
pub(crate) fn fat_min_size(
    data_size: u64,
    file_count: u64,
    dir_count: u64,
    block_size: Option<u32>,
    fat_version: crate::model::config::FatVersion,
) -> u64 {
    use hadris_fat::format::{FatFormatOptions, FatVolumeFormatter, SectorSize};

    const SECTOR_SIZE: u64 = 512;
    const MIN_VOLUME: u64 = 1024 * 512; // smallest valid FAT12 volume

    let mut volume = std::cmp::max(data_size, MIN_VOLUME);
    volume = crate::size::align_size(volume, SECTOR_SIZE);

    let spc = block_size.map(|bs| (bs as u64 / SECTOR_SIZE) as u8);
    let fat_type = fat_version.to_fat_type_selection();

    for _ in 0..64 {
        let mut opts = FatFormatOptions::new(volume)
            .sector_size(SectorSize::S512)
            .fat_type(fat_type);
        if let Some(s) = spc {
            opts = opts.sectors_per_cluster(s);
        }
        let params = match FatVolumeFormatter::calculate_params(&opts) {
            Ok(p) => p,
            Err(_) => {
                // The current volume is too small or has an invalid cluster
                // count for the auto-selected FAT type. Grow by at least 1 MiB
                // or 25 % of the current volume, whichever is larger, so the
                // search converges quickly even when the minimum is far above
                // the starting point.
                volume += std::cmp::max(1024 * 1024, volume / 4);
                continue;
            }
        };
        let overhead = params.data_start_sector as u64 * SECTOR_SIZE;
        let cluster_size = params.sectors_per_cluster as u64 * SECTOR_SIZE;
        // The content occupies one cluster per file/directory (each entry's
        // data is allocated in whole clusters), plus the data bytes themselves.
        // `data_size.div_ceil(cluster_size)` treats the data as one contiguous
        // blob; adding `file_count + dir_count` accounts for the per-entry
        // cluster overhead (each file and directory takes at least one cluster,
        // and per-file rounding can waste up to one cluster per file).
        let data_clusters = data_size.div_ceil(cluster_size) + file_count + dir_count;
        let needed = overhead + data_clusters * cluster_size;
        if needed <= volume {
            return volume;
        }
        volume = needed;
    }
    volume
}

const EXT4_INODE_SIZE: u64 = 256;
const EXT4_DESC_SIZE: u64 = 64;
const EXT4_MAX_BLOCKS_PER_GROUP: u64 = (1 << 16) - 8;
const EXT4_MIN_LAST_GROUP_DATA_BLOCKS: u64 = 50;

fn ext4_blocks_per_group(block_size: u64) -> u64 {
    (8 * block_size).min(EXT4_MAX_BLOCKS_PER_GROUP)
}

fn ext4_gdt_blocks(group_count: u64, block_size: u64) -> u64 {
    (group_count * EXT4_DESC_SIZE).div_ceil(block_size)
}

fn ext4_group_meta_blocks(group: u64, gdt_blocks: u64) -> u64 {
    if group_has_super(group) {
        1 + gdt_blocks
    } else {
        0
    }
}

fn ext4_superblock_group_count(group_count: u64) -> u64 {
    let mut count = group_count.min(2);
    for base in [3, 5, 7] {
        let mut group = base;
        while group < group_count {
            count += 1;
            let Some(next) = group.checked_mul(base) else {
                break;
            };
            group = next;
        }
    }
    count
}

fn ext4_inode_table_blocks(inodes_per_group: u64, block_size: u64) -> u64 {
    (inodes_per_group * EXT4_INODE_SIZE).div_ceil(block_size)
}

fn ext4_lost_found_blocks(block_size: u64) -> u64 {
    (16 * 1024 / block_size).clamp(2, 12)
}

/// Free data blocks rust-fs-ext4 0.9 leaves on a `size_blocks` volume
/// formatted with [`ext4_inodes_count`].
fn ext4_capacity_blocks(size_blocks: u64, block_size: u64) -> u64 {
    if size_blocks == 0 {
        return 0;
    }
    let bpg = ext4_blocks_per_group(block_size);
    let inodes_count = u64::from(ext4_inodes_count(
        size_blocks.saturating_mul(block_size),
        block_size,
    ));
    let mut formatted_blocks = size_blocks;
    let (group_count, gdt_blocks, inode_table_blocks) = loop {
        let group_count = formatted_blocks.div_ceil(bpg);
        let gdt_blocks = ext4_gdt_blocks(group_count, block_size);
        let per_block = block_size / EXT4_INODE_SIZE;
        let inodes_per_group = inodes_count.div_ceil(group_count).div_ceil(per_block) * per_block;
        let inodes_per_group = (inodes_per_group / 8 * 8).min(65_536 - per_block);
        let inode_table_blocks = ext4_inode_table_blocks(inodes_per_group, block_size);
        let last = group_count - 1;
        let last_len = formatted_blocks - last * bpg;
        let last_needs = ext4_group_meta_blocks(last, gdt_blocks)
            + 2
            + inode_table_blocks
            + EXT4_MIN_LAST_GROUP_DATA_BLOCKS;
        if last > 0 && last_len < last_needs {
            formatted_blocks = last * bpg;
            continue;
        }
        break (group_count, gdt_blocks, inode_table_blocks);
    };
    let overhead = group_count * (2 + inode_table_blocks)
        + ext4_superblock_group_count(group_count) * (1 + gdt_blocks)
        + 1
        + ext4_lost_found_blocks(block_size);
    formatted_blocks.saturating_sub(overhead)
}

fn ext4_next_inode_count_crossing(size_blocks: u64, block_size: u64) -> u64 {
    let bpg = ext4_blocks_per_group(block_size);
    let full_groups = size_blocks / bpg;
    let partial_len = size_blocks % bpg;
    let next_group = if full_groups == 0 {
        1
    } else if partial_len > 0 {
        let gdt_blocks = ext4_gdt_blocks(full_groups + 1, block_size);
        let threshold = ext4_group_meta_blocks(full_groups, gdt_blocks)
            + 2
            + ext4_inode_table_blocks(8192, block_size)
            + EXT4_MIN_LAST_GROUP_DATA_BLOCKS;
        if partial_len < threshold {
            full_groups
        } else {
            full_groups + 1
        }
    } else {
        full_groups
    };
    let gdt_blocks = ext4_gdt_blocks(next_group + 1, block_size);
    let threshold = ext4_group_meta_blocks(next_group, gdt_blocks)
        + 2
        + ext4_inode_table_blocks(8192, block_size)
        + EXT4_MIN_LAST_GROUP_DATA_BLOCKS;
    next_group.saturating_mul(bpg).saturating_add(threshold)
}

fn ext4_first_fitting_block(mut low: u64, mut high: u64, need: u64, block_size: u64) -> u64 {
    while low < high {
        let mid = low + (high - low) / 2;
        if ext4_capacity_blocks(mid, block_size) >= need {
            high = mid;
        } else {
            low = mid + 1;
        }
    }
    low
}

/// Minimum size (in bytes) of an ext4 filesystem able to hold `data_size`
/// bytes of file content, including the filesystem's own metadata overhead.
///
/// This mirrors rust-fs-ext4 0.9's `format_block_groups` with an explicit inode
/// count of 8192 per kept group. It includes the capped group size, rounded
/// inode tables, sparse superblock backups, group 0's root and lost+found
/// blocks, and the formatter's short-last-group drop rule. It returns the
/// smallest size whose capacity, and every larger size's capacity, hold the
/// requested data despite inode-count jumps.
pub(crate) fn ext4_min_size(data_size: u64, block_size: u64) -> u64 {
    const MIN_BLOCKS: u64 = 64; // formatter hard minimum (size_bytes / block_size)
    debug_assert!(block_size >= 1024);
    let need = data_size.div_ceil(block_size);
    let bpg = ext4_blocks_per_group(block_size);
    let group0_overhead = ext4_group_meta_blocks(0, ext4_gdt_blocks(1, block_size))
        + 2
        + ext4_inode_table_blocks(8192, block_size)
        + 1
        + ext4_lost_found_blocks(block_size);
    let mut size_blocks = need.max(MIN_BLOCKS).max(group0_overhead);
    if need > 0 {
        let mut upper_groups = need.div_ceil(bpg / 2).saturating_add(2);
        assert!(
            ext4_capacity_blocks(upper_groups * bpg, block_size) >= need,
            "ext4 capacity upper bound does not fit requested data"
        );
        let mut failing_groups = 0;
        while failing_groups + 1 < upper_groups {
            let mid_groups = failing_groups + (upper_groups - failing_groups) / 2;
            if ext4_capacity_blocks(mid_groups * bpg, block_size) < need {
                failing_groups = mid_groups;
            } else {
                upper_groups = mid_groups;
            }
        }
        size_blocks = size_blocks.max(failing_groups * bpg + 1);
    }
    loop {
        let capacity = ext4_capacity_blocks(size_blocks, block_size);
        if capacity >= need {
            let group_count = size_blocks.div_ceil(bpg);
            let last_group = group_count - 1;
            let last_len = size_blocks - last_group * bpg;
            let gdt_blocks = ext4_gdt_blocks(group_count, block_size);
            let threshold = ext4_group_meta_blocks(last_group, gdt_blocks)
                + 2
                + ext4_inode_table_blocks(8192, block_size)
                + EXT4_MIN_LAST_GROUP_DATA_BLOCKS;
            if last_group > 0 && !size_blocks.is_multiple_of(bpg) && last_len < threshold {
                let crossing = last_group.saturating_mul(bpg).saturating_add(threshold);
                let crossing_capacity = ext4_capacity_blocks(crossing, block_size);
                if crossing_capacity < need {
                    size_blocks = crossing.saturating_add(need - crossing_capacity);
                    continue;
                }
            }
            return size_blocks.saturating_mul(block_size);
        }

        let crossing = ext4_next_inode_count_crossing(size_blocks, block_size);
        let guess = size_blocks.saturating_add(need - capacity);
        let upper = guess.min(crossing.saturating_sub(1));
        if upper > size_blocks && ext4_capacity_blocks(upper, block_size) >= need {
            size_blocks =
                ext4_first_fitting_block(size_blocks.saturating_add(1), upper, need, block_size);
        } else if guess < crossing {
            size_blocks = guess;
        } else {
            size_blocks = crossing;
        }
    }
}

/// Choose 8192 inodes per ext4 block group that rust-fs-ext4 0.9 keeps,
/// capped to the on-disk superblock field width.
pub(crate) fn ext4_inodes_count(size_bytes: u64, block_size: u64) -> u32 {
    let blocks_per_group = ext4_blocks_per_group(block_size);
    let group_count = (size_bytes / block_size).div_ceil(blocks_per_group);
    if group_count == 0 {
        return 0;
    }
    let gdt_blocks = ext4_gdt_blocks(group_count, block_size);
    let last_group = group_count - 1;
    let last_len = size_bytes / block_size - last_group * blocks_per_group;
    let last_group_needs = ext4_group_meta_blocks(last_group, gdt_blocks)
        + 2
        + ext4_inode_table_blocks(8192, block_size)
        + EXT4_MIN_LAST_GROUP_DATA_BLOCKS;
    let kept_groups = if last_group == 0 || last_len >= last_group_needs {
        group_count
    } else {
        group_count - 1
    };
    8192u64.saturating_mul(kept_groups).min(u64::from(u32::MAX)) as u32
}

/// Mirror of `rust-fs-ext4::mkfs::group_has_super`: a group hosts a superblock
/// backup when it is 0, 1, or an exact power of 3, 5 or 7.
fn group_has_super(g: u64) -> bool {
    fn is_power_of(mut g: u64, base: u64) -> bool {
        while g.is_multiple_of(base) {
            g /= base;
        }
        g == 1
    }
    g <= 1 || is_power_of(g, 3) || is_power_of(g, 5) || is_power_of(g, 7)
}

fn process_gpt(ctx: &BuildContext, block: &ConfigBlockGpt) -> Result<ManifestBlockGpt> {
    let (partitions, empty_space, _) =
        process_partitions(ctx, &block.partitions, &block.empty_space, 0, |p, base| {
            // partitionManifest for GPT: { type, name, ...manifest }
            let name = replace_partition_name_vars(ctx, p.name.as_str(), p.content.as_deref());
            ManifestGptPartition {
                size: base.size,
                content: base.content,
                name,
                type_guid: resolve_gpt_partition_type(&p.type_guid),
                guid: p.guid,
            }
        })?;
    // GPT table overhead: protective MBR (1 sector) + primary header (1) +
    // primary entries (32) + backup entries (32) + backup header (1) = 67
    // sectors. sizeMin must include this so a nested GPT (whose containing
    // partition is sized from this sizeMin) can actually fit its own tables.
    let usable_min: u64 = partitions
        .iter()
        .map(|p| align_size(p.size.size_min, BLOCK_SIZE))
        .sum::<u64>()
        + empty_space
            .as_ref()
            .map(|e| align_size(e.size_min, BLOCK_SIZE))
            .unwrap_or(0);
    let size_min = table_size_min(usable_min, GPT_SECTOR_SIZE, 3 + 2 * 32);
    // When an `mbr` block is present, the GPT is a hybrid GPT: validate the
    // hybrid-MBR configuration and resolve it into the manifest form.
    let mbr = match &block.mbr {
        Some(cfg) => Some(process_hybrid_mbr(cfg, &block.partitions)?),
        None => None,
    };
    let bootcode = process_bootcode(ctx, &block.bootcode)?;
    Ok(ManifestBlockGpt {
        partitions,
        empty_space,
        size_min,
        guid: block.guid,
        mbr,
        bootcode,
    })
}

/// Validate a hybrid-MBR configuration against the GPT partitions and convert
/// it into the manifest form (parsed MBR type codes, resolved protective slot).
fn process_hybrid_mbr(
    cfg: &crate::model::config::ConfigHybridMbr,
    partitions: &[ConfigGptPartition],
) -> Result<ManifestHybridMbr> {
    if cfg.mirrored.len() > 3 {
        return Err(Error::msg(format!(
            "Hybrid MBR mirrors at most 3 partitions, but {} were specified",
            cfg.mirrored.len()
        )));
    }
    let names: std::collections::HashSet<&String> = partitions.iter().map(|p| &p.name).collect();
    let mut mirrored = Vec::with_capacity(cfg.mirrored.len());
    for m in &cfg.mirrored {
        if !names.contains(&m.partition) {
            return Err(Error::msg(format!(
                "Hybrid MBR mirror references unknown GPT partition \"{}\"",
                m.partition
            )));
        }
        let type_code = m.type_code.resolve()?;
        if type_code == 0xEE {
            return Err(Error::msg(
                "Hybrid MBR mirror type 0xEE (protective) is reserved for the protective entry",
            ));
        }
        mirrored.push(ManifestMirroredPartition {
            partition: m.partition.clone(),
            type_code,
            bootable: m.bootable,
        });
    }
    let protective_slot = cfg.protective_slot.unwrap_or(0);
    if protective_slot > 3 {
        return Err(Error::msg(format!(
            "Hybrid MBR protective slot must be 0-3, got {protective_slot}"
        )));
    }
    Ok(ManifestHybridMbr {
        protective_slot,
        mirrored,
    })
}

fn process_mbr(ctx: &BuildContext, block: &ConfigBlockMbr) -> Result<ManifestBlockMbr> {
    if block.partitions.len() > 4 {
        return Err(Error::msg(format!(
            "MBR supports at most 4 primary partitions, but {} were specified",
            block.partitions.len()
        )));
    }
    // Parse the MBR type codes up front (the per-partition closure is infallible).
    let type_codes: Vec<u8> = block
        .partitions
        .iter()
        .map(|p| parse_mbr_type(&p.type_code))
        .collect::<Result<Vec<u8>>>()?;
    let idx = std::cell::Cell::new(0usize);
    let (partitions, empty_space, _) =
        process_partitions(ctx, &block.partitions, &block.empty_space, 0, |p, base| {
            let i = idx.get();
            idx.set(i + 1);
            ManifestMbrPartition {
                size: base.size,
                content: base.content,
                type_code: type_codes[i],
                bootable: p.bootable,
            }
        })?;
    // MBR overhead: partitions start at LBA 2048 (1 MiB), so reserve that
    // many sectors as the table/padding overhead.
    let usable_min: u64 = partitions
        .iter()
        .map(|p| align_size(p.size.size_min, BLOCK_SIZE))
        .sum::<u64>()
        + empty_space
            .as_ref()
            .map(|e| align_size(e.size_min, BLOCK_SIZE))
            .unwrap_or(0);
    let size_min = table_size_min(usable_min, MBR_SECTOR_SIZE, MBR_FIRST_USABLE_LBA);
    let bootcode = process_bootcode(ctx, &block.bootcode)?;
    Ok(ManifestBlockMbr {
        partitions,
        empty_space,
        size_min,
        bootcode,
    })
}

fn process_luks(ctx: &BuildContext, block: &ConfigBlockLuks) -> Result<ManifestBlockLuks> {
    // Resolve the LUKS2 parameters from the config (with defaults).
    let cipher = block
        .cipher
        .clone()
        .unwrap_or_else(|| "aes-xts-plain64".to_string());
    if cipher != "aes-xts-plain64" {
        return Err(Error::msg(format!(
            "Unsupported LUKS cipher \"{cipher}\" (only aes-xts-plain64 is supported)"
        )));
    }
    let key_size = block.key_size.unwrap_or(64);
    if !matches!(key_size, 32 | 64) {
        return Err(Error::msg(format!(
            "Unsupported LUKS key size {key_size} (32 or 64 supported)"
        )));
    }
    let sector_size = block.sector_size.unwrap_or(4096);
    if !matches!(sector_size, 512 | 4096) {
        return Err(Error::msg(format!(
            "Unsupported LUKS sector size {sector_size} (512 or 4096 supported)"
        )));
    }
    let payload_align = match &block.payload_align {
        Some(s) => crate::size::size_to_bytes(s)?,
        None => crate::luks::DEFAULT_PAYLOAD_ALIGN,
    };
    let kdf = block
        .kdf
        .clone()
        .unwrap_or_else(crate::luks::Luks2Kdf::default_argon2id);
    let af_stripes = crate::luks::DEFAULT_AF_STRIPES;
    let af_hash = crate::luks::DEFAULT_AF_HASH.to_string();

    // The passphrase is no longer stored in the config/manifest — it is
    // supplied at install time via `--key` / `--key-file` (or prompted). Only
    // the container's `name` is carried forward so the installer can match it.

    // The on-disk overhead is the payload offset: binary header + JSON area +
    // the keyslot's AF area, aligned to `payload_align`. See
    // [`luks_payload_offset`].
    let luks_overhead = luks_payload_offset(key_size, sector_size, payload_align, af_stripes);

    let content = match &block.content {
        Some(c) => Some(Box::new(process_block(ctx, c)?)),
        None => None,
    };
    let size_min = luks_overhead + content.as_ref().map(|c| block_size_min(c)).unwrap_or(0);
    Ok(ManifestBlockLuks {
        size_min,
        content,
        name: block.name.clone(),
        cipher,
        key_size,
        sector_size,
        payload_align,
        kdf,
        af_stripes,
        af_hash,
        uuid: block.uuid,
    })
}

fn process_image(ctx: &BuildContext, block: &ConfigBlockImage) -> Result<ManifestBlockImage> {
    let entry = ctx.resolve_input_file(&block.input)?;
    Ok(ManifestBlockImage {
        size_min: entry.manifest.size,
        file: entry.hash_file_name,
    })
}

/// Resolve a bootcode input (a `file:` URL / path), validate it is at most 512
/// bytes, and content-address its first 446 bytes. The stored artifact is the
/// first `min(file_len, 446)` bytes of the input.
fn process_bootcode(ctx: &BuildContext, input: &Option<String>) -> Result<Option<String>> {
    let Some(url) = input else { return Ok(None) };
    let bytes = ctx.resolve_input_bytes(url)?;
    if bytes.len() > 512 {
        return Err(Error::msg(format!(
            "Bootcode file \"{}\" is {} bytes, exceeding the 512-byte maximum",
            url,
            bytes.len()
        )));
    }
    let n = bytes.len().min(446);
    let temp = ctx.create_temp_file();
    std::fs::write(&temp, &bytes[..n])?;
    let entry = ctx.add_output_file(&temp)?;
    Ok(Some(entry.hash_file_name))
}

fn process_lvm_block(ctx: &BuildContext, block: &ConfigBlockLvm) -> Result<ManifestBlockLvm> {
    let vg = block.vg.clone();
    let size_min = match &vg {
        Some(vg_name) => {
            let manifest = ctx.ensure_lvm(vg_name)?;
            manifest.size_min
        }
        None => match &block.size.size_min {
            Some(s) => size_to_bytes(s)?,
            None => 0,
        },
    };
    Ok(ManifestBlockLvm { size_min, vg })
}

/// Build (once) the manifest for an LVM volume group.
pub fn process_lvm(ctx: &BuildContext, vg: &str) -> Result<ManifestLvmVg> {
    let config = ctx
        .config
        .lvm
        .get(vg)
        .ok_or_else(|| crate::error::Error::msg(format!("Undefined volume group: {vg}")))?;
    // `process_partitions` returns the partition/empty manifests and a raw
    // sizeMin sum; we discard the sum (the third tuple element) and recompute
    // the VG sizeMin below with per-LV extent rounding.
    let (partitions, empty_space, _raw_size_min) = process_partitions(
        ctx,
        &config.partitions,
        &config.empty_space,
        0,
        |p, base| {
            let name = replace_partition_name_vars(ctx, p.name.as_str(), p.content.as_deref());
            ManifestLvmPartition {
                size: base.size,
                content: base.content,
                name,
            }
        },
    )?;
    // Each logical volume (and the empty-space reserve) occupies a whole
    // number of physical extents at install time: `compute_vg_layout` rounds
    // every partition's `sizeMin` up to `pe_size` (via `compute_partition_sizes`
    // with a `block_size` of `pe_size`). Round each one up here *before* summing
    // so the volume group's `sizeMin` accounts for the per-LV extent rounding.
    // Rounding only the aggregate (as before) underestimates whenever the
    // individual round-ups add up to more than a single aggregate round-up —
    // e.g. two LVs that each need a fraction of an extent need two extents,
    // not one — and install then fails with "Insufficient space".
    let pe_size = LVM_DEFAULT_PE_SIZE;
    let mut extents_bytes: u64 = 0;
    for p in &partitions {
        extents_bytes += align_size(p.size.size_min, pe_size);
    }
    if let Some(e) = &empty_space {
        extents_bytes += align_size(e.size_min, pe_size);
    }
    let size_min = LVM_DEFAULT_PE_START + align_size(extents_bytes, pe_size);
    let manifest = ManifestLvmVg {
        partitions,
        empty_space,
        size_min,
    };
    ctx.set_lvm(vg, manifest.clone());
    Ok(manifest)
}

/// A partition's resolved size + content, before the per-variant name/type
/// fields are attached.
struct PartitionBase {
    size: ManifestPartitionSize,
    content: Option<Box<ManifestBlock>>,
}

/// Common accessors for the two partition kinds (GPT and LVM), which share the
/// flattened size spec + optional content and differ only in their extra
/// fields.
trait PartitionLike {
    fn size(&self) -> &ConfigPartitionSize;
    fn content(&self) -> Option<&ConfigBlock>;
}
impl PartitionLike for ConfigGptPartition {
    fn size(&self) -> &ConfigPartitionSize {
        &self.size
    }
    fn content(&self) -> Option<&ConfigBlock> {
        self.content.as_deref()
    }
}
impl PartitionLike for ConfigLvmPartition {
    fn size(&self) -> &ConfigPartitionSize {
        &self.size
    }
    fn content(&self) -> Option<&ConfigBlock> {
        self.content.as_deref()
    }
}
impl PartitionLike for ConfigMbrPartition {
    fn size(&self) -> &ConfigPartitionSize {
        &self.size
    }
    fn content(&self) -> Option<&ConfigBlock> {
        self.content.as_deref()
    }
}

/// Walk `partitions`, process each one's content, and accumulate `sizeMin`.
/// `make` attaches the variant-specific fields (name/type/guid) to produce the
/// final manifest partition `T`.
/// Compute the `sizeMin` of a GPT or MBR partition table: the aligned
/// partition sizeMins plus the table overhead, rounded to a sector boundary.
/// Mirrors `install::compute_min_disk_size` so that a nested partition table
/// (whose containing partition is sized from this `sizeMin`) can fit its own
/// tables.
fn table_size_min(usable_min: u64, sector_size: u64, overhead_sectors: u64) -> u64 {
    (usable_min / sector_size + overhead_sectors) * sector_size
}

fn process_partitions<P: PartitionLike, T, F>(
    ctx: &BuildContext,
    partitions: &[P],
    empty_space: &Option<ConfigPartitionSize>,
    mut size_min: u64,
    make: F,
) -> Result<(Vec<T>, Option<ManifestPartitionSize>, u64)>
where
    F: Fn(&P, PartitionBase) -> T,
{
    let mut out = Vec::with_capacity(partitions.len());
    for p in partitions {
        let content = match p.content() {
            Some(c) => Some(Box::new(process_block(ctx, c)?)),
            None => None,
        };
        let content_min = content.as_ref().map(|c| block_size_min(c)).unwrap_or(0);
        let size = to_manifest_partition_size(p.size(), content_min)?;
        size_min += size.size_min;
        out.push(make(p, PartitionBase { size, content }));
    }
    let empty = match empty_space {
        Some(e) => Some(to_manifest_partition_size(e, 0)?),
        None => None,
    };
    if let Some(e) = &empty {
        size_min += e.size_min;
    }
    Ok((out, empty, size_min))
}

/// Read `sizeMin` from a manifest block.
pub(crate) fn block_size_min(block: &ManifestBlock) -> u64 {
    match block {
        ManifestBlock::Gpt(b) => b.size_min,
        ManifestBlock::Mbr(b) => b.size_min,
        ManifestBlock::Ext4(b) => b.size_min,
        ManifestBlock::Fat(b) => b.size_min,
        ManifestBlock::Luks(b) => b.size_min,
        ManifestBlock::Lvm(b) => b.size_min,
        ManifestBlock::Image(b) => b.size_min,
    }
}

/// LUKS2 payload offset (the on-disk overhead before the encrypted content):
/// binary header + JSON area + the keyslot's anti-forensic area, aligned up to
/// `max(payloadAlign, sectorSize)`. The AF area size is
/// `round_up(keySize * afStripes, 4096)`, matching `cryptsetup`.
pub(crate) fn luks_payload_offset(
    key_size: u32,
    sector_size: u32,
    payload_align: u64,
    af_stripes: u32,
) -> u64 {
    let af_area_size = {
        let raw = key_size as u64 * af_stripes as u64;

        raw.div_ceil(4096) * 4096
    };
    let keyslot_end = crate::luks::FIRST_KEYSLOT_OFFSET + af_area_size;
    let align = payload_align.max(sector_size as u64);
    keyslot_end.div_ceil(align) * align
}

/// Replace `${CONTENTHASH}` (for image-content partitions) and `${VAR}` in a
/// partition name.
fn replace_partition_name_vars(
    ctx: &BuildContext,
    name: &str,
    content: Option<&ConfigBlock>,
) -> String {
    let mut name = name.to_string();
    if name.contains("${CONTENTHASH}")
        && let Some(ConfigBlock::Image(img)) = content
        && let Ok(entry) = ctx.resolve_input_file(&img.input)
    {
        let digest = hex::decode(&entry.manifest.hash)
            .map_err(|_| Error::msg("invalid content hash"))
            .ok();
        if let Some(digest) = digest {
            let h = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&digest[..8]);
            name = name.replace("${CONTENTHASH}", &h);
        }
    }
    ctx.replace_vars(&name)
}

#[cfg(test)]
mod fat_min_tests {
    use super::fat_min_size;
    use crate::model::config::FatVersion;

    #[test]
    fn empty_floors_at_fat12_min() {
        // No content at all: a FAT volume still needs to be at least the
        // smallest valid FAT12 volume (512 KiB).
        assert_eq!(fat_min_size(0, 0, 0, None, FatVersion::Auto), 1024 * 512);
    }

    #[test]
    fn grows_with_content() {
        let m = fat_min_size(10 * 1024 * 1024, 1, 0, None, FatVersion::Auto);
        assert!(m >= 10 * 1024 * 1024, "{m} should be >= 10 MiB");
    }

    #[test]
    fn rounds_up_overhead() {
        // 64 MiB of content: the volume must hold the content *and* the FAT
        // metadata, so it is strictly larger than 64 MiB.
        let m = fat_min_size(64 * 1024 * 1024, 1, 0, None, FatVersion::Auto);
        assert!(m > 64 * 1024 * 1024, "{m} should exceed 64 MiB");
        // ... but not absurdly large (< 70 MiB).
        assert!(m < 70 * 1024 * 1024, "{m} should stay under 70 MiB");
    }

    #[test]
    fn forced_fat32_floors_at_32mib() {
        // FAT32 needs at least 32 MiB; forcing it on tiny content still
        // produces a 32 MiB minimum (the formatter rejects smaller volumes).
        let m = fat_min_size(0, 0, 0, None, FatVersion::Fat32);
        assert!(m >= 32 * 1024 * 1024, "{m} should be >= 32 MiB for FAT32");
    }
}

#[cfg(test)]
mod ext4_min_tests {
    use super::{
        EXT4_MIN_LAST_GROUP_DATA_BLOCKS, ext4_blocks_per_group, ext4_capacity_blocks,
        ext4_gdt_blocks, ext4_group_meta_blocks, ext4_inode_table_blocks, ext4_inodes_count,
        ext4_lost_found_blocks, ext4_min_size, ext4_next_inode_count_crossing,
        ext4_superblock_group_count,
    };
    use fs_ext4::block_io::BlockDevice;
    use fs_ext4::features::FsFlavor;
    use fs_ext4::mkfs::{FormatOptions, format_filesystem_with_options};
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    const PAGE_SIZE: usize = 4096;

    struct SparseDevice {
        size: u64,
        pages: Mutex<BTreeMap<u64, Vec<u8>>>,
    }

    impl SparseDevice {
        fn new(size: u64) -> Self {
            Self {
                size,
                pages: Mutex::new(BTreeMap::new()),
            }
        }

        fn check_bounds(&self, offset: u64, len: usize) -> fs_ext4::error::Result<()> {
            if offset
                .checked_add(len as u64)
                .is_none_or(|end| end > self.size)
            {
                return Err(fs_ext4::error::Error::OutOfBounds);
            }
            Ok(())
        }
    }

    impl BlockDevice for SparseDevice {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> fs_ext4::error::Result<()> {
            self.check_bounds(offset, buf.len())?;
            buf.fill(0);
            let pages = self.pages.lock().unwrap();
            let mut position = offset;
            let mut remaining = buf;
            while !remaining.is_empty() {
                let page_no = position / PAGE_SIZE as u64;
                let page_offset = (position % PAGE_SIZE as u64) as usize;
                let len = remaining.len().min(PAGE_SIZE - page_offset);
                if let Some(page) = pages.get(&page_no) {
                    remaining[..len].copy_from_slice(&page[page_offset..page_offset + len]);
                }
                position += len as u64;
                remaining = &mut remaining[len..];
            }
            Ok(())
        }

        fn write_at(&self, offset: u64, buf: &[u8]) -> fs_ext4::error::Result<()> {
            self.check_bounds(offset, buf.len())?;
            let mut pages = self.pages.lock().unwrap();
            let mut position = offset;
            let mut remaining = buf;
            while !remaining.is_empty() {
                let page_no = position / PAGE_SIZE as u64;
                let page_offset = (position % PAGE_SIZE as u64) as usize;
                let len = remaining.len().min(PAGE_SIZE - page_offset);
                let page = pages.entry(page_no).or_insert_with(|| vec![0; PAGE_SIZE]);
                page[page_offset..page_offset + len].copy_from_slice(&remaining[..len]);
                position += len as u64;
                remaining = &remaining[len..];
            }
            Ok(())
        }

        fn size_bytes(&self) -> u64 {
            self.size
        }

        fn is_writable(&self) -> bool {
            true
        }
    }

    #[test]
    fn ext4_min_size_fits_explicit_inode_count_and_data() {
        for block_size in [2048u64, 4096] {
            let group_bytes = 8 * block_size * block_size;
            let data_sizes = [
                0,
                3 * block_size,
                group_bytes - 1,
                group_bytes + 1,
                2 * group_bytes + 5 * block_size,
            ];
            for data_size in data_sizes {
                let size = ext4_min_size(data_size, block_size);
                let dev = Arc::new(SparseDevice::new(size));
                let options = FormatOptions {
                    inodes_count: Some(ext4_inodes_count(size, block_size)),
                    ..FormatOptions::new(FsFlavor::Ext4)
                };
                format_filesystem_with_options(
                    &*dev,
                    None,
                    None,
                    size,
                    block_size as u32,
                    &options,
                )
                .unwrap_or_else(|e| {
                    panic!("format failed for {block_size}-byte blocks and {data_size} data bytes: {e:?}")
                });

                let fs = fs_ext4::fs::Filesystem::mount(dev).unwrap();
                assert!(
                    fs.sb.free_blocks_count >= data_size.div_ceil(block_size),
                    "{block_size}-byte blocks, {data_size} data bytes: only {} free blocks",
                    fs.sb.free_blocks_count
                );
                assert!(
                    fs.sb.free_inodes_count >= 8192u32.saturating_sub(fs.sb.first_inode),
                    "{block_size}-byte blocks, {data_size} data bytes: only {} free inodes",
                    fs.sb.free_inodes_count
                );
            }
        }
    }

    #[test]
    fn ext4_capacity_sweep_stays_above_the_minimum() {
        for block_size in [2048u64, 4096] {
            let bpg = ext4_blocks_per_group(block_size);
            let t = ext4_group_meta_blocks(1, ext4_gdt_blocks(2, block_size))
                + 2
                + ext4_inode_table_blocks(8192, block_size)
                + EXT4_MIN_LAST_GROUP_DATA_BLOCKS;
            let in_zone_end = bpg + t - 1;
            let cases = [
                (
                    "inode-count discontinuity",
                    ext4_capacity_blocks(in_zone_end, block_size),
                    Some(in_zone_end),
                ),
                (
                    "before a group boundary",
                    ext4_capacity_blocks(bpg - 1, block_size),
                    None,
                ),
                ("small", 16, None),
                ("multiple groups", 2 * bpg + 5, None),
                ("several groups", 5 * bpg + 123, None),
                ("many groups", 12 * bpg + 2200, None),
            ];

            for (name, need, zone) in cases {
                let s0 = ext4_min_size(need * block_size, block_size) / block_size;
                assert!(
                    ext4_capacity_blocks(s0, block_size) >= need,
                    "{block_size}-byte blocks, {name}: s0={s0} does not fit {need} blocks"
                );
                if let Some(end) = zone {
                    assert!(
                        s0 > end,
                        "{block_size}-byte blocks, {name}: expected minimum above crossing at {end}, got {s0}"
                    );
                }
                let previous = s0 - 1;
                assert!(
                    ext4_capacity_blocks(previous, block_size) < need
                        || ext4_capacity_blocks(
                            ext4_next_inode_count_crossing(previous, block_size),
                            block_size
                        ) < need,
                    "{block_size}-byte blocks, {name}: {previous} blocks is already valid for all larger sizes"
                );
                let sweep_end = s0 + bpg + t + 200;
                for size_blocks in s0..=sweep_end {
                    assert!(
                        ext4_capacity_blocks(size_blocks, block_size) >= need,
                        "{block_size}-byte blocks, {name}: size {size_blocks} holds {} of {need} needed blocks",
                        ext4_capacity_blocks(size_blocks, block_size)
                    );
                }
            }
        }
    }

    #[test]
    fn ext4_superblock_group_count_matches_group_predicate() {
        for group_count in 0..1024 {
            assert_eq!(
                ext4_superblock_group_count(group_count),
                (0..group_count)
                    .filter(|&group| super::group_has_super(group))
                    .count() as u64,
                "{group_count} groups"
            );
        }
    }

    #[test]
    fn ext4_min_size_handles_four_tib_volumes() {
        let data_size = 4 * 1024 * 1024 * 1024 * 1024u64;
        for block_size in [2048u64, 4096] {
            let need = data_size.div_ceil(block_size);
            let size_blocks = ext4_min_size(data_size, block_size) / block_size;
            assert!(
                ext4_capacity_blocks(size_blocks, block_size) >= need,
                "{block_size}-byte blocks: {size_blocks} blocks do not fit {need} data blocks"
            );
            let crossing = ext4_next_inode_count_crossing(size_blocks, block_size);
            assert!(
                ext4_capacity_blocks(crossing, block_size) >= need,
                "{block_size}-byte blocks: next crossing at {crossing} holds only {} of {need} data blocks",
                ext4_capacity_blocks(crossing, block_size)
            );
        }
    }

    #[test]
    fn ext4_capacity_matches_formatter_free_blocks() {
        for block_size in [2048u64, 4096] {
            let bpg = ext4_blocks_per_group(block_size);
            let keep_threshold = ext4_group_meta_blocks(1, ext4_gdt_blocks(2, block_size))
                + 2
                + ext4_inode_table_blocks(4096, block_size)
                + EXT4_MIN_LAST_GROUP_DATA_BLOCKS;
            let drop_threshold = ext4_group_meta_blocks(1, ext4_gdt_blocks(2, block_size))
                + 2
                + ext4_inode_table_blocks(8192, block_size)
                + EXT4_MIN_LAST_GROUP_DATA_BLOCKS;
            let sizes = [
                ext4_min_size(0, block_size) / block_size,
                bpg - 1,
                bpg,
                bpg + 1,
                bpg + keep_threshold,
                bpg + drop_threshold - 1,
                bpg + drop_threshold,
                bpg + drop_threshold + 1,
                2 * bpg + 1,
            ];
            for size_blocks in sizes {
                let size = size_blocks * block_size;
                let dev = Arc::new(SparseDevice::new(size));
                let options = FormatOptions {
                    inodes_count: Some(ext4_inodes_count(size, block_size)),
                    ..FormatOptions::new(FsFlavor::Ext4)
                };
                format_filesystem_with_options(
                    &*dev,
                    None,
                    None,
                    size,
                    block_size as u32,
                    &options,
                )
                .unwrap_or_else(|e| {
                    panic!(
                        "format failed for {block_size}-byte blocks and {size_blocks} blocks: {e:?}"
                    )
                });
                let fs = fs_ext4::fs::Filesystem::mount(dev).unwrap();
                assert_eq!(
                    fs.sb.free_blocks_count,
                    ext4_capacity_blocks(size_blocks, block_size),
                    "{block_size}-byte blocks, {size_blocks} blocks"
                );
            }
        }
    }

    #[test]
    fn ext4_partition_slack_keeps_data_with_a_short_extra_group() {
        for block_size in [2048u64, 4096] {
            let bpg = ext4_blocks_per_group(block_size);
            let gdt_blocks = ext4_gdt_blocks(1, block_size);
            let one_group_overhead = ext4_group_meta_blocks(0, gdt_blocks)
                + 2
                + ext4_inode_table_blocks(8192, block_size)
                + 1
                + ext4_lost_found_blocks(block_size);
            let data_blocks = bpg - 10 - one_group_overhead;
            let data_size = data_blocks * block_size;
            let min_size = ext4_min_size(data_size, block_size);
            assert_eq!(min_size / block_size, bpg - 10);

            for added_blocks in [0, 1, 10, 11, 20, 30, 70, 110, 410] {
                let size = min_size + added_blocks * block_size;
                let dev = Arc::new(SparseDevice::new(size));
                let options = FormatOptions {
                    inodes_count: Some(ext4_inodes_count(size, block_size)),
                    ..FormatOptions::new(FsFlavor::Ext4)
                };
                format_filesystem_with_options(
                    &*dev,
                    None,
                    None,
                    size,
                    block_size as u32,
                    &options,
                )
                .unwrap_or_else(|e| {
                    panic!(
                        "format failed for {block_size}-byte blocks with {added_blocks} added blocks: {e:?}"
                    )
                });

                let fs = fs_ext4::fs::Filesystem::mount(dev).unwrap();
                assert!(
                    fs.sb.free_blocks_count >= data_blocks,
                    "{block_size}-byte blocks, {added_blocks} added blocks: only {} free blocks for {data_blocks} data blocks",
                    fs.sb.free_blocks_count
                );
                assert!(
                    fs.sb.free_inodes_count >= 8192u32.saturating_sub(fs.sb.first_inode),
                    "{block_size}-byte blocks, {added_blocks} added blocks: only {} free inodes",
                    fs.sb.free_inodes_count
                );
            }
        }
    }
}
