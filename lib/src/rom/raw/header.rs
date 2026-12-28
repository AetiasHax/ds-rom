use std::{fmt::Display, mem::size_of};

use bitfield_struct::bitfield;
use bytemuck::{Pod, Zeroable};
use serde::{Deserialize, Serialize};
use serde_big_array::BigArray;
use snafu::{Backtrace, Snafu};

use crate::{
    crypto::modcrypt::Modcrypt,
    error::{DataOutOfBoundsError, OverflowError, SliceCastError, handle_pod_cast},
    rom::Logo,
    str::{AsciiArray, BlobSize},
};

/// The DS and DSi ROM region ends in the header are counted in these units.
pub const DSI_REGION_UNIT: u32 = 0x80000;

/// ROM header.
#[repr(C)]
#[derive(Clone, Copy, Serialize)]
pub struct Header {
    /// Short game title, normally in uppercase letters.
    pub title: AsciiArray<12>,
    /// 4-character game code in uppercase letters.
    pub gamecode: AsciiArray<4>,
    /// 2-character maker code, normally "01".
    pub makercode: AsciiArray<2>,
    /// Unit code, depends on which platform (DS, DSi) this game is for.
    pub unitcode: u8,
    /// Encryption seed select.
    pub seed_select: u8,
    /// ROM capacity, powers of two starting from 128kB.
    pub capacity: Capacity,
    /// Reserved, zero.
    #[serde(skip_serializing_if = "array_is_zero")]
    pub reserved0: [u8; 7],
    /// DSi-specific flags.
    pub dsi_flags: DsiFlags,
    /// Flags for both DS and DSi.
    pub ds_flags: DsFlags,
    /// ROM version, usually zero.
    pub rom_version: u8,
    /// Autostart, can skip "Health and Safety" screen.
    pub autostart: u8,
    /// ARM9 program offset.
    pub arm9: ProgramOffset,
    /// ARM7 program offset.
    pub arm7: ProgramOffset,
    /// File Name Table (FNT) offset.
    pub file_names: TableOffset,
    /// File Allocation Table (FAT) offset.
    pub file_allocs: TableOffset,
    /// ARM9 overlay table offset.
    pub arm9_overlays: TableOffset,
    /// ARM7 overlay table offset.
    pub arm7_overlays: TableOffset,
    /// Port 0x40001a4 setting for normal commands.
    pub normal_cmd_setting: u32,
    /// Port 0x40001a4 setting for KEY1 commands.
    pub key1_cmd_setting: u32,
    /// Banner offset.
    pub banner_offset: u32,
    /// CRC checksum of ARM9 secure area.
    pub secure_area_crc: u16,
    /// Delay to wait for secure area.
    pub secure_area_delay: Delay,
    /// ARM9 autoload callback.
    pub arm9_autoload_callback: u32,
    /// ARM7 autoload callback.
    pub arm7_autoload_callback: u32,
    /// Can be set to encrypted "NmMdOnly" to disable secure area de/encryption.
    pub secure_area_disable: u64,
    /// Total ROM size. If this is a DSi game, this value excludes the DSi area.
    pub rom_size_ds: u32,
    /// Size of header, always 0x4000.
    pub header_size: u32,
    /// ARM9 build info offset, see [`super::BuildInfo`].
    pub arm9_build_info_offset: u32,
    /// ARM7 build info offset, see [`super::BuildInfo`].
    pub arm7_build_info_offset: u32,
    /// DS ROM region end in multiples of 0x80000. Zero for non-DSi games.
    pub ds_rom_region_end: u16,
    /// DSi ROM region end in multiples of 0x80000. Zero for non-DSi games.
    pub dsi_rom_region_end: u16,
    /// NAND end of ROM area in multiples of 0x20000 (0x80000 on DSi).
    pub rom_nand_end: u16,
    /// NAND end of RW area in multiples of 0x20000 (0x80000 on DSi).
    pub rw_nand_end: u16,
    /// Reserved, zero.
    #[serde(skip_serializing_if = "array_is_zero")]
    pub reserved1: [u8; 0x18],
    /// Reserved, zero.
    #[serde(skip_serializing_if = "array_is_zero")]
    pub reserved2: [u8; 0x10],
    /// Compressed logo, see [`Logo`].
    #[serde(with = "BigArray")]
    pub logo: [u8; 0x9c],
    /// CRC checksum of [`Self::logo`].
    pub logo_crc: u16,
    /// CRC checksum of everything before this member.
    pub header_crc: u16,
    /// Debug ROM offset, only for debug builds.
    pub debug_rom_offset: u32,
    /// Debug ROM size, only for debug builds.
    pub debug_size: u32,
    /// Debug RAM address, only for debug builds.
    pub debug_ram_addr: u32,
    /// Reserved, zero
    #[serde(skip_serializing_if = "array_is_zero")]
    pub reserved3: [u8; 4],
    /// Reserved, zero
    #[serde(skip_serializing_if = "array_is_zero")]
    pub reserved4: [u8; 0x10],
    // The below fields only exists on games released after the DSi, and are otherwise zero.
    /// MBK1 to MBK5
    pub memory_banks_wram: [u32; 5],
    /// MBK6 to MBK8
    pub memory_banks_arm9: [u32; 3],
    /// MBK6 to MBK8
    pub memory_banks_arm7: [u32; 3],
    /// MBK9
    pub memory_bank_9: u32,
    /// Region flags.
    pub region_flags: RegionFlags,
    /// Access control.
    pub access_control: AccessControl,
    /// ARM7 SCFG_EXT7 setting.
    pub arm7_scfg_ext7_setting: u32,
    /// DSi-exclusive flags.
    pub dsi_flags_2: DsiFlags2,
    /// ARM9i program offset.
    pub arm9i: ProgramOffset,
    /// ARM7i program offset.
    pub arm7i: ProgramOffset,
    /// DS area digest range.
    pub digest_ds_area: TableOffset,
    /// DSi area digest range.
    pub digest_dsi_area: TableOffset,
    /// Digest sector hashtable offset.
    pub digest_sector_hashtable: TableOffset,
    /// Digest block hashtable offset.
    pub digest_block_hashtable: TableOffset,
    /// Digest sector size.
    pub digest_sector_size: u32,
    /// Digest sector count.
    pub digest_sector_count: u32,
    /// Banner size.
    pub banner_size: u32,
    /// SD/MMC size of shared2/0000 file
    pub sd_shared2_0000_size: u8,
    /// SD/MMC size of shared2/0001 file
    pub sd_shared2_0001_size: u8,
    /// EULA version.
    pub eula_version: u8,
    /// Use age ratings.
    pub use_ratings: bool,
    /// Total ROM size, including DSi area.
    pub rom_size_dsi: u32,
    /// SD/MMC size of shared/0002 file
    pub sd_shared2_0002_size: u8,
    /// SD/MMC size of shared/0003 file
    pub sd_shared2_0003_size: u8,
    /// SD/MMC size of shared/0004 file
    pub sd_shared2_0004_size: u8,
    /// SD/MMC size of shared/0005 file
    pub sd_shared2_0005_size: u8,
    /// ARM9i build info offset.
    pub arm9i_build_info_offset: u32,
    /// ARM7i build info offset.
    pub arm7i_build_info_offset: u32,
    /// ARM9i modcrypt area offset.
    pub modcrypt_area_1: TableOffset,
    /// ARM7i modcrypt area offset.
    pub modcrypt_area_2: TableOffset,
    /// Same as [`Self::gamecode`] but byte reversed.
    pub gamecode_rev: AsciiArray<4>,
    /// File type.
    pub file_type: u32,
    /// SD/MMC public.sav file size.
    pub sd_public_sav_size: u32,
    /// SD/MMC private.sav file size.
    pub sd_private_sav_size: u32,
    /// Reserved, zero.
    #[serde(with = "BigArray", skip_serializing_if = "array_is_zero")]
    pub reserved5: [u8; 0xb0],
    /// Age ratings.
    pub age_ratings: [u8; 0x10],
    /// SHA1-HMAC of ARM9 program including secure area.
    #[serde(skip_serializing_if = "array_is_zero")]
    pub sha1_hmac_arm9_with_secure_area: [u8; 0x14],
    /// SHA1-HMAC of ARM7 program.
    #[serde(skip_serializing_if = "array_is_zero")]
    pub sha1_hmac_arm7: [u8; 0x14],
    /// SHA1-HMAC of digest section.
    #[serde(skip_serializing_if = "array_is_zero")]
    pub sha1_hmac_digest: [u8; 0x14],
    /// SHA1-HMAC of banner.
    #[serde(skip_serializing_if = "array_is_zero")]
    pub sha1_hmac_banner: [u8; 0x14],
    /// SHA1-HMAC of decrypted ARM9i.
    #[serde(skip_serializing_if = "array_is_zero")]
    pub sha1_hmac_arm9i: [u8; 0x14],
    /// SHA1-HMAC of decrypted ARM7i.
    #[serde(skip_serializing_if = "array_is_zero")]
    pub sha1_hmac_arm7i: [u8; 0x14],
    /// Unknown SHA1-HMAC, defined by some games.
    #[serde(skip_serializing_if = "array_is_zero")]
    pub sha1_hmac_unk1: [u8; 0x14],
    /// Unknown SHA1-HMAC, defined by some games.
    #[serde(skip_serializing_if = "array_is_zero")]
    pub sha1_hmac_unk2: [u8; 0x14],
    /// SHA1-HMAC of ARM9 program excluding secure area.
    #[serde(skip_serializing_if = "array_is_zero")]
    pub sha1_hmac_arm9: [u8; 0x14],
    /// Reserved, zero.
    #[serde(with = "BigArray", skip_serializing_if = "array_is_zero")]
    pub reserved6: [u8; 0xa4c],
    /// Used for passing arguments in debug environment.
    #[serde(with = "BigArray", skip_serializing_if = "array_is_zero")]
    pub debug_args: [u8; 0x180],
    /// RSA-SHA1 signature up to [`Self::debug_args`].
    #[serde(with = "BigArray")]
    pub rsa_sha1: [u8; 0x80],
    /// Unreadable section of physical cartridges. Non-zero for dumps from Wii U Virtual Console
    /// titles.
    #[serde(with = "BigArray", skip_serializing_if = "array_is_zero")]
    pub padding: [u8; 0x3000],
}

fn array_is_zero(array: &[u8]) -> bool {
    array.iter().all(|&x| x == 0)
}

unsafe impl Zeroable for Header {}
unsafe impl Pod for Header {}

/// Errors related to [`Header`].
#[derive(Debug, Snafu)]
pub enum RawHeaderError {
    /// Occurs when the input is too small to contain a header.
    #[snafu(display("expected {expected:#x} bytes for header but had only {actual:#x}:\n{backtrace}"))]
    DataTooSmall {
        /// Expected size.
        expected: usize,
        /// Actual input size.
        actual: usize,
        /// Backtrace to the source of the error.
        backtrace: Backtrace,
    },
    /// See [`SliceCastError`].
    #[snafu(transparent)]
    SliceCast {
        /// Source error.
        source: SliceCastError,
    },
    /// See [`OverflowError`].
    #[snafu(transparent)]
    Overflow {
        /// Source error.
        source: OverflowError,
    },
    /// See [`DataOutOfBoundsError`]
    #[snafu(transparent)]
    DataOutOfBounds {
        /// Source error.
        source: DataOutOfBoundsError,
    },
}

impl Header {
    /// Returns the version of this [`Header`].
    pub fn version(&self) -> HeaderVersion {
        if self.has_dsi_fields() {
            HeaderVersion::Dsi
        } else if self.dsi_flags_2.0 != 0 {
            HeaderVersion::DsPostDsi
        } else {
            HeaderVersion::Original
        }
    }

    /// Returns whether this ROM has a DSi area, which holds the ARM9i/ARM7i programs and the digest tables.
    pub fn has_dsi_area(&self) -> bool {
        self.unitcode & 2 != 0 && self.arm9i.size != 0
    }

    /// Returns whether this header contains DSi-specific fields.
    pub fn has_dsi_fields(&self) -> bool {
        self.dsi_flags.dsi_title()
    }

    /// Returns a [`Modcrypt`] instance using values from this [`Header`].
    pub fn modcrypt(&self) -> Option<Modcrypt> {
        if !self.dsi_flags.modcrypted() {
            None
        } else if self.dsi_flags.modcrypt_debug_key() || self.dsi_flags_2.developer_app() {
            #[allow(clippy::indexing_slicing)] // header is more than 16 bytes
            #[allow(clippy::unwrap_used, clippy::unwrap_in_result)] // as_array will never return None
            let header_start = bytemuck::bytes_of(self)[0..16].as_array().unwrap();
            Some(Modcrypt::debug(header_start))
        } else {
            Some(Modcrypt::retail(self.gamecode.0, &self.sha1_hmac_arm9i))
        }
    }

    /// Returns whether the first Modcrypt area covers the ARM9 program, as opposed to the ARM9i program.
    pub fn arm9_modcrypted(&self) -> bool {
        self.dsi_flags.modcrypted() && self.modcrypt_area_1.size != 0 && self.modcrypt_area_1.offset == self.arm9.offset
    }

    /// Returns the DSi region start offset.
    pub fn dsi_region_start(&self) -> Result<u32, RawHeaderError> {
        #[allow(clippy::arithmetic_side_effects)] // 16x20-bit multiplication fits in 64 bits
        Ok(u32::try_from(self.ds_rom_region_end as u64 * DSI_REGION_UNIT as u64)
            .map_err(|_| OverflowError::new("DSi region start"))?)
    }

    fn check_size(data: &'_ [u8]) -> Result<(), RawHeaderError> {
        let size = size_of::<Self>();
        if data.len() < size {
            DataTooSmallSnafu { expected: size, actual: data.len() }.fail()
        } else {
            Ok(())
        }
    }

    /// Reinterprets a `&[u8]` as a reference to [`Header`].
    ///
    /// # Errors
    ///
    /// This function will return an error if the input is too small or not aligned enough.
    pub fn borrow_from_slice(data: &'_ [u8]) -> Result<&'_ Self, RawHeaderError> {
        let size = size_of::<Self>();
        Self::check_size(data)?;
        let addr = data as *const [u8] as *const () as usize;
        #[allow(clippy::indexing_slicing)] // checked by check_size
        Ok(handle_pod_cast(bytemuck::try_from_bytes(&data[..size]), addr)?)
    }

    /// Reinterprets a `&mut [u8]` as a mutable reference to [`Header`].
    ///
    /// # Errors
    ///
    /// This function will return an error if the input is too small or not aligned enough.
    pub fn borrow_from_slice_mut(data: &'_ mut [u8]) -> Result<&'_ mut Self, RawHeaderError> {
        let size = size_of::<Self>();
        Self::check_size(data)?;
        let addr = data as *const [u8] as *const () as usize;
        #[allow(clippy::indexing_slicing)] // checked by check_size
        Ok(handle_pod_cast(bytemuck::try_from_bytes_mut(&mut data[..size]), addr)?)
    }

    /// Creates a [`DisplayHeader`] which implements [`Display`].
    pub fn display(&self, indent: usize) -> DisplayHeader<'_> {
        DisplayHeader { header: self, indent }
    }
}

/// Can be used to display values inside [`Header`].
pub struct DisplayHeader<'a> {
    header: &'a Header,
    indent: usize,
}

impl Display for DisplayHeader<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let i = " ".repeat(self.indent);
        let header = &self.header;
        writeln!(f, "{i}Header version .......... : {}", header.version())?;
        writeln!(f, "{i}Title ................... : {}", header.title)?;
        writeln!(f, "{i}Gamecode ................ : {}", header.gamecode)?;
        writeln!(f, "{i}Makercode ............... : {}", header.makercode)?;
        writeln!(f, "{i}Unitcode ................ : {}", header.unitcode)?;
        writeln!(f, "{i}DS flags ................ : {}", header.ds_flags)?;
        writeln!(f, "{i}DSi flags ............... : {}", header.dsi_flags)?;
        writeln!(f, "{i}Capacity ................ : {}", header.capacity)?;
        writeln!(f, "{i}ROM size (DS) ........... : {} ({:#x})", BlobSize(header.rom_size_ds as usize), header.rom_size_ds)?;
        writeln!(f, "{i}ROM version ............. : {}", header.rom_version)?;
        write!(f, "{i}ARM9 program\n{}", header.arm9.display(self.indent.saturating_add(2)))?;
        writeln!(f, "{i}ARM9 autoload callback .. : {:#x}", header.arm9_autoload_callback)?;
        writeln!(f, "{i}ARM9 build info offset .. : {:#x}", header.arm9_build_info_offset)?;
        write!(f, "{i}ARM7 program\n{}", header.arm7.display(self.indent.saturating_add(2)))?;
        writeln!(f, "{i}ARM7 autoload callback .. : {:#x}", header.arm7_autoload_callback)?;
        writeln!(f, "{i}ARM7 build info offset .. : {:#x}", header.arm7_build_info_offset)?;
        write!(f, "{i}File name table\n{}", header.file_names.display(self.indent.saturating_add(2)))?;
        write!(f, "{i}File allocation table\n{}", header.file_allocs.display(self.indent.saturating_add(2)))?;
        writeln!(f, "{i}Banner\n{i}  Offset: {:#x}", header.banner_offset)?;
        writeln!(f, "{i}Normal cmd setting ...... : {:#x}", header.normal_cmd_setting)?;
        writeln!(f, "{i}KEY1 cmd setting ........ : {:#x}", header.key1_cmd_setting)?;
        writeln!(f, "{i}Seed select ............. : {:#x}", header.seed_select)?;
        writeln!(f, "{i}Autostart ............... : {:#x}", header.autostart)?;
        writeln!(f, "{i}Secure area disable ..... : {:#x}", header.secure_area_disable)?;
        writeln!(f, "{i}Secure area delay ....... : {} ({:#x})", header.secure_area_delay, header.secure_area_delay.0)?;
        writeln!(f, "{i}Secure area CRC ......... : {:#x}", header.secure_area_crc)?;
        writeln!(f, "{i}Logo CRC ................ : {:#x}", header.logo_crc)?;
        writeln!(f, "{i}Header CRC .............. : {:#x}", header.header_crc)?;
        write!(f, "{i}Logo .................... : ")?;
        match Logo::decompress(&self.header.logo) {
            Ok(logo) => writeln!(f, "\n{logo}")?,
            Err(_) => writeln!(f, "Failed to decompress")?,
        };
        writeln!(f, "{i}DS ROM region end ....... : {:#x}", header.ds_rom_region_end)?;
        writeln!(f, "{i}DSi ROM region end ...... : {:#x}", header.dsi_rom_region_end)?;
        writeln!(f, "{i}ROM NAND end ............ : {:#x}", header.rom_nand_end)?;
        writeln!(f, "{i}RW NAND end ............. : {:#x}", header.rw_nand_end)?;
        writeln!(f, "{i}Debug ROM offset ........ : {:#x}", header.debug_rom_offset)?;
        writeln!(f, "{i}Debug size .............. : {:#x}", header.debug_size)?;
        writeln!(f, "{i}Debug RAM address ....... : {:#x}", header.debug_ram_addr)?;
        writeln!(f, "{i}Header size ............. : {:#x}", header.header_size)?;
        if header.has_dsi_fields() {
            let next_indent = self.indent.saturating_add(2);
            writeln!(f, "{i}ARM9i program\n{}", header.arm9i.display(next_indent))?;
            writeln!(f, "{i}ARM9i build info offset : {:#x}", header.arm9i_build_info_offset)?;
            writeln!(f, "{i}ARM9i modcrypt area\n{}", header.modcrypt_area_1.display(next_indent))?;
            writeln!(f, "{i}ARM7i program\n{}", header.arm7i.display(next_indent))?;
            writeln!(f, "{i}ARM7i build info offset : {:#x}", header.arm7i_build_info_offset)?;
            writeln!(f, "{i}ARM7i modcrypt area\n{}", header.modcrypt_area_2.display(next_indent))?;
            writeln!(f, "{i}DS area digest range\n{}", header.digest_ds_area.display(next_indent))?;
            writeln!(f, "{i}DSi area digest range\n{}", header.digest_dsi_area.display(next_indent))?;
            writeln!(f, "{i}Digest sector hashtable\n{}", header.digest_sector_hashtable.display(next_indent))?;
            writeln!(f, "{i}Digest block hashtable\n{}", header.digest_block_hashtable.display(next_indent))?;
            writeln!(f, "{i}Digest sector size .... : {:#x}", header.digest_sector_size)?;
            writeln!(f, "{i}Digest sector count ... : {}", header.digest_sector_count)?;
            writeln!(f, "{i}Total ROM size ........ : {:#x}", header.rom_size_dsi)?;

            writeln!(f, "{i}ARM9 SHA1-HMAC ........ : {:x?}", header.sha1_hmac_arm9)?;
            writeln!(f, "{i}  Including secure area . : {:x?}", header.sha1_hmac_arm9_with_secure_area)?;
            writeln!(f, "{i}ARM7 SHA1-HMAC ........ : {:x?}", header.sha1_hmac_arm7)?;
            writeln!(f, "{i}Digest SHA1-HMAC ...... : {:x?}", header.sha1_hmac_digest)?;
            writeln!(f, "{i}Banner SHA1-HMAC ...... : {:x?}", header.sha1_hmac_banner)?;
            writeln!(f, "{i}ARM9i SHA1-HMAC ....... : {:x?}", header.sha1_hmac_arm9i)?;
            writeln!(f, "{i}ARM7i SHA1-HMAC ....... : {:x?}", header.sha1_hmac_arm7i)?;
            writeln!(f, "{i}Unknown SHA1-HMAC 1 ... : {:x?}", header.sha1_hmac_unk1)?;
            writeln!(f, "{i}Unknown SHA1-HMAC 2 ... : {:x?}", header.sha1_hmac_unk2)?;

            writeln!(f, "{i}Region flags .......... : {}", header.region_flags)?;
            writeln!(f, "{i}Access control ........ : {}", header.access_control)?;
            writeln!(f, "{i}ARM7 SCFG_EXT7 ........ : {}", header.arm7_scfg_ext7_setting)?;
            writeln!(f, "{i}DSi flags 2 ........... : {}", header.dsi_flags_2)?;

            writeln!(f, "{i}Memory banks WRAM ..... : {:x?}", header.memory_banks_wram)?;
            writeln!(f, "{i}Memory banks ARM9 ..... : {:x?}", header.memory_banks_arm9)?;
            writeln!(f, "{i}Memory banks ARM7 ..... : {:x?}", header.memory_banks_arm7)?;
            writeln!(f, "{i}Memory bank 9 ......... : {:#x}", header.memory_bank_9)?;

            writeln!(f, "{i}Banner size ........... : {:#x}", header.banner_size)?;
            writeln!(f, "{i}shared2/0000 size ..... : {:#x}", header.sd_shared2_0000_size)?;
            writeln!(f, "{i}shared2/0001 size ..... : {:#x}", header.sd_shared2_0001_size)?;
            writeln!(f, "{i}shared2/0002 size ..... : {:#x}", header.sd_shared2_0002_size)?;
            writeln!(f, "{i}shared2/0003 size ..... : {:#x}", header.sd_shared2_0003_size)?;
            writeln!(f, "{i}shared2/0004 size ..... : {:#x}", header.sd_shared2_0004_size)?;
            writeln!(f, "{i}shared2/0005 size ..... : {:#x}", header.sd_shared2_0005_size)?;
            writeln!(f, "{i}public.sav size ....... : {:#x}", header.sd_public_sav_size)?;
            writeln!(f, "{i}private.sav size ...... : {:#x}", header.sd_private_sav_size)?;

            writeln!(f, "{i}EULA version .......... : {}", header.eula_version)?;
            writeln!(f, "{i}Use age ratings ....... : {}", header.use_ratings)?;
            writeln!(f, "{i}Age ratings ........... : {:x?}", header.age_ratings)?;
            writeln!(f, "{i}File type ............. : {}", header.file_type)?;

            writeln!(f, "{i}Debug arguments ....... : {:x?}", header.debug_args)?;

            writeln!(f, "{i}Header RSA-SHA1 ....... : {:x?}", header.rsa_sha1)?;
        }
        Ok(())
    }
}

/// Header version. Used for determining which fields are relevant in the header.
#[derive(PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Clone, Copy)]
pub enum HeaderVersion {
    /// Original, before DSi release.
    Original,
    /// DS game after DSi release but no DSi-specific features used.
    DsPostDsi,
    /// DSi-enhanced or DSi-exclusive game, which has a DSi area.
    Dsi,
}

impl Display for HeaderVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HeaderVersion::Original => write!(f, "Original"),
            HeaderVersion::DsPostDsi => write!(f, "DS after DSi release"),
            HeaderVersion::Dsi => write!(f, "DSi"),
        }
    }
}

/// ROM capacity.
#[derive(Clone, Copy, Serialize)]
pub struct Capacity(pub u8);

impl Capacity {
    /// Calculates the needed capacity from a given ROM size.
    pub fn from_size(size: u32) -> Self {
        #[allow(clippy::arithmetic_side_effects)] // u32::leading_zeros returns at most 32
        let bits = 32 - size.saturating_sub(1).leading_zeros() as u8; // log2, rounded up
        Self(bits.saturating_sub(17))
    }
}

impl Display for Capacity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            0..=2 => write!(f, "{}kB", 128 << self.0),
            #[allow(clippy::arithmetic_side_effects)] // self.0 is at least 3
            3.. => match 1u64.checked_shl(u32::from(self.0 - 3)) {
                Some(megabytes) => write!(f, "{megabytes}MB"),
                None => write!(f, "invalid ({:#x})", self.0),
            },
        }
    }
}

/// DSi-specific flags.
#[bitfield(u8)]
#[derive(Serialize, Deserialize)]
pub struct DsiFlags {
    /// If `true`, the ROM has a DSi area.
    pub dsi_title: bool,
    /// If `true`, the ROM is modcrypted.
    pub modcrypted: bool,
    /// If `true`, use debug key, otherwise retail key.
    pub modcrypt_debug_key: bool,
    /// Disable debug?
    pub disable_debug: bool,
    /// Reserved, zero.
    #[bits(4)]
    pub reserved: u8,
}

macro_rules! write_flag {
    ($f:ident, $comma:ident, $flag:expr, $name:literal) => {
        #[allow(unused_assignments)]
        if $flag {
            if $comma {
                write!($f, ", ")?;
            }
            write!($f, $name)?;
            $comma = true;
        }
    };
}

impl Display for DsiFlags {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.0 == 0x00 {
            write!(f, "Normal")
        } else {
            let mut comma = false;
            write_flag!(f, comma, self.dsi_title(), "DSi title");
            write_flag!(f, comma, self.modcrypted(), "Modcrypted");
            write_flag!(f, comma, self.modcrypt_debug_key(), "Modcrypt debug key");
            write_flag!(f, comma, self.disable_debug(), "Disable debug");
            Ok(())
        }
    }
}

/// Flags for both DS and DSi.
#[bitfield(u8)]
#[derive(Serialize, Deserialize)]
pub struct DsFlags {
    /// Permit jump.
    permit_jump: bool,
    /// Permit tmpjump.
    permit_tmpjump: bool,
    /// Reserved, zero.
    #[bits(4)]
    reserved: u8,
    /// Released in Korea if `true`.
    korea_region: bool,
    /// Released in China if `true`.
    china_region: bool,
}

impl Display for DsFlags {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.0 == 0x00 {
            write!(f, "Normal")
        } else {
            let mut comma = false;
            write_flag!(f, comma, self.china_region(), "China");
            write_flag!(f, comma, self.korea_region(), "Korea");
            write_flag!(f, comma, self.permit_jump(), "Permit jump");
            write_flag!(f, comma, self.permit_tmpjump(), "Permit tmpjump");
            Ok(())
        }
    }
}

/// Program offset, used for ARM9, ARM7, ARM9i and ARM7i.
#[repr(C)]
#[derive(Clone, Copy, Zeroable, Pod, Default, Serialize)]
pub struct ProgramOffset {
    /// ROM offset to start of program.
    pub offset: u32,
    /// Entrypoint function address.
    pub entry: u32,
    /// Base RAM address.
    pub base_addr: u32,
    /// Program size in the ROM.
    pub size: u32,
}

impl ProgramOffset {
    /// Creates a [`DisplayProgramOffset`] which implements [`Display`].
    pub fn display(&self, indent: usize) -> DisplayProgramOffset<'_> {
        DisplayProgramOffset { offset: self, indent }
    }
}

/// Can be used to display values inside [`ProgramOffset`].
pub struct DisplayProgramOffset<'a> {
    offset: &'a ProgramOffset,
    indent: usize,
}

impl Display for DisplayProgramOffset<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let i = " ".repeat(self.indent);
        let offset = &self.offset;
        writeln!(f, "{i}Offset ........ : {:#x}", offset.offset)?;
        writeln!(f, "{i}Entrypoint .... : {:#x}", offset.entry)?;
        writeln!(f, "{i}Base address .. : {:#x}", offset.base_addr)?;
        writeln!(f, "{i}Size .......... : {:#x}", offset.size)?;
        Ok(())
    }
}

/// Offset to a table in the ROM.
#[repr(C)]
#[derive(Clone, Copy, Zeroable, Pod, Default, Serialize)]
pub struct TableOffset {
    /// ROM offset to start of table.
    pub offset: u32,
    /// Table size in the ROM.
    pub size: u32,
}

impl TableOffset {
    /// Creates a [`DisplayTableOffset`] which implements [`Display`].
    pub fn display(&self, indent: usize) -> DisplayTableOffset<'_> {
        DisplayTableOffset { offset: self, indent }
    }
}

/// Can be used to display values inside [`TableOffset`].
pub struct DisplayTableOffset<'a> {
    offset: &'a TableOffset,
    indent: usize,
}

impl Display for DisplayTableOffset<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let i = " ".repeat(self.indent);
        let offset = &self.offset;
        writeln!(f, "{i}Offset .. : {:#x}", offset.offset)?;
        writeln!(f, "{i}Size .... : {:#x}", offset.size)?;
        Ok(())
    }
}

/// Secure area delay.
#[derive(Clone, Copy, Serialize, Deserialize, Default)]
pub struct Delay(pub u16);

impl Display for Delay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:.1}ms", self.0 as f32 / 131.072)
    }
}

/// Region flags, only used in DSi titles.
#[bitfield(u32)]
#[derive(Serialize, Deserialize)]
pub struct RegionFlags {
    japan: bool,
    usa: bool,
    europe: bool,
    australia: bool,
    china: bool,
    korea: bool,
    #[bits(26)]
    reserved: u32,
}

impl Display for RegionFlags {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.0 == 0x00 {
            write!(f, "None")
        } else if self.0 == 0xffffffff {
            write!(f, "Region free")
        } else {
            let mut comma = false;
            write_flag!(f, comma, self.japan(), "Japan");
            write_flag!(f, comma, self.usa(), "USA");
            write_flag!(f, comma, self.europe(), "Europe");
            write_flag!(f, comma, self.australia(), "Australia");
            write_flag!(f, comma, self.china(), "China");
            write_flag!(f, comma, self.korea(), "Korea");
            Ok(())
        }
    }
}

/// Access control flags.
#[bitfield(u32)]
#[derive(Serialize, Deserialize)]
pub struct AccessControl {
    common_client_key: bool,
    aes_slot_b: bool,
    aes_slot_c: bool,
    sd_card: bool,
    nand_access: bool,
    card_power_on: bool,
    shared2_file: bool,
    sign_jpeg_for_launcher: bool,
    card_ds_mode: bool,
    ssl_client_cert: bool,
    sign_jpeg_for_user: bool,
    photo_read: bool,
    photo_write: bool,
    sd_card_read: bool,
    sd_card_write: bool,
    card_save_read: bool,
    card_save_write: bool,
    #[bits(14)]
    reserved: u32,
    debugger_common_client_key: bool,
}

impl Display for AccessControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut comma = false;
        write_flag!(f, comma, self.common_client_key(), "Common client key");
        write_flag!(f, comma, self.aes_slot_b(), "AES slot B");
        write_flag!(f, comma, self.aes_slot_c(), "AES slot C");
        write_flag!(f, comma, self.sd_card(), "SD card");
        write_flag!(f, comma, self.nand_access(), "NAND access");
        write_flag!(f, comma, self.card_power_on(), "Card power on");
        write_flag!(f, comma, self.shared2_file(), "shared2 file");
        write_flag!(f, comma, self.sign_jpeg_for_launcher(), "Sign JPEG for launcher");
        write_flag!(f, comma, self.card_ds_mode(), "Card DS mode");
        write_flag!(f, comma, self.ssl_client_cert(), "SSL client cert");
        write_flag!(f, comma, self.sign_jpeg_for_user(), "Sign JPEG for user");
        write_flag!(f, comma, self.photo_read(), "Photo read");
        write_flag!(f, comma, self.photo_write(), "Photo write");
        write_flag!(f, comma, self.sd_card_read(), "SD card read");
        write_flag!(f, comma, self.sd_card_write(), "SD card write");
        write_flag!(f, comma, self.card_save_read(), "Card save read");
        write_flag!(f, comma, self.card_save_write(), "Card save write");
        write_flag!(f, comma, self.debugger_common_client_key(), "Debugger common client key");
        Ok(())
    }
}

/// DSi-specific flags.
#[bitfield(u32)]
#[derive(Serialize, Deserialize)]
pub struct DsiFlags2 {
    /// Touchscreen/Sound Controller (TSC) in DSi (true) or DS (false) mode
    pub tsc_dsi_mode: bool,
    pub require_eula_agreement: bool,
    /// If true, use banner.sav to override default banner icon
    pub dynamic_icon: bool,
    /// If true, show Wi-Fi Connection icon in launcher
    pub launcher_wfc_icon: bool,
    /// If true, show DS Wireless icon in launcher
    pub launcher_wireless_icon: bool,
    pub has_icon_sha1: bool,
    pub has_header_rsa: bool,
    pub developer_app: bool,
    #[bits(24)]
    pub reserved: u32,
}

impl Display for DsiFlags2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut comma = false;
        write_flag!(f, comma, self.tsc_dsi_mode(), "TSC in DSi mode");
        write_flag!(f, comma, self.require_eula_agreement(), "Require EULA agreement");
        write_flag!(f, comma, self.dynamic_icon(), "Dynamic banner icon");
        write_flag!(f, comma, self.launcher_wfc_icon(), "WFC icon in launcher");
        write_flag!(f, comma, self.launcher_wireless_icon(), "Wireless icon in launcher");
        write_flag!(f, comma, self.has_icon_sha1(), "Has icon SHA1");
        write_flag!(f, comma, self.has_header_rsa(), "Has header RSA");
        write_flag!(f, comma, self.developer_app(), "Developer app");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacity_from_size() {
        assert_eq!(Capacity::from_size(0).0, 0);
        assert_eq!(Capacity::from_size(0x20000).0, 0);
        assert_eq!(Capacity::from_size(0x20001).0, 1);
        assert_eq!(Capacity::from_size(0x14d000).0, 4);
        assert_eq!(Capacity::from_size(0x200000).0, 4);
        assert_eq!(Capacity::from_size(0x200001).0, 5);
        assert_eq!(Capacity::from_size(u32::MAX).0, 15);
    }

    #[test]
    fn capacity_display() {
        assert_eq!(Capacity(0).to_string(), "128kB");
        assert_eq!(Capacity(2).to_string(), "512kB");
        assert_eq!(Capacity(3).to_string(), "1MB");
        assert_eq!(Capacity(12).to_string(), "512MB");
        assert_eq!(Capacity(66).to_string(), "9223372036854775808MB");
        assert_eq!(Capacity(67).to_string(), "invalid (0x43)");
        assert_eq!(Capacity(0xff).to_string(), "invalid (0xff)");
    }
}
