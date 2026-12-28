use std::{backtrace::Backtrace, borrow::Cow, marker::PhantomData};

use serde::{Deserialize, Serialize};
use snafu::Snafu;

use crate::{
    compress::lz77::{Lz77, Lz77CompressError, Lz77DecompressError},
    error::{DataOutOfBoundsError, OverflowError, slice_data},
    rom::{
        Arm7, Arm9, DsiAutoload, DsiAutoloadError,
        raw::{
            AutoloadInfoEntry, AutoloadInfoLayout, DsiAutoloadInfo, DsiAutoloadInfoError, DsiAutoloadKind, DsiBuildInfo,
            Header, RawDsiBuildInfoError,
        },
    },
    util::private::Sealed,
};

const LZ77: Lz77 = Lz77 {};

/// Offsets and sizes of a DSi-exclusive program, see [`DsiProgram`].
#[derive(Serialize, Deserialize, Clone, Copy, Default)]
pub struct DsiProgramOffsets {
    /// Entrypoint function address.
    pub entry_function: u32,
    /// Base RAM address.
    pub base_address: u32,
    /// Build info offset, relative to the start of the corresponding ARM9/ARM7 program.
    pub build_info_offset: u32,
    /// Number of bytes at the start of the program that are Modcrypted in the ROM. Zero means it's unencrypted.
    #[serde(default)]
    pub modcrypt_size: u32,
}

/// ARM9i or ARM7i program.
#[derive(Clone)]
pub struct DsiProgram<'a, P: DsProgram> {
    data: Cow<'a, [u8]>,
    offsets: DsiProgramOffsets,
    originally_compressed: bool,
    _marker: PhantomData<P>,
}

/// ARM9i program.
pub type Arm9i<'a> = DsiProgram<'a, Arm9<'a>>;
/// ARM7i program.
pub type Arm7i<'a> = DsiProgram<'a, Arm7<'a>>;

/// Errors related to [`DsiProgram::with_autoloads`].
#[derive(Debug, Snafu)]
pub enum DsiProgramError {
    /// See [`DsiBuildInfoError`]
    #[snafu(transparent)]
    DsiBuildInfo {
        /// Source error.
        source: DsiBuildInfoError,
    },
    /// See [`OverflowError`].
    #[snafu(transparent)]
    Overflow {
        /// Source error.
        source: OverflowError,
    },
}

/// Errors related to [`DsiProgram::build_info`] and [`DsiProgram::build_info_mut`].
#[derive(Debug, Snafu)]
pub enum DsiBuildInfoError {
    /// See [`DataOutOfBoundsError`]
    #[snafu(transparent)]
    DataOutOfBounds {
        /// Source error.
        source: DataOutOfBoundsError,
    },
    /// See [`RawDsiBuildInfoError`]
    #[snafu(transparent)]
    RawDsiBuildInfo {
        /// Source error.
        source: RawDsiBuildInfoError,
    },
}

/// Errors related to [`DsiProgram::compress`] and [`DsiProgram::decompress`].
#[derive(Debug, Snafu)]
pub enum DsiProgramCompressError {
    /// See [`DsiBuildInfoError`]
    #[snafu(transparent)]
    DsiBuildInfo {
        /// Source error.
        source: DsiBuildInfoError,
    },
    /// See [`Lz77DecompressError`]
    #[snafu(transparent)]
    Lz77Decompress {
        /// Source error.
        source: Lz77DecompressError,
    },
    /// See [`Lz77CompressError`]
    #[snafu(transparent)]
    Lz77Compress {
        /// Source error.
        source: Lz77CompressError,
    },
    /// See [`OverflowError`].
    #[snafu(transparent)]
    Overflow {
        /// Source error.
        source: OverflowError,
    },
}

/// Errors related to [`DsiProgram::autoload_infos`].
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum DsiProgramAutoloadError {
    /// See [`DsiBuildInfoError`].
    #[snafu(transparent)]
    DsiBuildInfo {
        /// Source error.
        source: DsiBuildInfoError,
    },
    /// Occurs when trying to access autoload blocks while the DSi program is compressed.
    #[snafu(display("DSi program must be decompressed before accessing autoload blocks:\n{backtrace}"))]
    Compressed {
        /// Backtrace to the source of the error.
        backtrace: Backtrace,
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
    /// See [`DsiAutoloadError`]
    #[snafu(transparent)]
    DsiAutoload {
        /// Source error.
        source: DsiAutoloadError,
    },
    /// See [`DsiAutoloadInfoError`]
    #[snafu(transparent)]
    DsiAutoloadInfo {
        /// Source error.
        source: DsiAutoloadInfoError,
    },
}

/// Errors related to [`DsiProgram::code`] and [`DsiProgram::is_blank`].
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum DsiProgramCodeError {
    /// Occurs when trying to access the code while the DSi program is compressed.
    #[snafu(display("DSi program must be decompressed before accessing its code:\n{backtrace}"))]
    Compressed {
        /// Backtrace to the source of the error.
        backtrace: Backtrace,
    },
    /// See [`DsiBuildInfoError`].
    #[snafu(transparent)]
    DsiBuildInfo {
        /// Source error.
        source: DsiBuildInfoError,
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

/// Options for [`DsiProgram::with_autoloads`].
pub struct DsiProgramOptions {
    /// Whether the program was compressed originally.
    pub originally_compressed: bool,
}

impl<'a, P: DsProgram> DsiProgram<'a, P> {
    /// Creates a new [`DsiProgram`] from decrypted data.
    pub fn new<T: Into<Cow<'a, [u8]>>>(
        data: T,
        ds_program: &P,
        offsets: DsiProgramOffsets,
    ) -> Result<Self, DsiBuildInfoError> {
        let mut program = Self { data: data.into(), offsets, originally_compressed: false, _marker: PhantomData };
        program.originally_compressed = program.is_compressed(ds_program)?;
        Ok(program)
    }

    /// Creates a new [`DsiProgram`] from decrypted data.
    pub fn with_autoloads(
        mut data: Vec<u8>,
        ds_program: &mut P,
        autoloads: &[DsiAutoload<P>],
        offsets: DsiProgramOffsets,
        options: DsiProgramOptions,
    ) -> Result<Self, DsiProgramError> {
        let autoload_blocks = (data.len() as u32)
            .checked_add(offsets.base_address)
            .ok_or_else(|| OverflowError::new("DSi autoload blocks offset"))?;

        for autoload in autoloads {
            data.extend(autoload.full_data());
        }

        let autoload_infos_start = (data.len() as u32)
            .checked_add(offsets.base_address)
            .ok_or_else(|| OverflowError::new("DSi autoload infos start offset"))?;
        for autoload in autoloads {
            data.extend(autoload.info().list_entry.to_bytes());
        }
        let autoload_infos_end = (data.len() as u32)
            .checked_add(offsets.base_address)
            .ok_or_else(|| OverflowError::new("DSi autoload infos end offset"))?;

        let program =
            Self { data: data.into(), offsets, originally_compressed: options.originally_compressed, _marker: PhantomData };

        let build_info = program.build_info_mut(ds_program)?;
        build_info.autoload_blocks = autoload_blocks;
        build_info.autoload_infos_start = autoload_infos_start;
        build_info.autoload_infos_end = autoload_infos_end;

        Ok(program)
    }

    /// De/encrypts the Modcrypt area at the start of this program in place. AES-CTR is symmetric, so this both encrypts and
    /// decrypts. Does nothing if this program is not Modcrypted.
    pub fn apply_modcrypt(&mut self, header: &Header) {
        let Some(modcrypt) = header.modcrypt() else {
            return;
        };
        let counter = P::modcrypt_counter(header);
        let size = (self.offsets.modcrypt_size as usize).min(self.data.len());
        if size == 0 {
            return;
        }
        #[allow(clippy::indexing_slicing)] // size is never higher than self.data.len()
        modcrypt.apply(counter, &mut self.data.to_mut()[..size]);
    }

    /// Returns whether this program is Modcrypted in the ROM.
    pub fn is_modcrypted(&self) -> bool {
        self.offsets.modcrypt_size != 0
    }

    /// Returns the full contents of this program.
    pub fn full_data(&self) -> &[u8] {
        &self.data
    }

    /// Returns the offsets of this program.
    pub fn offsets(&self) -> &DsiProgramOffsets {
        &self.offsets
    }

    /// Returns the entry function address of this [`DsiProgram`].
    pub fn entry_function(&self) -> u32 {
        self.offsets.entry_function
    }

    /// Returns the base address of this [`DsiProgram`].
    pub fn base_address(&self) -> u32 {
        self.offsets.base_address
    }

    /// Returns the build info offset of this [`DsiProgram`].
    pub fn build_info_offset(&self) -> u32 {
        self.offsets.build_info_offset
    }

    /// Returns the modcrypt size of this [`DsiProgram`].
    pub fn modcrypt_size(&self) -> u32 {
        self.offsets.modcrypt_size
    }

    /// Returns a reference to the build info.
    ///
    /// # Errors
    ///
    /// See [`DsiBuildInfo::borrow_from_slice`].
    pub fn build_info(&self, ds_program: &'a P) -> Result<&DsiBuildInfo, DsiBuildInfoError> {
        ds_program.dsi_build_info(self.offsets.build_info_offset)
    }

    /// Returns a mutable reference to the build info.
    ///
    /// # Errors
    ///
    /// See [`DsiBuildInfo::borrow_from_slice_mut`].
    pub fn build_info_mut(&self, ds_program: &'a mut P) -> Result<&mut DsiBuildInfo, DsiBuildInfoError> {
        ds_program.dsi_build_info_mut(self.offsets.build_info_offset)
    }

    /// Returns whether this DSi program is compressed. See [`Self::originally_compressed`] for whether the program was
    /// compressed originally.
    ///
    /// # Errors
    ///
    /// See [`Self::build_info`].
    pub fn is_compressed(&self, ds_program: &P) -> Result<bool, DsiBuildInfoError> {
        Ok(self.build_info(ds_program)?.is_compressed())
    }

    /// Decompresses this DSi program. Does nothing if already decompressed.
    ///
    /// # Errors
    ///
    /// See [`Self::is_compressed`] and [`Self::build_info_mut`].
    pub fn decompress(&mut self, ds_program: &mut P) -> Result<(), DsiProgramCompressError> {
        if !self.is_compressed(ds_program)? {
            return Ok(());
        }

        let data: Cow<[u8]> = LZ77.decompress(&self.data)?.decompressed.into();
        let old_data = std::mem::replace(&mut self.data, data);
        let build_info = match self.build_info_mut(ds_program) {
            Ok(build_info) => build_info,
            Err(e) => {
                self.data = old_data;
                return Err(e)?;
            }
        };
        build_info.compressed_code_end = 0;
        Ok(())
    }

    pub(crate) fn decompress_direct(&mut self, ds_program: &P) -> Result<(), DsiProgramCompressError> {
        if self.is_compressed(ds_program)? {
            self.data = LZ77.decompress(&self.data)?.decompressed.into();
        }
        Ok(())
    }

    /// Compresses this DSi program. Does nothing if already compressed.
    ///
    /// # Errors
    ///
    /// See [`Self::is_compressed`], [`Lz77::compress`] and [`Self::build_info_mut`].
    pub fn compress(&mut self, ds_program: &mut P) -> Result<(), DsiProgramCompressError> {
        if self.is_compressed(ds_program)? {
            return Ok(());
        }

        let data: Cow<[u8]> = LZ77.compress(&self.data, 0)?.into_vec().into();
        let length = data.len();
        let compressed_code_end =
            self.base_address().checked_add(length as u32).ok_or_else(|| OverflowError::new("compressed code end address"))?;
        let old_data = std::mem::replace(&mut self.data, data);
        let build_info = match self.build_info_mut(ds_program) {
            Ok(build_info) => build_info,
            Err(e) => {
                self.data = old_data;
                return Err(e)?;
            }
        };
        build_info.compressed_code_end = compressed_code_end;
        Ok(())
    }

    /// Returns whether the DSi program was compressed originally. See [`Self::is_compressed`] for the current state.
    pub fn originally_compressed(&self) -> bool {
        self.originally_compressed
    }

    fn get_autoload_info_entries(&self, build_info: &DsiBuildInfo) -> Result<Vec<AutoloadInfoEntry>, DsiProgramAutoloadError> {
        let start = build_info
            .autoload_infos_start
            .checked_sub(self.base_address())
            .ok_or_else(|| OverflowError::new("DSi autoload list start"))?;
        let end = build_info
            .autoload_infos_end
            .checked_sub(self.base_address())
            .ok_or_else(|| OverflowError::new("DSi autoload list end"))?;
        let autoload_infos = slice_data(&self.data, start..end, || "DSi autoload list")?;
        Ok(AutoloadInfoEntry::parse_list_with_layout(autoload_infos, AutoloadInfoLayout::Extended))
    }

    /// Returns the autoload infos of this [`DsiProgram`].
    ///
    /// # Errors
    ///
    /// This function will return an error if [`Self::build_info`] fails or this DSi program is compressed.
    pub fn autoload_infos(&self, ds_program: &'a P) -> Result<Vec<DsiAutoloadInfo<P>>, DsiProgramAutoloadError> {
        let build_info = self.build_info(ds_program)?;
        if build_info.is_compressed() {
            dsi_program_autoload_error::CompressedSnafu {}.fail()?;
        }
        self.autoload_infos_direct(build_info)
    }

    pub(crate) fn autoload_infos_direct(
        &self,
        build_info: &DsiBuildInfo,
    ) -> Result<Vec<DsiAutoloadInfo<P>>, DsiProgramAutoloadError> {
        Ok(self
            .get_autoload_info_entries(build_info)?
            .iter()
            .map(|entry| DsiAutoloadInfo::new(*entry))
            .collect::<Result<Vec<_>, _>>()?)
    }

    /// Returns the autoloads of this [`DsiProgram`].
    ///
    /// # Errors
    ///
    /// This function will return an error if [`Self::build_info`] or [`Self::get_autoload_infos`] fails or this ARM9 program
    /// is compressed.
    pub fn autoloads(&self, ds_program: &'a P) -> Result<Box<[DsiAutoload<'_, P>]>, DsiProgramAutoloadError> {
        let build_info = self.build_info(ds_program)?;
        self.autoloads_direct(build_info)
    }

    pub(crate) fn autoloads_direct(
        &self,
        build_info: &DsiBuildInfo,
    ) -> Result<Box<[DsiAutoload<'_, P>]>, DsiProgramAutoloadError> {
        let autoload_infos = self.autoload_infos_direct(build_info)?;

        let mut autoloads = vec![];
        let mut load_offset = build_info
            .autoload_blocks
            .checked_sub(self.base_address())
            .ok_or_else(|| OverflowError::new("first DSi autoload block offset"))?;
        for autoload_info in autoload_infos {
            let start = load_offset;
            let end = start
                .checked_add(autoload_info.code_size())
                .ok_or_else(|| OverflowError::new("DSi autoload block end offset"))?;
            let data = slice_data(&self.data, start..end, || "DSi autoload block")?;
            let code_size = autoload_info.code_size();
            autoloads.push(DsiAutoload::new(data, autoload_info)?);
            load_offset =
                load_offset.checked_add(code_size).ok_or_else(|| OverflowError::new("next DSi autoload block offset"))?;
        }

        Ok(autoloads.into_boxed_slice())
    }

    /// Returns the code of this DSi program. Note that retail DSi titles do not use this region,
    /// see [`Self::is_blank`].
    ///
    /// # Errors
    ///
    /// This function will return an error if [`Self::build_info`] fails or this DSi program is
    /// compressed.
    pub fn code(&self, ds_program: &'a P) -> Result<&[u8], DsiProgramCodeError> {
        let build_info = self.build_info(ds_program)?;
        if build_info.is_compressed() {
            dsi_program_code_error::CompressedSnafu {}.fail()?;
        }
        let size = build_info
            .autoload_blocks
            .checked_sub(self.base_address())
            .ok_or_else(|| OverflowError::new("DSi program code size"))?;
        let data = slice_data(&self.data, ..size, || "DSi program code")?;
        Ok(data)
    }

    /// Returns `true` if the code consists of at most 4 bytes, which is the case for retail DSi
    /// titles.
    ///
    /// # Errors
    ///
    /// See [`Self::code`].
    pub fn is_blank(&self, ds_program: &'a P) -> Result<bool, DsiProgramCodeError> {
        let code = self.code(ds_program)?;
        Ok(code.len() <= 4)
    }
}

/// Utility trait for [`DsiProgram`], implemented by [`Arm9`] and [`Arm7`].
pub trait DsProgram: Sealed {
    /// The [`DsiAutoloadKind`]s that exists for the corresponding DSi program.
    type DsiAutoloadKind: DsiAutoloadKind;

    /// Creates a [`Modcrypt`] counter.
    fn modcrypt_counter(header: &Header) -> [u8; 16];
    /// Returns a reference to the build info.
    fn dsi_build_info(&self, offset: u32) -> Result<&DsiBuildInfo, DsiBuildInfoError>;
    /// Returns a mutable reference to the build info.
    fn dsi_build_info_mut(&mut self, offset: u32) -> Result<&mut DsiBuildInfo, DsiBuildInfoError>;
}
