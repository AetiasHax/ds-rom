use std::{fmt::Display, mem::size_of};

use bytemuck::{Pod, Zeroable};
use serde::Serialize;
use snafu::{Backtrace, Snafu};

use crate::{
    error::{SliceCastError, handle_pod_cast},
    rom::raw::RawHeaderError,
};

/// Build info for the DSi programs. This is the raw version, see the plain one [here](super::super::DsiBuildInfo).
#[repr(C)]
#[derive(Clone, Copy, Zeroable, Pod, Serialize)]
pub struct DsiBuildInfo {
    /// Start address for the [`super::DsiAutoloadInfo`]s.
    pub autoload_infos_start: u32,
    /// End address for the [`super::DsiAutoloadInfo`]s.
    pub autoload_infos_end: u32,
    /// Address where the autoload blocks start.
    pub autoload_blocks: u32,
    /// Size of this module after compression.
    pub compressed_code_end: u32,
    magic: u32,
    magic_rev: u32,
}

/// Magic number at the end of [`DsiBuildInfo`]. Similar to [`NITROCODE`](crate::rom::raw::NITROCODE),
/// but its meaning is unknown.
pub const DSI_BUILD_INFO_MAGIC: u32 = 0x6314c0de_u32.swap_bytes();

/// Errors related to [`DsiBuildInfo`].
#[derive(Debug, Snafu)]
pub enum RawDsiBuildInfoError {
    /// See [`RawHeaderError`].
    #[snafu(transparent)]
    RawHeader {
        /// Source error.
        source: RawHeaderError,
    },
    /// Occurs when the input is too small to fit [`DsiBuildInfo`].
    #[snafu(display("expected {expected:#x} bytes for DSi build info but had only {actual:#x}:\n{backtrace}"))]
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
    /// Occurs when the input does not contain the correct magic.
    #[snafu(display("expected magic {expected:#x} at the end of DSi build info but got {actual:#x}:\n{backtrace}"))]
    NoMagic {
        /// Expected value.
        expected: u32,
        /// Actual value.
        actual: u32,
        /// Backtrace to the source of the error.
        backtrace: Backtrace,
    },
}

impl DsiBuildInfo {
    fn check_size(data: &'_ [u8]) -> Result<(), RawDsiBuildInfoError> {
        let size = size_of::<Self>();
        if data.len() < size {
            DataTooSmallSnafu { expected: size, actual: data.len() }.fail()
        } else {
            Ok(())
        }
    }

    fn check_magic(&self) -> Result<(), RawDsiBuildInfoError> {
        if self.magic != DSI_BUILD_INFO_MAGIC {
            NoMagicSnafu { expected: DSI_BUILD_INFO_MAGIC, actual: self.magic }.fail()
        } else if self.magic_rev != DSI_BUILD_INFO_MAGIC.swap_bytes() {
            NoMagicSnafu { expected: DSI_BUILD_INFO_MAGIC.swap_bytes(), actual: self.magic_rev }.fail()
        } else {
            Ok(())
        }
    }

    /// Reinterprets a `&[u8]` as a reference to [`DsiBuildInfo`].
    ///
    /// # Errors
    ///
    /// This function will return an error if the input is too small, not aligned enough or doesn't
    /// contain the correct magic.
    pub fn borrow_from_slice(data: &'_ [u8]) -> Result<&'_ Self, RawDsiBuildInfoError> {
        let size = size_of::<Self>();
        Self::check_size(data)?;
        let addr = data as *const [u8] as *const () as usize;
        #[allow(clippy::indexing_slicing)] // checked by check_size
        let build_info: &Self = handle_pod_cast(bytemuck::try_from_bytes(&data[..size]), addr)?;
        build_info.check_magic()?;
        Ok(build_info)
    }

    /// Reinterprets a `&mut [u8]` as a mutable reference to [`DsiBuildInfo`].
    ///
    /// # Errors
    ///
    /// This function will return an error if the input is too small, not aligned enough or doesn't
    /// contain the correct magic.
    pub fn borrow_from_slice_mut(data: &'_ mut [u8]) -> Result<&'_ mut Self, RawDsiBuildInfoError> {
        let size = size_of::<Self>();
        Self::check_size(data)?;
        let addr = data as *const [u8] as *const () as usize;
        #[allow(clippy::indexing_slicing)] // checked by check_size
        let build_info: &mut Self = handle_pod_cast(bytemuck::try_from_bytes_mut(&mut data[..size]), addr)?;
        build_info.check_magic()?;
        Ok(build_info)
    }

    /// Returns whether this [`DsiBuildInfo`] is compressed.
    pub fn is_compressed(&self) -> bool {
        self.compressed_code_end != 0
    }

    /// Creates a [`DisplayDsiBuildInfo`] which implements [`Display`].
    pub fn display(&self, indent: usize) -> DisplayDsiBuildInfo<'_> {
        DisplayDsiBuildInfo { build_info: self, indent }
    }
}

/// Can be used to display values inside [`DsiBuildInfo`].
pub struct DisplayDsiBuildInfo<'a> {
    build_info: &'a DsiBuildInfo,
    indent: usize,
}

impl Display for DisplayDsiBuildInfo<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let i = " ".repeat(self.indent);
        let build_info = &self.build_info;
        writeln!(f, "{i}Autoload infos start .. : {:#x}", build_info.autoload_infos_start)?;
        writeln!(f, "{i}Autoload infos end .... : {:#x}", build_info.autoload_infos_end)?;
        writeln!(f, "{i}Autoload blocks ....... : {:#x}", build_info.autoload_blocks)?;
        writeln!(f, "{i}Compressed code end ... : {:#x}", build_info.compressed_code_end)?;
        Ok(())
    }
}
