use std::borrow::Cow;

use snafu::Snafu;

use crate::{
    error::{DataOutOfBoundsError, OverflowError},
    rom::{DsProgram, raw::DsiAutoloadInfo},
};

/// An autoload block from the ARM9i and ARM7i modules.
pub struct DsiAutoload<'a, P: DsProgram> {
    data: Cow<'a, [u8]>,
    info: DsiAutoloadInfo<P>,
    end_address: u32,
}

/// Errors related to [`DsiAutoload`].
#[derive(Debug, Snafu)]
pub enum DsiAutoloadError {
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

impl<'a, P: DsProgram> DsiAutoload<'a, P> {
    /// Creates a new DSi autoload block from raw data.
    pub fn new<T: Into<Cow<'a, [u8]>>>(data: T, info: DsiAutoloadInfo<P>) -> Result<Self, DsiAutoloadError> {
        let code_end = info
            .base_address()
            .checked_add(info.code_size())
            .ok_or_else(|| OverflowError::new("DSi autoload code end address"))?;
        let end_address =
            code_end.checked_add(info.bss_size()).ok_or_else(|| OverflowError::new("DSi autoload end address"))?;

        let data = data.into();

        if info.code_size() as usize > data.len() {
            Err(DataOutOfBoundsError::new("DSi autoload data", info.base_address()..code_end))?;
        }

        Ok(Self { data, info, end_address })
    }

    /// Returns a reference to the code of this [`DsiAutoload`].
    pub fn code(&self) -> &[u8] {
        #[allow(clippy::indexing_slicing)] // range was checked in DsiAutoload::new()
        &self.data[..self.info.code_size() as usize]
    }

    /// Returns a reference to the full data of this [`DsiAutoload`].
    pub fn full_data(&self) -> &[u8] {
        &self.data
    }

    /// Consumes this [`DsiAutoload`] and returns the data.
    pub fn into_data(self) -> Box<[u8]> {
        self.data.into_owned().into_boxed_slice()
    }

    /// Returns the base address of this [`DsiAutoload`].
    pub fn base_address(&self) -> u32 {
        self.info.base_address()
    }

    /// Returns the end address of this [`DsiAutoload`].
    pub fn end_address(&self) -> u32 {
        self.end_address
    }

    /// Returns the kind of this [`DsiAutoload`].
    pub fn kind(&self) -> P::DsiAutoloadKind {
        self.info.kind
    }

    /// Returns the size of the uninitialized data of this [`DsiAutoload`].
    pub fn bss_size(&self) -> u32 {
        self.info.bss_size()
    }

    /// Returns a reference to the info of this [`DsiAutoload`].
    pub fn info(&self) -> &DsiAutoloadInfo<P> {
        &self.info
    }
}
