use std::{backtrace::Backtrace, cmp::Ordering, fmt::Display};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use snafu::Snafu;

use crate::{
    rom::{DsProgram, raw::AutoloadInfoEntry},
    util::private::Sealed,
};

/// ARM9i autoload kind.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum Arm9iAutoloadKind {
    /// This autoload lives in main RAM.
    Main,
}

impl PartialOrd for Arm9iAutoloadKind {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Arm9iAutoloadKind {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (_, _) if self == other => Ordering::Equal,
            (Arm9iAutoloadKind::Main, Arm9iAutoloadKind::Main) => Ordering::Equal,
        }
    }
}

/// ARM7i autoload kind.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum Arm7iAutoloadKind {
    /// This autoload lives in shared WRAM.
    Swram,
    /// This autoload lives in main RAM.
    Main,
}

impl PartialOrd for Arm7iAutoloadKind {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Arm7iAutoloadKind {
    fn cmp(&self, other: &Self) -> Ordering {
        // SWRAM < Main
        match (self, other) {
            (_, _) if self == other => Ordering::Equal,
            (Arm7iAutoloadKind::Swram, _) => Ordering::Less,
            (_, Arm7iAutoloadKind::Swram) => Ordering::Greater,
            (Arm7iAutoloadKind::Main, Arm7iAutoloadKind::Main) => Ordering::Equal,
        }
    }
}

/// Utility trait for [`DsiAutoload`](crate::rom::DsiAutoload), implemented by [`Arm9iAutoloadKind`]
/// and [`Arm7iAutoloadKind`].
pub trait DsiAutoloadKind: Sized + Ord + Copy + Display + Sealed + Serialize + DeserializeOwned {
    /// Detects an autoload kind from the specified base address.
    fn from_address(address: u32) -> Option<Self>;
}

impl Sealed for Arm9iAutoloadKind {}
impl Sealed for Arm7iAutoloadKind {}

impl DsiAutoloadKind for Arm9iAutoloadKind {
    fn from_address(address: u32) -> Option<Self> {
        match address {
            0x2000000..0x3000000 => Some(Arm9iAutoloadKind::Main),
            _ => None,
        }
    }
}

impl DsiAutoloadKind for Arm7iAutoloadKind {
    fn from_address(address: u32) -> Option<Self> {
        match address {
            0x3000000..0x3800000 => Some(Arm7iAutoloadKind::Swram),
            0x2000000..0x3000000 => Some(Arm7iAutoloadKind::Main),
            _ => None,
        }
    }
}

/// Info about an DSi autoload block.
#[derive(Serialize, Deserialize, Clone, Copy)]
pub struct DsiAutoloadInfo<P: DsProgram> {
    /// Entry in the autoload list.
    pub list_entry: AutoloadInfoEntry,
    /// The kind of autoload block.
    pub kind: P::DsiAutoloadKind,
}

/// Errors related to [`DsiAutoloadInfo::new`].
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum DsiAutoloadInfoError {
    /// Occurs when the autoload kind could not be inferred from its base address.
    #[snafu(display("DSi autoload at {base_address:#x} not recognized:\n{backtrace}"))]
    UnknownKind {
        /// The autoload's base address.
        base_address: u32,
        /// Backtrace to the source of the error.
        backtrace: Backtrace,
    },
}

impl<P: DsProgram> DsiAutoloadInfo<P> {
    /// Creates a new [`DsiAutoloadInfo`] from an [autoload info entry](AutoloadInfoEntry).
    ///
    /// # Errors
    ///
    /// This function will return an error if the autoload kind could not be inferred from the
    /// autoload's base address.
    pub fn new(list_entry: AutoloadInfoEntry) -> Result<Self, DsiAutoloadInfoError> {
        let Some(kind) = P::DsiAutoloadKind::from_address(list_entry.base_address) else {
            return dsi_autoload_info_error::UnknownKindSnafu { base_address: list_entry.base_address }.fail();
        };
        Ok(Self { list_entry, kind })
    }

    /// Returns the base address of this [`DsiAutoloadInfo<P>`].
    pub fn base_address(&self) -> u32 {
        self.list_entry.base_address
    }

    /// Returns the code size of this [`DsiAutoloadInfo<P>`].
    pub fn code_size(&self) -> u32 {
        self.list_entry.code_size
    }

    /// Returns the start of the .ctor section of this [`DsiAutoloadInfo<P>`].
    pub fn ctor_start(&self) -> u32 {
        self.list_entry.ctor_start.unwrap_or(0)
    }

    /// Returns the size of the .bss section of this [`DsiAutoloadInfo<P>`].
    pub fn bss_size(&self) -> u32 {
        self.list_entry.bss_size
    }

    /// Returns the kind of this [`DsiAutoloadInfo<P>`].
    pub fn kind(&self) -> &P::DsiAutoloadKind {
        &self.kind
    }

    /// Returns a [`DisplayDsiAutoloadInfo`] which implements [`Display`].
    pub fn display(&'_ self, indent: usize) -> DisplayDsiAutoloadInfo<'_, P> {
        DisplayDsiAutoloadInfo { info: self, indent }
    }
}

/// Can be used to display values inside [`DsiAutoloadInfo`].
pub struct DisplayDsiAutoloadInfo<'a, P: DsProgram> {
    info: &'a DsiAutoloadInfo<P>,
    indent: usize,
}

impl<P: DsProgram> Display for DisplayDsiAutoloadInfo<'_, P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let i = " ".repeat(self.indent);
        let info = self.info;
        writeln!(f, "{i}Type .......... : {}", info.kind)?;
        writeln!(f, "{i}Base address .. : {:#x}", info.base_address())?;
        writeln!(f, "{i}Code size ..... : {:#x}", info.code_size())?;
        writeln!(f, "{i}ctor_start .... : {:#x}", info.ctor_start())?;
        writeln!(f, "{i}.bss size ..... : {:#x}", info.bss_size())?;
        Ok(())
    }
}

impl Display for Arm9iAutoloadKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Arm9iAutoloadKind::Main => write!(f, "Main"),
        }
    }
}

impl Display for Arm7iAutoloadKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Arm7iAutoloadKind::Main => write!(f, "Main"),
            Arm7iAutoloadKind::Swram => write!(f, "SWRAM"),
        }
    }
}
