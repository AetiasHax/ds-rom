use serde::{Deserialize, Serialize};

use super::raw;

/// Build info for the ARM9 program.
#[derive(Serialize, Deserialize)]
pub struct DsiBuildInfo {
    /// Offset to the start of [`super::DsiAutoloadInfo`]s.
    pub autoload_infos_start: u32,
    /// Offset to the end of [`super::DsiAutoloadInfo`]s.
    pub autoload_infos_end: u32,
    /// Address where the autoload blocks start.
    pub autoload_blocks: u32,
}

impl From<raw::DsiBuildInfo> for DsiBuildInfo {
    fn from(raw: raw::DsiBuildInfo) -> Self {
        Self {
            autoload_infos_start: raw.autoload_infos_start,
            autoload_infos_end: raw.autoload_infos_end,
            autoload_blocks: raw.autoload_blocks,
        }
    }
}

impl DsiBuildInfo {
    /// Assigns values in this build info to a raw build info.
    pub fn assign_to_raw(&self, build_info: &mut raw::DsiBuildInfo) {
        build_info.autoload_infos_start = self.autoload_infos_start;
        build_info.autoload_infos_end = self.autoload_infos_end;
        build_info.autoload_blocks = self.autoload_blocks;
    }
}
