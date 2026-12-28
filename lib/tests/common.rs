#![allow(clippy::panic_in_result_fn)]

use std::{ffi::OsStr, fs::File, io::Read, path::PathBuf};

use anyhow::{Result, anyhow};
use ds_rom::crypto::{blowfish::BlowfishKey, hmac_sha1::HmacSha1};

#[allow(unused)]
pub struct RomsTest {
    pub roms_dir: PathBuf,
    pub key: BlowfishKey,
    pub hmac_sha1: Option<HmacSha1>,
}

impl RomsTest {
    pub fn new() -> Result<Self> {
        let cwd = std::env::current_dir()?;
        let roms_dir = cwd.join("tests/roms/");
        let arm7_bios = roms_dir.join("arm7_bios.bin");
        assert!(arm7_bios.exists());
        assert!(arm7_bios.is_file());

        let key = BlowfishKey::from_arm7_bios_path(arm7_bios)?;

        let hmac_sha1_key = roms_dir.join("hmac_sha1_key.bin");
        let hmac_sha1 = if hmac_sha1_key.exists() && hmac_sha1_key.is_file() {
            let mut file = File::open(hmac_sha1_key)?;
            let mut key = [0u8; 64];
            file.read_exact(&mut key)?;
            Some(HmacSha1::new(key))
        } else {
            None
        };

        Ok(Self { roms_dir, key, hmac_sha1 })
    }

    pub fn roms(&self) -> Result<Vec<PathBuf>> {
        let mut iter = self
            .roms_dir
            .read_dir()?
            .filter_map(|entry| {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(e) => return Some(Err(anyhow!(e))),
                };
                let path = entry.path();
                if path.extension() != Some(OsStr::new("nds"))
                    && path.extension() != Some(OsStr::new("dsi"))
                    && path.extension() != Some(OsStr::new("app"))
                {
                    None
                } else {
                    Some(Ok(path))
                }
            })
            .collect::<Result<Vec<_>>>()?;
        iter.sort_unstable();
        Ok(iter)
    }
}
