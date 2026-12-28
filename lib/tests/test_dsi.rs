#![allow(clippy::panic_in_result_fn)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::unwrap_used)]

use std::{fs, path::Path};

use anyhow::{Result, anyhow};
use ds_rom::{
    crypto::{blowfish::BlowfishKey, hmac_sha1::HmacSha1, modcrypt::Modcrypt},
    rom::{Banner, DigestError, DigestParams, Rom, RomBuildError, RomLoadOptions, raw},
};
use walkdir::WalkDir;

use crate::common::RomsTest;
mod common;

/// Everything the digest tables and content SHA1-HMACs of a DSi ROM should hash, recomputed here from the ROM itself so that
/// a build cannot pass by copying stale values out of the ROM it was extracted from.
struct DsiHashes {
    sector_hashtable: Vec<u8>,
    block_hashtable: Vec<u8>,
    digest_master: [u8; 20],
    arm9_with_secure_area: [u8; 20],
    arm9: [u8; 20],
    arm7: [u8; 20],
    banner: [u8; 20],
    arm9i: [u8; 20],
    arm7i: [u8; 20],
}

/// Rebuilds the digest form of `rom`: the ARM9 secure area encrypted and the Modcrypt areas decrypted, which is what the DSi
/// hashes rather than what the ROM stores.
fn digest_form(rom: &[u8], key: &BlowfishKey) -> Result<Vec<u8>> {
    let raw_rom = raw::Rom::new(rom.to_vec());
    let header = raw_rom.header()?;
    let mut form = rom.to_vec();

    let arm9 = raw_rom.arm9()?;
    let encrypted = arm9.encrypted_secure_area(key, header.gamecode.to_le_u32())?;
    let start = header.arm9.offset as usize;
    // If Modcrypt area 1 covers the ARM9 instead of the ARM9i, then `raw::Rom::arm9` has already decrypted it
    form[start..start + arm9.full_data().len()].copy_from_slice(arm9.full_data());
    form[start..start + encrypted.len()].copy_from_slice(&encrypted);

    if header.dsi_flags.modcrypted() {
        let modcrypt = Modcrypt::retail(header.gamecode.0, &header.sha1_hmac_arm9i);
        for (area, counter) in
            [(header.modcrypt_area_1, header.sha1_hmac_arm9_with_secure_area), (header.modcrypt_area_2, header.sha1_hmac_arm7)]
        {
            if area.size == 0 || area.offset == header.arm9.offset {
                continue;
            }
            let start = area.offset as usize;
            modcrypt.apply(Modcrypt::counter(&counter), &mut form[start..start + area.size as usize]);
        }
    }
    Ok(form)
}

fn compute_hashes(rom: &[u8], key: &BlowfishKey) -> Result<DsiHashes> {
    let raw_rom = raw::Rom::new(rom.to_vec());
    let header = raw_rom.header()?;
    let mut plain_arm9 = raw_rom.arm9()?;
    plain_arm9.decompress()?;
    let hmac = HmacSha1::new(plain_arm9.hmac_sha1_key()?.ok_or_else(|| anyhow!("no HMAC-SHA1 key"))?);

    let form = digest_form(rom, key)?;
    let sector_size = header.digest_sector_size as usize;
    let per_block = header.digest_sector_count as usize;

    // Sector hashes over the NTR region followed by the TWL region, padded with zeroed entries up to a whole block.
    let mut sector_hashtable = Vec::new();
    for region in [header.digest_ds_area, header.digest_dsi_area] {
        let start = region.offset as usize;
        for sector in form[start..start + region.size as usize].chunks(sector_size) {
            sector_hashtable.extend_from_slice(&hmac.compute(sector));
        }
    }
    let num_blocks = (sector_hashtable.len() / 20).div_ceil(per_block);
    sector_hashtable.resize(num_blocks * per_block * 20, 0);

    let mut block_hashtable = Vec::new();
    for block in sector_hashtable.chunks(per_block * 20) {
        block_hashtable.extend_from_slice(&hmac.compute(block));
    }

    let arm9_start = header.arm9.offset as usize;
    let arm9_full = &form[arm9_start..arm9_start + header.arm9.size as usize];
    let arm7_start = header.arm7.offset as usize;
    let arm9i_start = header.arm9i.offset as usize;
    let arm7i_start = header.arm7i.offset as usize;

    Ok(DsiHashes {
        digest_master: hmac.compute(&block_hashtable),
        sector_hashtable,
        block_hashtable,
        arm9_with_secure_area: hmac.compute(arm9_full),
        arm9: hmac.compute(&arm9_full[0x4000..]),
        arm7: hmac.compute(&form[arm7_start..arm7_start + header.arm7.size as usize]),
        banner: hmac.compute(&form[header.banner_offset as usize..][..header.banner_size as usize]),
        arm9i: hmac.compute(&form[arm9i_start..arm9i_start + header.arm9i.size as usize]),
        arm7i: hmac.compute(&form[arm7i_start..arm7i_start + header.arm7i.size as usize]),
    })
}

/// Checks that every hash a DSi ROM stores actually describes its own contents. Some ROMs leave the ARM9 hash without secure
/// area zeroed, in which case `has_arm9_hash` is false and the hash must stay zeroed.
fn assert_self_consistent(rom: &[u8], key: &BlowfishKey, has_arm9_hash: bool, label: &str) -> Result<DsiHashes> {
    let hashes = compute_hashes(rom, key)?;
    let raw_rom = raw::Rom::new(rom.to_vec());
    let header = raw_rom.header()?;

    let stored = |offset: u32, size: u32| &rom[offset as usize..(offset + size) as usize];
    assert_eq!(
        stored(header.digest_sector_hashtable.offset, header.digest_sector_hashtable.size),
        hashes.sector_hashtable.as_slice(),
        "{label}: digest sector hashtable"
    );
    assert_eq!(
        stored(header.digest_block_hashtable.offset, header.digest_block_hashtable.size),
        hashes.block_hashtable.as_slice(),
        "{label}: digest block hashtable"
    );
    assert_eq!(header.sha1_hmac_digest, hashes.digest_master, "{label}: digest master hash");
    assert_eq!(header.sha1_hmac_arm9_with_secure_area, hashes.arm9_with_secure_area, "{label}: ARM9 hash with secure area");
    let expected_arm9 = if has_arm9_hash { hashes.arm9 } else { [0; 20] };
    assert_eq!(header.sha1_hmac_arm9, expected_arm9, "{label}: ARM9 hash");
    assert_eq!(header.sha1_hmac_arm7, hashes.arm7, "{label}: ARM7 hash");
    assert_eq!(header.sha1_hmac_banner, hashes.banner, "{label}: banner hash");
    assert_eq!(header.sha1_hmac_arm9i, hashes.arm9i, "{label}: ARM9i hash");
    assert_eq!(header.sha1_hmac_arm7i, hashes.arm7i, "{label}: ARM7i hash");
    Ok(hashes)
}

fn build(extract_path: &Path, key: &BlowfishKey) -> Result<Vec<u8>> {
    let rom = Rom::load(extract_path.join("config.yaml"), RomLoadOptions { key: Some(key), ..Default::default() })?;
    Ok(rom.build(Some(key))?.data().to_vec())
}

/// Returns the ARM9 of `rom` with the ARM9i's compressed end address zeroed. That address is stored in the ARM9 but depends on
/// how well the ARM9i compresses, so it can change when only the ARM9i was modified.
fn arm9_without_arm9i_end(rom: &[u8]) -> Result<Vec<u8>> {
    let raw_rom = raw::Rom::new(rom.to_vec());
    let mut arm9 = raw_rom.arm9()?;
    raw_rom.arm9i()?.build_info_mut(&mut arm9)?.compressed_code_end = 0;
    Ok(arm9.full_data().to_vec())
}

/// Replaces the last character of the English banner title, leaving its length alone.
fn modify_banner_title(path: &Path) -> Result<()> {
    let mut banner: Banner = serde_saphyr::from_str(&fs::read_to_string(path)?)?;
    let title = &mut banner.title.english;
    let last = title.pop().ok_or_else(|| anyhow!("empty banner title"))?;
    title.push(if last == 'k' { 'o' } else { 'k' });
    fs::write(path, serde_saphyr::to_string(&banner)?)?;
    Ok(())
}

/// Flips a bit in the middle of a file, leaving its size alone so the ROM layout does not move.
fn flip_a_bit(path: &Path) -> Result<()> {
    let mut data = fs::read(path)?;
    assert!(!data.is_empty(), "{} is empty", path.display());
    let middle = data.len() / 2;
    data[middle] ^= 0xff;
    fs::write(path, data)?;
    Ok(())
}

#[test]
fn test_dsi_hashes_are_regenerated() -> Result<()> {
    let test = RomsTest::new()?;
    for path in test.roms()? {
        let file_name = path.file_name().unwrap().to_string_lossy().to_string();
        if file_name.starts_with("build_") {
            continue;
        }
        println!("testing DSi hash regeneration on {file_name}...");

        let original = fs::read(&path)?;
        let raw_rom = raw::Rom::from_file(&path)?;
        if !raw_rom.header()?.has_dsi_area() {
            println!("skipping {file_name}, not a DSi ROM");
            continue;
        }
        let has_arm9_hash = raw_rom.header()?.sha1_hmac_arm9 != [0; 20];

        // The extract directory must not end in `.nds`, or the ROM iterator would pick it up as a ROM on the next run.
        let base_name = path.file_stem().unwrap().to_string_lossy();
        let extract_path = test.roms_dir.join(format!("dsi_test_{base_name}"));
        if extract_path.exists() {
            fs::remove_dir_all(&extract_path)?;
        }
        Rom::extract(&raw_rom)?.save(&extract_path, Some(&test.key))?;

        // The ROM we extracted from is Nintendo's own output, so an unmodified rebuild that matches it byte for byte proves
        // the recomputed tables and hashes are right, not merely self-consistent.
        let rebuilt = build(&extract_path, &test.key)?;
        assert!(rebuilt == original, "{file_name}: unmodified rebuild did not match");
        let before = assert_self_consistent(&rebuilt, &test.key, has_arm9_hash, "unmodified")?;

        // Now change the DS area, the banner and the ARM9i, and check the hashes follow the new contents. Touching the ARM9i
        // also moves the Modcrypt key, since Key_Y is the ARM9i hash.
        flip_a_bit(&extract_path.join("dsi/arm9i.bin"))?;

        modify_banner_title(&extract_path.join("banner/banner.yaml"))?;

        // ROMs without any files have no `files` directory
        let files_path = extract_path.join("files");
        let mut asset = None;
        if files_path.exists() {
            for entry in WalkDir::new(files_path) {
                let entry = entry?;
                if entry.file_type().is_file() && entry.metadata()?.len() > 16 {
                    asset = Some(entry.path().to_path_buf());
                    break;
                }
            }
        }
        if let Some(asset) = asset {
            println!("modifying {}", asset.display());
            flip_a_bit(&asset)?;

            let modified = build(&extract_path, &test.key)?;
            assert_eq!(modified.len(), original.len(), "{file_name}: modified ROM changed size");
            assert!(modified != original, "{file_name}: modified ROM is identical to the original");
            let after = assert_self_consistent(&modified, &test.key, has_arm9_hash, "modified")?;

            // Every hash that covers changed data must actually have changed. If any of these were copied out of the original
            // header instead of recomputed, the rebuilt ROM would be silently corrupt.
            assert_ne!(before.digest_master, after.digest_master, "digest master did not change");
            assert_ne!(before.sector_hashtable, after.sector_hashtable, "sector hashtable did not change");
            assert_ne!(before.block_hashtable, after.block_hashtable, "block hashtable did not change");
            assert_ne!(before.arm9i, after.arm9i, "ARM9i hash did not change");
            assert_ne!(before.banner, after.banner, "banner hash did not change");

            // The ARM9 and ARM7 were untouched, so they must not change except for the ARM9i's end address in the ARM9.
            assert!(
                arm9_without_arm9i_end(&original)? == arm9_without_arm9i_end(&modified)?,
                "{file_name}: ARM9 changed unexpectedly"
            );
            assert_eq!(before.arm7, after.arm7, "ARM7 hash changed unexpectedly");

            // A new Modcrypt key means the stored ARM9i ciphertext must differ beyond the one flipped bit.
            let raw_modified = raw::Rom::new(modified.clone());
            let header = raw_modified.header()?;
            let area = header.modcrypt_area_1;
            let differing = original[area.offset as usize..(area.offset + area.size) as usize]
                .iter()
                .zip(&modified[area.offset as usize..(area.offset + area.size) as usize])
                .filter(|(a, b)| a != b)
                .count();
            println!("{differing:#x} of {:#x} Modcrypt bytes changed", area.size);
            assert!(differing > area.size as usize / 4, "Modcrypt area barely changed, key was probably not re-derived");
        } else {
            println!("skipping {file_name}, no asset file to modify");
        }

        fs::remove_dir_all(&extract_path)?;
    }
    Ok(())
}

#[test]
fn test_dsi_invalid_digest_params() -> Result<()> {
    let test = RomsTest::new()?;
    let Some(path) = test
        .roms()?
        .into_iter()
        .find(|path| raw::Rom::from_file(path).is_ok_and(|rom| rom.header().is_ok_and(|header| header.has_dsi_area())))
    else {
        println!("skipping, no DSi ROM found");
        return Ok(());
    };
    println!("testing invalid digest parameters on {}...", path.display());
    let raw_rom = raw::Rom::from_file(&path)?;

    let build_with = |set_params: &dyn Fn(&mut DigestParams)| -> Result<Result<raw::Rom<'_>, RomBuildError>> {
        let mut rom = Rom::extract(&raw_rom)?;
        set_params(&mut rom.header_mut().dsi.as_mut().ok_or_else(|| anyhow!("no DSi header"))?.digest);
        Ok(rom.build(Some(&test.key)))
    };

    let result = build_with(&|params| params.sector_size = 0)?;
    assert!(matches!(result, Err(RomBuildError::Digest { source: DigestError::ZeroSized { .. } })));
    let result = build_with(&|params| params.block_sector_count = 0)?;
    assert!(matches!(result, Err(RomBuildError::Digest { source: DigestError::ZeroSized { .. } })));
    let result = build_with(&|params| params.block_sector_count = u32::MAX)?;
    assert!(matches!(result, Err(RomBuildError::Overflow { .. })));
    Ok(())
}
