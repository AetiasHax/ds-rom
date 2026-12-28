use std::{collections::HashMap, path::PathBuf};

use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Subcommand};
use ds_rom::{
    compress::lz77::Lz77,
    crypto::{blowfish::BlowfishKey, dsprot::DsProtDecryptOptions, hmac_sha1::HmacSha1},
    rom::{
        self, Arm7, Arm7i, Arm9, Arm9i, Logo, Overlay, Rom,
        raw::{self, FileAlloc, Fnt, Header},
    },
};

use crate::print_hex;

/// Prints information about a ROM
#[derive(Args)]
pub struct Dump {
    /// Nintendo DS game ROM
    #[arg(long, short = 'r')]
    rom: PathBuf,

    /// Nintendo DS ARM7 BIOS file
    #[arg(long, short = '7')]
    arm7_bios: Option<PathBuf>,

    /// Encrypts the secure area.
    #[arg(long, short = 'e')]
    encrypt: bool,

    /// Compresses code modules.
    #[arg(long, short = 'c')]
    compress: bool,

    /// Decompresses code modules.
    #[arg(long, short = 'd')]
    decompress: bool,

    #[command(subcommand)]
    command: DumpCommand,
}

impl Dump {
    pub fn run(&self) -> Result<()> {
        let key = if let Some(arm7_bios) = &self.arm7_bios {
            Some(BlowfishKey::from_arm7_bios_path(arm7_bios)?)
        } else {
            None
        };

        let rom = raw::Rom::from_file(self.rom.clone())?;
        let container = RomContainer { rom, key, encrypt: self.encrypt, decompress: self.decompress, compress: self.compress };

        match &self.command {
            DumpCommand::Header(dump_header) => dump_header.run(container),
            DumpCommand::Arm9(dump_arm9) => dump_arm9.run(container),
            DumpCommand::BuildInfo(dump_build_info) => dump_build_info.run(container),
            DumpCommand::Arm7(dump_arm7) => dump_arm7.run(container),
            DumpCommand::Arm9OverlayTable(dump_arm9_overlay_table) => dump_arm9_overlay_table.run(container),
            DumpCommand::Arm7OverlayTable(dump_arm7_overlay_table) => dump_arm7_overlay_table.run(container),
            DumpCommand::AutoloadInfo(dump_autoload_info) => dump_autoload_info.run(container),
            DumpCommand::Autoload(dump_autoload) => dump_autoload.run(container),
            DumpCommand::Fnt(dump_fnt) => dump_fnt.run(container),
            DumpCommand::Banner(dump_banner) => dump_banner.run(container),
            DumpCommand::Arm9Overlay(dump_arm9_overlay) => dump_arm9_overlay.run(container),
            DumpCommand::Arm7Overlay(dump_arm7_overlay) => dump_arm7_overlay.run(container),
            DumpCommand::Arm9Footer(dump_arm9_footer) => dump_arm9_footer.run(container),
            DumpCommand::Arm9OverlaySignatures(dump_arm9_overlay_signatures) => dump_arm9_overlay_signatures.run(container),
            DumpCommand::MultibootSignature(dump_multiboot_signature) => dump_multiboot_signature.run(container),
            DumpCommand::Libraries(dump_libraries) => dump_libraries.run(container),
            DumpCommand::DsProt(dump_dsprot) => dump_dsprot.run(container),
            DumpCommand::Arm9i(dump_arm9i) => dump_arm9i.run(container),
            DumpCommand::Arm7i(dump_arm7i) => dump_arm7i.run(container),
            DumpCommand::Arm9iBuildInfo(dump_arm9i_build_info) => dump_arm9i_build_info.run(container),
            DumpCommand::Arm7iBuildInfo(dump_arm7i_build_info) => dump_arm7i_build_info.run(container),
            DumpCommand::Arm9iAutoloadInfo(dump_arm9i_autoload_info) => dump_arm9i_autoload_info.run(container),
            DumpCommand::Arm7iAutoloadInfo(dump_arm7i_autoload_info) => dump_arm7i_autoload_info.run(container),
            DumpCommand::Arm9iAutoload(dump_arm9i_autoload) => dump_arm9i_autoload.run(container),
            DumpCommand::Arm7iAutoload(dump_arm7i_autoload) => dump_arm7i_autoload.run(container),
        }
    }
}

struct RomContainer<'a> {
    rom: raw::Rom<'a>,
    key: Option<BlowfishKey>,
    encrypt: bool,
    decompress: bool,
    compress: bool,
}

impl<'a> RomContainer<'a> {
    fn header(&self) -> Result<Header> {
        Ok(*self.rom.header()?)
    }

    fn arm9(&'a self) -> Result<Arm9<'a>> {
        let header = self.header()?;
        let mut arm9 = self.rom.arm9()?;
        if arm9.is_encrypted()
            && let Some(key) = &self.key
        {
            arm9.decrypt(key, header.gamecode.to_le_u32())?;
        }
        if self.encrypt
            && !arm9.is_encrypted()
            && let Some(key) = &self.key
        {
            arm9.encrypt(key, header.gamecode.to_le_u32())?;
        }
        if self.decompress && arm9.build_info()?.is_compressed() {
            arm9.decompress()?;
        }
        if self.compress && !arm9.build_info()?.is_compressed() {
            arm9.compress()?;
        }
        Ok(arm9)
    }

    fn arm7(&'a self) -> Result<Arm7<'a>> {
        Ok(self.rom.arm7()?)
    }

    fn arm9_overlay_table(&'a self) -> Result<raw::OverlayTable<'a>> {
        Ok(self.rom.arm9_overlay_table()?)
    }

    fn arm7_overlay_table(&'a self) -> Result<raw::OverlayTable<'a>> {
        Ok(self.rom.arm7_overlay_table()?)
    }

    fn fnt(&'a self) -> Result<Fnt<'a>> {
        Ok(self.rom.fnt()?)
    }

    fn fat(&'a self) -> Result<&'a [FileAlloc]> {
        Ok(self.rom.fat()?)
    }

    fn rom(&self) -> &raw::Rom<'_> {
        &self.rom
    }

    fn banner(&self) -> Result<raw::Banner<'_>> {
        Ok(self.rom.banner()?)
    }

    fn arm9_overlays(&self) -> Result<&[raw::Overlay]> {
        Ok(self.rom.arm9_overlays()?)
    }

    fn arm7_overlays(&self) -> Result<&[raw::Overlay]> {
        Ok(self.rom.arm7_overlays()?)
    }

    fn decompress(&self) -> bool {
        self.decompress
    }

    fn compress(&self) -> bool {
        self.compress
    }

    fn arm9_footer(&self) -> Result<Option<&raw::Arm9Footer>> {
        Ok(self.rom.arm9_footer()?)
    }

    fn plain_rom(&'a self) -> Result<Rom<'a>> {
        Ok(Rom::extract(&self.rom)?)
    }

    fn arm9i(&'a self) -> Result<(Arm9i<'a>, Arm9<'a>)> {
        let header = self.rom.header()?;
        ensure!(header.has_dsi_area(), "This title has no ARM9i program");
        let mut arm9i = self.rom.arm9i()?;
        if arm9i.is_modcrypted() {
            arm9i.apply_modcrypt(header);
        }
        let mut arm9 = self.rom.arm9()?;
        if self.decompress && arm9i.is_compressed(&arm9)? {
            arm9i.decompress(&mut arm9)?;
        }
        if self.compress && !arm9i.is_compressed(&arm9)? {
            arm9i.compress(&mut arm9)?;
        }
        Ok((arm9i, arm9))
    }

    fn arm7i(&'a self) -> Result<(Arm7i<'a>, Arm7<'a>)> {
        let header = self.rom.header()?;
        ensure!(header.has_dsi_area(), "This title has no ARM7i program");
        let mut arm7i = self.rom.arm7i()?;
        if arm7i.is_modcrypted() {
            arm7i.apply_modcrypt(header);
        }
        let mut arm7 = self.rom.arm7()?;
        if self.decompress && arm7i.is_compressed(&arm7)? {
            arm7i.decompress(&mut arm7)?;
        }
        if self.compress && !arm7i.is_compressed(&arm7)? {
            arm7i.compress(&mut arm7)?;
        }
        Ok((arm7i, arm7))
    }
}

#[derive(Subcommand)]
enum DumpCommand {
    Header(DumpHeader),
    Arm9(DumpArm9),
    #[command(name = "build-info")]
    BuildInfo(DumpBuildInfo),
    Arm7(DumpArm7),
    #[command(name = "arm9-ovt")]
    Arm9OverlayTable(DumpArm9OverlayTable),
    #[command(name = "arm7-ovt")]
    Arm7OverlayTable(DumpArm7OverlayTable),
    #[command(name = "autoload-info")]
    AutoloadInfo(DumpAutoloadInfo),
    Autoload(DumpAutoload),
    Fnt(DumpFnt),
    Banner(DumpBanner),
    #[command(name = "arm9-ov")]
    Arm9Overlay(DumpArm9Overlay),
    #[command(name = "arm7-ov")]
    Arm7Overlay(DumpArm7Overlay),
    #[command(name = "arm9-footer")]
    Arm9Footer(DumpArm9Footer),
    #[command(name = "arm9-ov-sigs")]
    Arm9OverlaySignatures(DumpArm9OverlaySignatures),
    #[command(name = "mb-sig")]
    MultibootSignature(DumpMultibootSignature),
    #[command(name = "libs")]
    Libraries(DumpLibraries),
    #[command(name = "dsprot")]
    DsProt(DumpDsProt),
    #[command(name = "arm9i")]
    Arm9i(DumpArm9i),
    #[command(name = "arm7i")]
    Arm7i(DumpArm7i),
    #[command(name = "arm9i-build-info")]
    Arm9iBuildInfo(DumpArm9iBuildInfo),
    #[command(name = "arm7i-build-info")]
    Arm7iBuildInfo(DumpArm7iBuildInfo),
    #[command(name = "arm9i-autoload-info")]
    Arm9iAutoloadInfo(DumpArm9iAutoloadInfo),
    #[command(name = "arm7i-autoload-info")]
    Arm7iAutoloadInfo(DumpArm7iAutoloadInfo),
    #[command(name = "arm9i-autoload")]
    Arm9iAutoload(DumpArm9iAutoload),
    #[command(name = "arm7i-autoload")]
    Arm7iAutoload(DumpArm7iAutoload),
}

/// Shows the contents of the ROM header.
#[derive(Args)]
struct DumpHeader {
    /// Changes the header logo to this PNG.
    #[arg(long, short = 'l')]
    header_logo: Option<PathBuf>,
    /// Output in YAML format.
    #[arg(long)]
    yaml: bool,
}

impl DumpHeader {
    pub fn run(&self, container: RomContainer) -> Result<()> {
        let mut header = container.header()?;

        if let Some(header_logo) = &self.header_logo {
            let logo = Logo::from_png(header_logo)?;
            header.logo.copy_from_slice(&logo.compress()?);
        }

        if self.yaml {
            serde_saphyr::to_io_writer(&mut std::io::stdout().lock(), &header)?;
        } else {
            rprintln!("ROM header:\n{}", header.display(2))?;
        }

        Ok(())
    }
}

/// Prints the contents of the ARM9 program.
#[derive(Args)]
struct DumpArm9 {
    /// Compare LZ77 compression algorithm output to the ROM.
    #[arg(long, short = 'L')]
    compare_lz77: bool,

    /// Shows the LZ77 tokens of a compressed module.
    #[arg(long, short = 'z')]
    show_lz77_tokens: bool,

    /// Prints contents as raw bytes.
    #[arg(long, short = 'R')]
    raw: bool,
}

impl DumpArm9 {
    pub fn run(&self, container: RomContainer) -> Result<()> {
        let arm9 = container.arm9()?;

        if self.compare_lz77 {
            let mut recompressed = arm9.clone();
            recompressed.decompress()?;
            recompressed.compress()?;

            compare_lz77(arm9.full_data(), recompressed.full_data(), 0x4000, arm9.base_address() as usize)?;
        }

        if self.show_lz77_tokens {
            let tokens = Lz77 {}.decompress(arm9.full_data())?.tokens;
            rprintln!("{tokens}")?;
        }

        if !self.compare_lz77 && !self.show_lz77_tokens {
            print_hex(arm9.as_ref(), self.raw, arm9.base_address())?;
        }

        Ok(())
    }
}

/// Shows the contents of the ARM9 build info.
#[derive(Args)]
struct DumpBuildInfo {
    /// Output in YAML format.
    #[arg(long)]
    yaml: bool,
}

impl DumpBuildInfo {
    pub fn run(&self, container: RomContainer) -> Result<()> {
        let arm9 = container.arm9()?;
        let build_info = arm9.build_info()?;
        if self.yaml {
            serde_saphyr::to_io_writer(&mut std::io::stdout().lock(), build_info)?;
        } else {
            rprintln!("ARM9 build info:\n{}", build_info.display(2))?;
        }

        Ok(())
    }
}

/// Prints the contents of the ARM7 program.
#[derive(Args)]
struct DumpArm7 {
    /// Prints contents as raw bytes.
    #[arg(long, short = 'R')]
    raw: bool,
}

impl DumpArm7 {
    pub fn run(&self, container: RomContainer) -> Result<()> {
        let arm7 = container.arm7()?;
        print_hex(arm7.full_data(), self.raw, arm7.base_address())?;

        Ok(())
    }
}

/// Prints the contents of the ARM9 overlay table.
#[derive(Args)]
struct DumpArm9OverlayTable {
    #[arg(long, short = 'v')]
    verify: bool,
    /// Prints the byte contents of the overlay table.
    #[arg(long, short = 'b')]
    bytes: bool,
    /// Prints the overlay table as raw bytes.
    #[arg(long, short = 'R')]
    raw: bool,
    /// Output in YAML format.
    #[arg(long)]
    yaml: bool,
}

impl DumpArm9OverlayTable {
    pub fn run(&self, container: RomContainer) -> Result<()> {
        let mut arm9 = container.arm9()?;
        arm9.decompress()?;
        let arm9_ovt = container.arm9_overlay_table()?;

        if self.yaml {
            serde_saphyr::to_io_writer(&mut std::io::stdout().lock(), &arm9_ovt)?;
            return Ok(());
        }

        if self.bytes {
            let bytes = arm9_ovt.as_bytes();
            print_hex(bytes, self.raw, container.header()?.arm9_overlays.offset)?;
            return Ok(());
        }

        if self.verify {
            if arm9_ovt.is_signed() {
                let hmac_sha1_key = arm9.hmac_sha1_key()?.context("Failed to get HMAC-SHA1 key")?;
                let hmac_sha1 = HmacSha1::new(hmac_sha1_key);

                if arm9_ovt.verify_signature(&hmac_sha1) {
                    rprintln!("ARM9 overlay table signature is valid")?;
                } else {
                    rprintln!("ARM9 overlay table signature is invalid")?;
                }
            } else {
                rprintln!("ARM9 overlay table has no signature")?;
            }
            return Ok(());
        }

        rprintln!("ARM9 overlay table:\n{}", arm9_ovt.display(2))?;

        Ok(())
    }
}

/// Prints the contents of the ARM7 overlay table.
#[derive(Args)]
struct DumpArm7OverlayTable {
    /// Output in YAML format.
    #[arg(long)]
    yaml: bool,
}

impl DumpArm7OverlayTable {
    pub fn run(&self, container: RomContainer) -> Result<()> {
        let arm7_ovt = container.arm7_overlay_table()?;
        if self.yaml {
            serde_saphyr::to_io_writer(&mut std::io::stdout().lock(), &arm7_ovt)?;
            return Ok(());
        }
        rprintln!("ARM7 overlay table:\n{}", arm7_ovt.display(2))?;

        Ok(())
    }
}

/// Prints information about autoload blocks.
#[derive(Args)]
struct DumpAutoloadInfo {
    /// Output in YAML format.
    #[arg(long)]
    yaml: bool,
}

impl DumpAutoloadInfo {
    pub fn run(&self, container: RomContainer) -> Result<()> {
        let mut arm9 = container.arm9()?;
        arm9.decompress()?;
        let autoload_infos = arm9.autoload_infos()?;
        if self.yaml {
            serde_saphyr::to_io_writer(&mut std::io::stdout().lock(), &autoload_infos)?;
        } else {
            for autoload_info in autoload_infos {
                rprintln!("Autoload info:\n{}", autoload_info.display(2))?;
            }
        }

        Ok(())
    }
}

/// Prints the contents of an ARM9 autoload block.
#[derive(Args)]
struct DumpAutoload {
    /// The autoload block's index.
    index: usize,

    /// Prints contents as raw bytes.
    #[arg(long, short = 'R')]
    raw: bool,
}

impl DumpAutoload {
    pub fn run(&self, container: RomContainer) -> Result<()> {
        let mut arm9 = container.arm9()?;
        arm9.decompress()?;
        let autoloads = arm9.autoloads()?;
        if autoloads.is_empty() {
            bail!("There are no autoloads");
        }
        #[allow(clippy::arithmetic_side_effects)] // autoloads is not empty
        if self.index >= autoloads.len() {
            bail!("Cannot print autoload at index {}, max index is {}", self.index, autoloads.len() - 1);
        }
        #[allow(clippy::indexing_slicing)] // index is manually checked
        let autoload = &autoloads[self.index];
        print_hex(autoload.full_data(), self.raw, autoload.base_address())?;

        Ok(())
    }
}

/// Shows the contents of the file name table.
#[derive(Args)]
struct DumpFnt {}

impl DumpFnt {
    pub fn run(&self, container: RomContainer) -> Result<()> {
        let fnt = container.fnt()?;
        let fat = container.fat()?;
        let root = rom::FileSystem::parse(&fnt, fat, container.rom())?;
        rprintln!("Files:\n{}", root.display(2))?;

        Ok(())
    }
}

/// Shows the contents of the banner.
#[derive(Args)]
struct DumpBanner {}

impl DumpBanner {
    pub fn run(&self, container: RomContainer) -> Result<()> {
        let banner = container.banner()?;
        rprintln!("ROM banner:\n{}", banner.display(2))?;

        Ok(())
    }
}

/// Prints the contents of an ARM9 overlay.
#[derive(Args)]
struct DumpArm9Overlay {
    /// The overlay index.
    index: usize,

    /// Compare LZ77 compression algorithm output to the ROM.
    #[arg(long, short = 'L')]
    compare_lz77: bool,

    /// Shows the LZ77 tokens of a compressed module.
    #[arg(long, short = 'z')]
    show_lz77_tokens: bool,

    /// Prints contents as raw bytes.
    #[arg(long, short = 'R')]
    raw: bool,
}

impl DumpArm9Overlay {
    pub fn run(&self, container: RomContainer) -> Result<()> {
        let arm9_ovt = container.arm9_overlays()?;
        if arm9_ovt.is_empty() {
            bail!("There are no overlays");
        }
        #[allow(clippy::arithmetic_side_effects)] // arm9_ovt is not empty
        if self.index >= arm9_ovt.len() {
            bail!("Cannot print overlay with ID {}, max ID is {}", self.index, arm9_ovt.len() - 1);
        }

        let mut arm9 = container.arm9()?;
        arm9.decompress()?;

        #[allow(clippy::indexing_slicing)] // index is manually checked
        let mut overlay = Overlay::parse_arm9(&arm9_ovt[self.index], container.rom(), &arm9)?;

        if container.decompress() && overlay.is_compressed() {
            overlay.decompress()?;
        }
        if container.compress() && !overlay.is_compressed() {
            overlay.compress()?;
        }

        if self.compare_lz77 {
            let mut recompressed = overlay.clone();
            recompressed.decompress()?;
            recompressed.compress()?;

            compare_lz77(overlay.full_data(), recompressed.full_data(), 0, overlay.base_address() as usize)?;
        }

        if self.show_lz77_tokens {
            let tokens = Lz77 {}.decompress(overlay.full_data())?.tokens;
            rprintln!("{tokens}")?;
        }

        if !self.compare_lz77 && !self.show_lz77_tokens {
            print_hex(overlay.full_data(), self.raw, overlay.base_address())?;
        }

        Ok(())
    }
}

/// Prints the contents of an ARM7 overlay.
#[derive(Args)]
struct DumpArm7Overlay {
    /// The overlay index.
    index: usize,

    /// Prints contents as raw bytes.
    #[arg(long, short = 'R')]
    raw: bool,
}

impl DumpArm7Overlay {
    pub fn run(&self, container: RomContainer) -> Result<()> {
        let arm7_ovt = container.arm7_overlays()?;
        if arm7_ovt.is_empty() {
            bail!("There are no overlays");
        }
        #[allow(clippy::arithmetic_side_effects)] // arm9_ovt is not empty
        if self.index >= arm7_ovt.len() {
            bail!("Cannot print overlay with ID {}, max ID is {}", self.index, arm7_ovt.len() - 1);
        }

        #[allow(clippy::indexing_slicing)] // index is manually checked
        let overlay = Overlay::parse_arm7(&arm7_ovt[self.index], container.rom())?;
        print_hex(overlay.full_data(), self.raw, overlay.base_address())?;

        Ok(())
    }
}

fn compare_lz77(data_before: &[u8], data_after: &[u8], start: usize, base_address: usize) -> Result<()> {
    let before = data_before.len();
    let after = data_after.len();

    let mut equal = true;
    if before != after {
        rprintln!("Wrong size: before = {before:#x}, after = {after:#x}")?;
        equal = false;
    }

    let before = data_before.iter().enumerate().skip(start).rev();
    let after = data_after.iter().enumerate().skip(start).rev();

    #[allow(clippy::arithmetic_side_effects)] // numbers are small enough in practice
    for ((addr_before, value_before), (addr_after, value_after)) in before.zip(after) {
        let addr_before = addr_before + base_address;
        let addr_after = addr_after + base_address;
        if value_before != value_after {
            rprintln!("{addr_before:08x}: {value_before:02x}  =>  {addr_after:08x}: {value_after:02x}")?;
            equal = false;
        }
    }

    if equal {
        rprintln!("Compression matched")?;
    }
    Ok(())
}

/// Prints the contents of the ARM9 footer.
#[derive(Args)]
struct DumpArm9Footer {
    /// Output in YAML format.
    #[arg(long)]
    yaml: bool,
}

impl DumpArm9Footer {
    pub fn run(&self, container: RomContainer) -> Result<()> {
        if let Some(arm9_footer) = container.arm9_footer()? {
            if self.yaml {
                serde_saphyr::to_io_writer(&mut std::io::stdout().lock(), arm9_footer)?;
            } else {
                rprintln!("ARM9 footer:\n{}", arm9_footer.display(2))?;
            }
        } else {
            rprintln!("No ARM9 footer")?;
        }

        Ok(())
    }
}

/// Prints the ARM9 overlay signatures.
#[derive(Args)]
struct DumpArm9OverlaySignatures {
    #[arg(long, short = 'c')]
    compute: bool,
    #[arg(long, short = 'v')]
    verify: bool,
}

impl DumpArm9OverlaySignatures {
    pub fn run(&self, container: RomContainer) -> Result<()> {
        let rom = container.plain_rom()?;

        if self.verify {
            let mut arm9 = rom.arm9().clone();
            arm9.decompress()?;
            let hmac_sha1_key = arm9.hmac_sha1_key()?.context("Failed to get HMAC-SHA1 key")?;
            let hmac_sha1 = HmacSha1::new(hmac_sha1_key);
            for overlay in rom.arm9_overlays() {
                if overlay.is_signed() {
                    if overlay.verify_signature(&hmac_sha1)? {
                        rprintln!("ARM9 overlay {} signature is valid", overlay.id())?;
                    } else {
                        rprintln!("ARM9 overlay {} signature is invalid", overlay.id())?;
                    }
                } else {
                    rprintln!("ARM9 overlay {} has no signature", overlay.id())?;
                }
            }
            return Ok(());
        }

        if self.compute {
            let mut arm9 = rom.arm9().clone();
            arm9.decompress()?;
            let hmac_sha1_key = arm9.hmac_sha1_key()?.context("Failed to get HMAC-SHA1 key")?;
            let hmac_sha1 = HmacSha1::new(hmac_sha1_key);
            for overlay in rom.arm9_overlays() {
                let signature = overlay.compute_signature(&hmac_sha1)?;
                rprintln!("ARM9 overlay {} signature: {}", overlay.id(), signature)?;
            }
        } else {
            for overlay in rom.arm9_overlays() {
                if let Some(signature) = overlay.signature() {
                    rprintln!("ARM9 overlay {} signature: {}", overlay.id(), signature)?;
                } else {
                    rprintln!("ARM9 overlay {} has no signature", overlay.id())?;
                }
            }
        }

        Ok(())
    }
}

/// Prints the multiboot (download play) signature.
#[derive(Args)]
struct DumpMultibootSignature {
    /// Output in YAML format.
    #[arg(long)]
    yaml: bool,
}

impl DumpMultibootSignature {
    pub fn run(&self, container: RomContainer) -> Result<()> {
        let rom = container.plain_rom()?;

        if let Some(multiboot_signature) = rom.multiboot_signature() {
            if self.yaml {
                serde_saphyr::to_io_writer(&mut std::io::stdout().lock(), multiboot_signature)?;
            } else {
                rprintln!("{}", multiboot_signature.display(2))?;
            }
        } else {
            rprintln!("No multiboot signature found")?;
        }

        Ok(())
    }
}

/// Prints libraries used by the game.
#[derive(Args)]
struct DumpLibraries {
    /// Output in YAML format.
    #[arg(long)]
    yaml: bool,
}

impl DumpLibraries {
    pub fn run(&self, container: RomContainer) -> Result<()> {
        let arm9 = container.arm9()?;
        let libraries = arm9.libraries()?;

        if self.yaml {
            serde_saphyr::to_io_writer(&mut std::io::stdout().lock(), &libraries)?;
        } else {
            if libraries.is_empty() {
                rprintln!("No libraries found")?;
            }
            for library in libraries {
                rprintln!("{}", library.display(2))?;
            }
        }

        Ok(())
    }
}

/// Prints information about DS Protect usage.
#[derive(Args)]
struct DumpDsProt {
    /// Output in YAML format.
    #[arg(long)]
    yaml: bool,
}

impl DumpDsProt {
    pub fn run(&self, container: RomContainer) -> Result<()> {
        let mut rom = container.plain_rom()?;

        let arm9 = rom.arm9_mut();
        arm9.decompress()?;
        for overlay in rom.arm9_overlays_mut() {
            overlay.decompress()?;
        }

        let options = DsProtDecryptOptions { decode_relocations: true };

        let arm9 = rom.arm9_mut();
        if !self.yaml {
            if let Some(dsprot_result) = arm9.dsprot_state().as_option() {
                rprintln!("DS Protect found in ARM9 main:\n{}", dsprot_result.display(2))?;
            }

            for overlay in rom.arm9_overlays_mut() {
                if let Some(dsprot_result) = overlay.dsprot_state().as_option() {
                    rprintln!("DS Protect found in ARM9 overlay {}:\n{}", overlay.id(), dsprot_result.display(2))?;
                }
            }
        } else {
            let mut details_list = HashMap::new();
            if let Some(details) = arm9.decrypt_dsprot(&options)?.cloned() {
                details_list.insert("arm9".to_string(), details);
            }
            for overlay in rom.arm9_overlays_mut() {
                if let Some(details) = overlay.decrypt_dsprot(&options)?.cloned() {
                    details_list.insert(format!("ov{:03}", overlay.id()), details);
                }
            }
            serde_saphyr::to_io_writer(&mut std::io::stdout().lock(), &details_list)?;
        }

        Ok(())
    }
}

/// Prints the contents of the ARM9i program.
#[derive(Args)]
struct DumpArm9i {
    /// Prints contents as raw bytes.
    #[arg(long, short = 'R')]
    raw: bool,
}

impl DumpArm9i {
    pub fn run(&self, container: RomContainer) -> Result<()> {
        let (arm9i, _) = container.arm9i()?;
        print_hex(arm9i.full_data(), self.raw, arm9i.offsets().base_address)?;

        Ok(())
    }
}

/// Prints the contents of the ARM7i program.
#[derive(Args)]
struct DumpArm7i {
    /// Prints contents as raw bytes.
    #[arg(long, short = 'R')]
    raw: bool,
}

impl DumpArm7i {
    pub fn run(&self, container: RomContainer) -> Result<()> {
        let (arm7i, _) = container.arm7i()?;
        print_hex(arm7i.full_data(), self.raw, arm7i.offsets().base_address)?;

        Ok(())
    }
}

/// Shows the contents of the ARM9i build info.
#[derive(Args)]
struct DumpArm9iBuildInfo {
    /// Output in YAML format.
    #[arg(long)]
    yaml: bool,
}

impl DumpArm9iBuildInfo {
    pub fn run(&self, container: RomContainer) -> Result<()> {
        let (arm9i, arm9) = container.arm9i()?;
        let build_info = arm9i.build_info(&arm9)?;
        if self.yaml {
            serde_saphyr::to_io_writer(&mut std::io::stdout().lock(), build_info)?;
        } else {
            rprintln!("ARM9i build info:\n{}", build_info.display(2))?;
        }

        Ok(())
    }
}

/// Shows the contents of the ARM7i build info.
#[derive(Args)]
struct DumpArm7iBuildInfo {
    /// Output in YAML format.
    #[arg(long)]
    yaml: bool,
}

impl DumpArm7iBuildInfo {
    pub fn run(&self, container: RomContainer) -> Result<()> {
        let (arm7i, arm7) = container.arm7i()?;
        let build_info = arm7i.build_info(&arm7)?;
        if self.yaml {
            serde_saphyr::to_io_writer(&mut std::io::stdout().lock(), build_info)?;
        } else {
            rprintln!("ARM7i build info:\n{}", build_info.display(2))?;
        }

        Ok(())
    }
}

/// Prints information about ARM9i autoload blocks.
#[derive(Args)]
struct DumpArm9iAutoloadInfo {
    /// Output in YAML format.
    #[arg(long)]
    yaml: bool,
}

impl DumpArm9iAutoloadInfo {
    pub fn run(&self, container: RomContainer) -> Result<()> {
        let (arm9i, arm9) = container.arm9i()?;
        let autoload_infos = arm9i.autoload_infos(&arm9)?;
        if self.yaml {
            serde_saphyr::to_io_writer(&mut std::io::stdout().lock(), &autoload_infos)?;
        } else {
            for autoload_info in autoload_infos {
                rprintln!("Autoload info:\n{}", autoload_info.display(2))?;
            }
        }

        Ok(())
    }
}

/// Prints information about ARM7i autoload blocks.
#[derive(Args)]
struct DumpArm7iAutoloadInfo {
    /// Output in YAML format.
    #[arg(long)]
    yaml: bool,
}

impl DumpArm7iAutoloadInfo {
    pub fn run(&self, container: RomContainer) -> Result<()> {
        let (arm7i, arm7) = container.arm7i()?;
        let autoload_infos = arm7i.autoload_infos(&arm7)?;
        if self.yaml {
            serde_saphyr::to_io_writer(&mut std::io::stdout().lock(), &autoload_infos)?;
        } else {
            for autoload_info in autoload_infos {
                rprintln!("Autoload info:\n{}", autoload_info.display(2))?;
            }
        }

        Ok(())
    }
}

/// Prints the contents of an ARM9i autoload block.
#[derive(Args)]
struct DumpArm9iAutoload {
    /// The autoload block's index.
    index: usize,

    /// Prints contents as raw bytes.
    #[arg(long, short = 'R')]
    raw: bool,
}

impl DumpArm9iAutoload {
    pub fn run(&self, container: RomContainer) -> Result<()> {
        let (arm9i, arm9) = container.arm9i()?;
        let autoloads = arm9i.autoloads(&arm9)?;
        if autoloads.is_empty() {
            bail!("There are no autoloads");
        }
        #[allow(clippy::arithmetic_side_effects)] // autoloads is not empty
        if self.index >= autoloads.len() {
            bail!("Cannot print autoload at index {}, max index is {}", self.index, autoloads.len() - 1);
        }
        #[allow(clippy::indexing_slicing)] // index is manually checked
        let autoload = &autoloads[self.index];
        print_hex(autoload.full_data(), self.raw, autoload.base_address())?;

        Ok(())
    }
}

/// Prints the contents of an ARM7i autoload block.
#[derive(Args)]
struct DumpArm7iAutoload {
    /// The autoload block's index.
    index: usize,

    /// Prints contents as raw bytes.
    #[arg(long, short = 'R')]
    raw: bool,
}

impl DumpArm7iAutoload {
    pub fn run(&self, container: RomContainer) -> Result<()> {
        let (arm7i, arm7) = container.arm7i()?;
        let autoloads = arm7i.autoloads(&arm7)?;
        if autoloads.is_empty() {
            bail!("There are no autoloads");
        }
        #[allow(clippy::arithmetic_side_effects)] // autoloads is not empty
        if self.index >= autoloads.len() {
            bail!("Cannot print autoload at index {}, max index is {}", self.index, autoloads.len() - 1);
        }
        #[allow(clippy::indexing_slicing)] // index is manually checked
        let autoload = &autoloads[self.index];
        print_hex(autoload.full_data(), self.raw, autoload.base_address())?;

        Ok(())
    }
}
