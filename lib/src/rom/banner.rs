use std::{
    io::{self, BufReader, BufWriter},
    path::{Path, PathBuf},
};

use image::{GenericImageView, ImageError, ImageReader, Rgba, RgbaImage};
use serde::{Deserialize, Serialize};
use snafu::{Backtrace, Snafu};

use super::{
    ImageSize,
    raw::{self, BannerAnimation, BannerBitmap, BannerPalette, BannerVersion, Language},
};
use crate::{
    crc::CRC_16_MODBUS,
    error::{DataOutOfBoundsError, OverflowError, slice_data},
    io::{FileError, create_file, open_file},
    rom::raw::BANNER_SIZE,
    str::Unicode16Array,
};

/// ROM banner.
#[derive(Serialize, Deserialize, Default)]
pub struct Banner {
    version: BannerVersion,
    /// Game title in different languages.
    pub title: BannerTitle,
    /// Icon to show on the home screen.
    pub images: BannerImages,
    /// Keyframes for animated icons.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keyframes: Option<Vec<BannerKeyframe>>,
}

/// Errors related to [`Banner`].
#[derive(Debug, Snafu)]
pub enum BannerError {
    /// See [`BannerImageError`].
    #[snafu(transparent)]
    BannerFile {
        /// Source error.
        source: BannerImageError,
    },
    /// Occurs when trying to build a banner to place in the ROM, but there were too many keyframes.
    #[snafu(display("maximum keyframe count is {max} but got {actual}:\n{backtrace}"))]
    TooManyKeyframes {
        /// Max allowed amount.
        max: usize,
        /// Actual amount.
        actual: usize,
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
}

impl Banner {
    #[inline(always)]
    fn load_title(banner: &raw::Banner, version: BannerVersion, language: Language) -> Option<String> {
        if version.supports_language(language) {
            banner.title(language).map(|title| title.to_string())
        } else {
            None
        }
    }

    /// Loads from a raw banner.
    pub fn load_raw(banner: &raw::Banner) -> Self {
        let version = banner.version();
        let animation = banner.animation();
        let images = BannerImages::new(BannerImagesOptions {
            bitmap: *banner.bitmap(),
            palette: *banner.palette(),
            animation: animation.copied(),
        });
        let keyframes = if let Some(animation) = animation {
            // A keyframe full of zeros ends the animation
            let used = animation.keyframes.iter().rposition(|keyframe| bytemuck::bytes_of(keyframe) != [0, 0]);
            #[allow(clippy::indexing_slicing)] // always in bounds
            #[allow(clippy::arithmetic_side_effects)] // small number
            let keyframes = animation.keyframes[..used.map_or(0, |i| i + 1)].iter().map(BannerKeyframe::load_raw).collect();
            Some(keyframes)
        } else {
            None
        };
        Self {
            version,
            #[allow(clippy::unwrap_used)] // these 6 languages are in all banner versions
            title: BannerTitle {
                japanese: Self::load_title(banner, version, Language::Japanese).unwrap(),
                english: Self::load_title(banner, version, Language::English).unwrap(),
                french: Self::load_title(banner, version, Language::French).unwrap(),
                german: Self::load_title(banner, version, Language::German).unwrap(),
                italian: Self::load_title(banner, version, Language::Italian).unwrap(),
                spanish: Self::load_title(banner, version, Language::Spanish).unwrap(),
                chinese: Self::load_title(banner, version, Language::Chinese),
                korean: Self::load_title(banner, version, Language::Korean),
            },
            images,
            keyframes,
        }
    }

    fn crc(&self, banner: &mut raw::Banner, version: BannerVersion) -> Result<(), DataOutOfBoundsError> {
        if self.version >= version {
            let crc_slice = slice_data(banner.full_data(), version.crc_range(), || "banner CRC slice")?;
            let checksum = CRC_16_MODBUS.checksum(crc_slice);
            banner.set_crc(version.crc_index(), checksum);
        }
        Ok(())
    }

    /// Builds a raw banner to place in a ROM.
    ///
    /// # Errors
    ///
    /// This function will return an error if the banner version is not yet supported by this library, or there are too many
    /// keyframes.
    pub fn build(&self) -> Result<raw::Banner<'_>, BannerError> {
        if let Some(keyframes) = &self.keyframes
            && keyframes.len() > 64
        {
            TooManyKeyframesSnafu { max: 64usize, actual: keyframes.len() }.fail()?;
        }

        let mut banner = raw::Banner::new(self.version);
        self.title.copy_to_banner(&mut banner);

        *banner.bitmap_mut() = self.images.bitmap;
        *banner.palette_mut() = self.images.palette;

        if let Some(animation) = banner.animation_mut() {
            if let Some(bitmaps) = &self.images.animation_bitmaps {
                for (slot, bitmap) in animation.bitmaps.iter_mut().zip(bitmaps.iter()) {
                    *slot = *bitmap;
                }
            }
            if let Some(palettes) = &self.images.animation_palettes {
                for (slot, palette) in animation.palettes.iter_mut().zip(palettes.iter()) {
                    *slot = *palette;
                }
            }
            let keyframes = self.keyframes.as_deref().unwrap_or_default();
            for (slot, keyframe) in animation.keyframes.iter_mut().zip(keyframes.iter()) {
                *slot = keyframe.build()?;
            }
            for slot in animation.keyframes.iter_mut().skip(keyframes.len()) {
                *slot = raw::BannerKeyframe::new();
            }
        }

        self.crc(&mut banner, BannerVersion::Original)?;
        self.crc(&mut banner, BannerVersion::China)?;
        self.crc(&mut banner, BannerVersion::Korea)?;
        self.crc(&mut banner, BannerVersion::Animated)?;

        Ok(banner)
    }

    /// Returns the version of this [`Banner`].
    pub fn version(&self) -> BannerVersion {
        self.version
    }
}

/// Icon for the [`Banner`].
#[derive(Default, Serialize, Deserialize)]
pub struct BannerImages {
    /// Main bitmap.
    #[serde(skip)]
    pub bitmap: BannerBitmap,
    /// Main palette.
    #[serde(skip)]
    pub palette: BannerPalette,
    /// Bitmaps for animated icon.
    #[serde(skip)]
    pub animation_bitmaps: Option<Box<[BannerBitmap]>>,
    /// Palettes for animated icon
    #[serde(skip)]
    pub animation_palettes: Option<Box<[BannerPalette]>>,

    /// Path to bitmap PNG.
    pub bitmap_path: PathBuf,
    /// Path to palette PNG.
    pub palette_path: PathBuf,
    /// Paths to the images of the animated icon, if this banner has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub animation_paths: Option<BannerAnimationPaths>,
}

/// Paths to the images of an animated banner icon.
#[derive(Clone, Serialize, Deserialize)]
pub struct BannerAnimationPaths {
    /// One entry per bitmap in the animation.
    pub bitmaps: Vec<BannerAnimationBitmapPath>,
    /// Paths to the palette PNGs, one per palette in the animation.
    pub palettes: Vec<PathBuf>,
}

/// Path to the PNG of one bitmap in an animated banner icon.
#[derive(Clone, Serialize, Deserialize)]
pub struct BannerAnimationBitmapPath {
    /// Path to the bitmap PNG.
    pub path: PathBuf,
    /// Index of the palette the PNG is rendered with. A keyframe can pair a bitmap with any of the animation's palettes, so
    /// this records which one the bitmap's colors have to be mapped back through to recover its palette indices.
    pub palette: usize,
}

/// Errors related to [`BannerImages`].
#[derive(Debug, Snafu)]
pub enum BannerImageError {
    /// See [`io::Error`].
    #[snafu(transparent)]
    Io {
        /// Source error.
        source: io::Error,
    },
    /// See [`FileError`].
    #[snafu(transparent)]
    File {
        /// Source error.
        source: FileError,
    },
    /// See [`png::EncodingError`].
    #[snafu(transparent)]
    PngEncoding {
        /// Source error.
        source: png::EncodingError,
    },
    /// See [`png::DecodingError`].
    #[snafu(transparent)]
    PngDecoding {
        /// Source error.
        source: png::DecodingError,
    },
    /// See [`ImageError`].
    #[snafu(transparent)]
    Image {
        /// Source error.
        source: ImageError,
    },
    /// Occurs when loading a banner image with the wrong size.
    #[snafu(display("banner icon must be {expected} pixels but got {actual} pixels:\n{backtrace}"))]
    WrongSize {
        /// Expected size.
        expected: ImageSize,
        /// Actual input size.
        actual: ImageSize,
        /// Backtrace to the source of the error.
        backtrace: Backtrace,
    },
    /// Occurs when the bitmap has a pixel not present in the palette.
    #[snafu(display("banner icon {bitmap:?} contains a pixel at {x},{y} which is not present in the palette:\n{backtrace}"))]
    InvalidPixel {
        /// Path to the bitmap.
        bitmap: PathBuf,
        /// X coordinate.
        x: u32,
        /// Y coordinate.
        y: u32,
        /// Backtrace to the source of the error.
        backtrace: Backtrace,
    },
}

/// Options for [`BannerImages::new`].
pub struct BannerImagesOptions {
    /// Main bitmap.
    pub bitmap: BannerBitmap,
    /// Main palette.
    pub palette: BannerPalette,
    /// Animated bitmaps, palettes and keyframes.
    pub animation: Option<BannerAnimation>,
}

impl BannerImages {
    /// Creates a new [`BannerImages`].
    pub fn new(options: BannerImagesOptions) -> Self {
        let BannerImagesOptions { bitmap, palette, animation } = options;

        let mut banner = Self {
            bitmap,
            palette,
            animation_bitmaps: None,
            animation_palettes: None,
            bitmap_path: "bitmap.png".into(),
            palette_path: "palette.png".into(),
            animation_paths: None,
        };

        if let Some(animation) = animation {
            banner.animation_paths = Some(BannerAnimationPaths {
                bitmaps: (0..animation.bitmaps.len())
                    .map(|i| BannerAnimationBitmapPath {
                        path: format!("anim_bitmap_{i}.png").into(),
                        palette: animation.palette_of(i),
                    })
                    .collect(),
                palettes: (0..animation.palettes.len()).map(|i| format!("anim_palette_{i}.png").into()).collect(),
            });
            banner.animation_bitmaps = Some(animation.bitmaps.into());
            banner.animation_palettes = Some(animation.palettes.into());
        }

        banner
    }

    /// Creates a new [`BannerImages`] from a bitmap and palette.
    #[deprecated(note = "use BannerImages::new instead")]
    pub fn from_bitmap(bitmap: BannerBitmap, palette: BannerPalette) -> Self {
        Self::new(BannerImagesOptions { bitmap, palette, animation: None })
    }

    fn load_palette(path: &Path) -> Result<BannerPalette, BannerImageError> {
        let palette_image = ImageReader::open(path)?.decode()?;
        if palette_image.width() != 16 || palette_image.height() != 1 {
            return WrongSizeSnafu {
                expected: ImageSize { width: 16, height: 1 },
                actual: ImageSize { width: palette_image.width(), height: palette_image.height() },
            }
            .fail();
        }

        let mut palette = BannerPalette([0u16; 16]);
        for (i, _, color) in palette_image.pixels() {
            let [r, g, b, _] = color.0;
            palette.set_color(i as usize, r, g, b);
        }
        Ok(palette)
    }

    fn try_load_indexed_png_bitmap(path: &Path, palette: &BannerPalette) -> Result<Option<BannerBitmap>, BannerImageError> {
        let file = open_file(path)?;
        let r = BufReader::new(file);
        let decoder = png::Decoder::new(r);
        let mut reader = match decoder.read_info() {
            Ok(reader) => reader,
            Err(png::DecodingError::Format(_)) => return Ok(None), // not a PNG
            Err(err) => return Err(err)?,
        };
        if reader.output_color_type() != (png::ColorType::Indexed, png::BitDepth::Four) {
            return Ok(None); // not 4bpp indexed
        }
        let info = reader.info();
        if info.width != BANNER_SIZE as u32 || info.height != BANNER_SIZE as u32 {
            return WrongSizeSnafu {
                expected: ImageSize { width: BANNER_SIZE as u32, height: BANNER_SIZE as u32 },
                actual: ImageSize { width: info.width, height: info.height },
            }
            .fail();
        }
        let Some(png_palette) = &info.palette else {
            return Ok(None); // no palette
        };
        if png_palette[..] != palette.as_plte_chunk() {
            return Ok(None); // different palette
        };
        let mut buf = [0; BANNER_SIZE * BANNER_SIZE * 4 / 8];
        reader.next_frame(&mut buf)?;
        Ok(Some(BannerBitmap::from_idat_chunk(&buf)))
    }

    fn load_bitmap(path: &Path, palette: &BannerPalette) -> Result<BannerBitmap, BannerImageError> {
        // Try to parse the bitmap as an indexed PNG to preserve palette indices when the palette
        // contains duplicate colors.
        if let Some(bitmap) = Self::try_load_indexed_png_bitmap(path, palette)? {
            return Ok(bitmap);
        }

        let bitmap_image = ImageReader::open(path)?.decode()?;
        if bitmap_image.width() != BANNER_SIZE as u32 || bitmap_image.height() != BANNER_SIZE as u32 {
            return WrongSizeSnafu {
                expected: ImageSize { width: BANNER_SIZE as u32, height: BANNER_SIZE as u32 },
                actual: ImageSize { width: bitmap_image.width(), height: bitmap_image.height() },
            }
            .fail();
        }

        let mut bitmap = BannerBitmap([0u8; 0x200]);
        for (x, y, color) in bitmap_image.pixels() {
            let [r, g, b, alpha] = color.0;
            let index = if alpha == 0 {
                0
            } else {
                let Some(index) = palette.index_of(r, g, b) else {
                    return InvalidPixelSnafu { bitmap: path.to_path_buf(), x, y }.fail();
                };
                index
            };
            bitmap.set_pixel(x as usize, y as usize, index as u8);
        }
        Ok(bitmap)
    }

    /// Loads the bitmap and palette, and the images of the animated icon if this banner has one.
    ///
    /// # Errors
    ///
    /// This function will return an error if [`Reader::open`] or [`Reader::decode`] fails, or if the images are the wrong
    /// size, or a bitmap has a color not present in its palette.
    pub fn load(&mut self, path: &Path) -> Result<(), BannerImageError> {
        let palette = Self::load_palette(&path.join(&self.palette_path))?;
        self.bitmap = Self::load_bitmap(&path.join(&self.bitmap_path), &palette)?;
        self.palette = palette;

        if let Some(animation_paths) = &self.animation_paths {
            let mut palettes = Vec::with_capacity(animation_paths.palettes.len());
            for palette_path in &animation_paths.palettes {
                let palette = Self::load_palette(&path.join(palette_path))?;
                palettes.push(palette);
            }

            let mut bitmaps = Vec::with_capacity(animation_paths.bitmaps.len());
            for bitmap in &animation_paths.bitmaps {
                let palette = palettes.get(bitmap.palette).unwrap_or(&palette);
                bitmaps.push(Self::load_bitmap(&path.join(&bitmap.path), palette)?);
            }

            self.animation_bitmaps = Some(bitmaps.into());
            self.animation_palettes = Some(palettes.into());
        }

        Ok(())
    }

    fn save_bitmap(bitmap: &BannerBitmap, palette: &BannerPalette, path: &Path) -> Result<(), BannerImageError> {
        let w = BufWriter::new(create_file(path)?);
        let mut encoder = png::Encoder::new(w, 32, 32);
        encoder.set_color(png::ColorType::Indexed);
        encoder.set_depth(png::BitDepth::Four); // 16 colors in the palette
        let plte = palette.as_plte_chunk();
        encoder.set_palette(&plte);
        let mut writer = encoder.write_header()?;
        writer.write_image_data(&bitmap.as_idat_chunk())?;
        writer.finish()?;
        Ok(())
    }

    fn save_palette(palette: &BannerPalette, path: &Path) -> Result<(), BannerImageError> {
        let mut palette_image = RgbaImage::new(16, 1);
        for index in 0..16 {
            palette_image.put_pixel(index as u32, 0, Rgba(palette.get_color(index)));
        }
        palette_image.save(path)?;
        Ok(())
    }

    /// Saves the bitmap and palette, and the images of the animated icon if this banner has one, to the given path.
    ///
    /// # Errors
    ///
    /// See [`RgbImage::save`].
    pub fn save_bitmap_file(&self, path: &Path) -> Result<(), BannerImageError> {
        Self::save_bitmap(&self.bitmap, &self.palette, &path.join(&self.bitmap_path))?;
        Self::save_palette(&self.palette, &path.join(&self.palette_path))?;

        if let Some(animation_paths) = &self.animation_paths {
            let palettes = self.animation_palettes.as_deref().unwrap_or_default();
            for (palette, palette_path) in palettes.iter().zip(animation_paths.palettes.iter()) {
                Self::save_palette(palette, &path.join(palette_path))?;
            }

            let bitmaps = self.animation_bitmaps.as_deref().unwrap_or_default();
            for (bitmap, bitmap_path) in bitmaps.iter().zip(animation_paths.bitmaps.iter()) {
                let palette = palettes.get(bitmap_path.palette).unwrap_or(&self.palette);
                Self::save_bitmap(bitmap, palette, &path.join(&bitmap_path.path))?;
            }
        }

        Ok(())
    }
}

/// Game title in different languages.
#[derive(Serialize, Deserialize, Default)]
pub struct BannerTitle {
    /// Japanese.
    pub japanese: String,
    /// English.
    pub english: String,
    /// French.
    pub french: String,
    /// German.
    pub german: String,
    /// Italian.
    pub italian: String,
    /// Spanish.
    pub spanish: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Chinese.
    pub chinese: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Korean.
    pub korean: Option<String>,
}

macro_rules! copy_title {
    ($banner:ident, $language:expr, $title:expr) => {
        if let Some(title) = $banner.title_mut($language) {
            *title = Unicode16Array::from($title.as_str());
        }
    };
}

impl BannerTitle {
    fn copy_to_banner(&self, banner: &mut raw::Banner) {
        copy_title!(banner, Language::Japanese, &self.japanese);
        copy_title!(banner, Language::English, &self.english);
        copy_title!(banner, Language::French, &self.french);
        copy_title!(banner, Language::German, &self.german);
        copy_title!(banner, Language::Italian, &self.italian);
        copy_title!(banner, Language::Spanish, &self.spanish);
        if let Some(chinese) = &self.chinese {
            copy_title!(banner, Language::Chinese, chinese);
        }
        if let Some(korean) = &self.korean {
            copy_title!(banner, Language::Korean, korean);
        }
    }
}

/// Keyframe for animated icon.
#[derive(Serialize, Deserialize)]
pub struct BannerKeyframe {
    /// Flips the bitmap vertically.
    pub flip_vertically: bool,
    /// Flips the bitmap horizontally.
    pub flip_horizontally: bool,
    /// Palette index.
    pub palette: usize,
    /// Bitmap index.
    pub bitmap: usize,
    /// Duration in frames.
    pub frame_duration: usize,
}

impl BannerKeyframe {
    /// Loads from a raw keyframe.
    pub fn load_raw(keyframe: &raw::BannerKeyframe) -> Self {
        Self {
            flip_vertically: keyframe.flip_vertically(),
            flip_horizontally: keyframe.flip_horizontally(),
            palette: keyframe.palette_index() as usize,
            bitmap: keyframe.bitmap_index() as usize,
            frame_duration: keyframe.frame_duration() as usize,
        }
    }

    /// Builds a raw keyframe.
    ///
    /// # Panics
    ///
    /// Panics if the frame duration, bitmap index or palette do not fit in the raw keyframe.
    pub fn build(&self) -> Result<raw::BannerKeyframe, OverflowError> {
        let frame_duration = self.frame_duration.try_into().map_err(|_| OverflowError::new("banner keyframe duration"))?;
        let bitmap_index = self.bitmap.try_into().map_err(|_| OverflowError::new("banner keyframe bitmap index"))?;
        let palette_index = self.palette.try_into().map_err(|_| OverflowError::new("banner keyframe palette index"))?;
        Ok(raw::BannerKeyframe::new()
            .with_frame_duration(frame_duration)
            .with_bitmap_index(bitmap_index)
            .with_palette_index(palette_index)
            .with_flip_horizontally(self.flip_horizontally)
            .with_flip_vertically(self.flip_vertically))
    }
}
