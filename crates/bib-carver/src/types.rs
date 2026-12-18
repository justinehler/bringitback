//! Public data types shared by the carving engine and its callers.

use std::fmt;

/// Broad category of a carved file, used for filtering and UI grouping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FileCategory {
    /// Still images and camera RAW files.
    Photo,
    /// Video containers.
    Video,
    /// Office, iWork, PDF and other documents.
    Document,
    /// Generic archives.
    Archive,
    /// Audio streams.
    Audio,
    /// Database files.
    Database,
    /// Plain UTF-8 text found by the low-priority text heuristic.
    Text,
}

impl FileCategory {
    /// Every category, in declaration order.
    pub const ALL: [FileCategory; 7] = [
        FileCategory::Photo,
        FileCategory::Video,
        FileCategory::Document,
        FileCategory::Archive,
        FileCategory::Audio,
        FileCategory::Database,
        FileCategory::Text,
    ];

    /// Human-readable plural label, suitable for grouping in a UI.
    pub const fn label(self) -> &'static str {
        match self {
            FileCategory::Photo => "Photos",
            FileCategory::Video => "Videos",
            FileCategory::Document => "Documents",
            FileCategory::Archive => "Archives",
            FileCategory::Audio => "Audio",
            FileCategory::Database => "Databases",
            FileCategory::Text => "Text",
        }
    }

    const fn bit(self) -> u8 {
        1u8 << (self as u8)
    }
}

impl fmt::Display for FileCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// A compact set of [`FileCategory`] values.
///
/// The default set enables every category except [`FileCategory::Text`],
/// because the text heuristic is an opt-in fallback.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CategorySet(u8);

impl CategorySet {
    /// The empty set.
    pub const fn empty() -> Self {
        CategorySet(0)
    }

    /// Every category, including text.
    pub const fn all() -> Self {
        let mut bits = 0u8;
        let mut i = 0;
        while i < FileCategory::ALL.len() {
            bits |= FileCategory::ALL[i].bit();
            i += 1;
        }
        CategorySet(bits)
    }

    /// Returns a copy of the set with `category` added.
    #[must_use]
    pub const fn with(self, category: FileCategory) -> Self {
        CategorySet(self.0 | category.bit())
    }

    /// Returns a copy of the set with `category` removed.
    #[must_use]
    pub const fn without(self, category: FileCategory) -> Self {
        CategorySet(self.0 & !category.bit())
    }

    /// Adds `category` to the set.
    pub fn insert(&mut self, category: FileCategory) {
        self.0 |= category.bit();
    }

    /// Removes `category` from the set.
    pub fn remove(&mut self, category: FileCategory) {
        self.0 &= !category.bit();
    }

    /// Whether `category` is in the set.
    pub const fn contains(self, category: FileCategory) -> bool {
        self.0 & category.bit() != 0
    }

    /// Whether the set is empty.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Iterates over the categories in the set.
    pub fn iter(self) -> impl Iterator<Item = FileCategory> {
        FileCategory::ALL
            .into_iter()
            .filter(move |c| self.contains(*c))
    }
}

impl Default for CategorySet {
    fn default() -> Self {
        CategorySet::all().without(FileCategory::Text)
    }
}

impl FromIterator<FileCategory> for CategorySet {
    fn from_iter<I: IntoIterator<Item = FileCategory>>(iter: I) -> Self {
        let mut set = CategorySet::empty();
        for c in iter {
            set.insert(c);
        }
        set
    }
}

impl fmt::Debug for CategorySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

/// How much the carver trusts a hit.
///
/// Ordered so that `Low < Medium < High`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Confidence {
    /// Header matched but the structure is truncated, corrupt, heuristic, or
    /// the size was clamped.
    Low,
    /// Header and size fields are consistent, but there is no independent
    /// end-of-file structure to confirm them.
    Medium,
    /// The full structure was walked and its end (footer, trailer, last box,
    /// final page or frame) was confirmed.
    High,
}

/// The detector family that produced a hit. Used as the key for per-format
/// maximum file sizes in [`crate::CarveConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SignatureKind {
    /// JPEG / JFIF / EXIF.
    Jpeg,
    /// PNG.
    Png,
    /// GIF87a / GIF89a.
    Gif,
    /// WebP (RIFF).
    WebP,
    /// Windows bitmap.
    Bmp,
    /// TIFF and TIFF-based camera RAW (CR2, DNG, NEF, ARW, PEF, ORF, RW2).
    Tiff,
    /// ISO base media file format: MP4, MOV, M4V, M4A, 3GP, HEIC, AVIF, CR3.
    Isobmff,
    /// Matroska / WebM.
    Matroska,
    /// AVI (RIFF), including OpenDML `AVIX` extensions.
    Avi,
    /// MPEG-1 / MPEG-2 Program Stream (`.mpg`, `.vob`, `.vro`, VCD `.dat`).
    MpegPs,
    /// PDF.
    Pdf,
    /// ZIP and ZIP-based documents (OOXML, iWork, EPUB, ODF, JAR, APK).
    Zip,
    /// Rich Text Format.
    Rtf,
    /// SQLite 3 database.
    Sqlite,
    /// FLAC audio.
    Flac,
    /// WAV / RF64 audio.
    Wav,
    /// Ogg (Vorbis, Opus, FLAC, Theora).
    Ogg,
    /// MP3 (with ID3v2 tag, or a long run of MPEG audio frames).
    Mp3,
    /// UTF-8 text heuristic.
    Text,
    /// Fujifilm RAF camera RAW.
    Raf,
    /// Adobe Photoshop PSD / PSB.
    Psd,
    /// OpenEXR high dynamic range image.
    Exr,
    /// 7-Zip archive.
    SevenZip,
    /// RAR archive (v1.5-4.x and v5).
    Rar,
    /// gzip stream (one or more members).
    Gzip,
    /// Zstandard frames.
    Zstd,
    /// xz stream.
    Xz,
    /// bzip2 stream.
    Bzip2,
    /// POSIX / GNU tar archive.
    Tar,
    /// Apple binary property list.
    Bplist,
    /// Outlook PST / OST mail store.
    Pst,
    /// RFC 5322 e-mail message or mbox mailbox (opt-in, text category).
    Email,
    /// OLE2 compound file (legacy DOC, XLS, PPT, MSG and others).
    Ole2,
    /// KeePass KDBX password database.
    Kdbx,
    /// OpenPGP binary packet stream or ASCII-armored block.
    Pgp,
    /// Blender `.blend` project (uncompressed, block-walked to `ENDB`).
    Blend,
    /// FL Studio `.flp` project (`FLhd` header + `FLdt` event chunk).
    Flp,
    /// A user-defined signature rule (see [`crate::custom_rules`]).
    Custom,
}

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

impl SignatureKind {
    /// Every detector family.
    pub const ALL: [SignatureKind; 38] = [
        SignatureKind::Jpeg,
        SignatureKind::Png,
        SignatureKind::Gif,
        SignatureKind::WebP,
        SignatureKind::Bmp,
        SignatureKind::Tiff,
        SignatureKind::Isobmff,
        SignatureKind::Matroska,
        SignatureKind::Avi,
        SignatureKind::MpegPs,
        SignatureKind::Pdf,
        SignatureKind::Zip,
        SignatureKind::Rtf,
        SignatureKind::Sqlite,
        SignatureKind::Flac,
        SignatureKind::Wav,
        SignatureKind::Ogg,
        SignatureKind::Mp3,
        SignatureKind::Text,
        SignatureKind::Raf,
        SignatureKind::Psd,
        SignatureKind::Exr,
        SignatureKind::SevenZip,
        SignatureKind::Rar,
        SignatureKind::Gzip,
        SignatureKind::Zstd,
        SignatureKind::Xz,
        SignatureKind::Bzip2,
        SignatureKind::Tar,
        SignatureKind::Bplist,
        SignatureKind::Pst,
        SignatureKind::Email,
        SignatureKind::Ole2,
        SignatureKind::Kdbx,
        SignatureKind::Pgp,
        SignatureKind::Blend,
        SignatureKind::Flp,
        SignatureKind::Custom,
    ];

    /// The default upper bound on the size of a single carved file of this
    /// kind. Structures that claim more are clamped and reported with
    /// [`Confidence::Low`] and `size_validated == false`.
    pub const fn default_max_file_size(self) -> u64 {
        match self {
            SignatureKind::Jpeg => 128 * MIB,
            SignatureKind::Png => 256 * MIB,
            SignatureKind::Gif => 128 * MIB,
            SignatureKind::WebP => 128 * MIB,
            SignatureKind::Bmp => 512 * MIB,
            SignatureKind::Tiff => 2 * GIB,
            SignatureKind::Isobmff => 256 * GIB,
            SignatureKind::Matroska => 256 * GIB,
            SignatureKind::Avi => 64 * GIB,
            SignatureKind::MpegPs => 64 * GIB,
            SignatureKind::Pdf => 512 * MIB,
            SignatureKind::Zip => 16 * GIB,
            SignatureKind::Rtf => 256 * MIB,
            SignatureKind::Sqlite => 64 * GIB,
            SignatureKind::Flac => 4 * GIB,
            SignatureKind::Wav => 16 * GIB,
            SignatureKind::Ogg => 8 * GIB,
            SignatureKind::Mp3 => 2 * GIB,
            SignatureKind::Text => 16 * MIB,
            SignatureKind::Raf => 512 * MIB,
            SignatureKind::Psd => 4 * GIB,
            SignatureKind::Exr => 2 * GIB,
            SignatureKind::SevenZip => 64 * GIB,
            SignatureKind::Rar => 64 * GIB,
            SignatureKind::Gzip => 16 * GIB,
            SignatureKind::Zstd => 16 * GIB,
            SignatureKind::Xz => 16 * GIB,
            SignatureKind::Bzip2 => 4 * GIB,
            SignatureKind::Tar => 64 * GIB,
            SignatureKind::Bplist => 128 * MIB,
            SignatureKind::Pst => 64 * GIB,
            SignatureKind::Email => 256 * MIB,
            SignatureKind::Ole2 => 4 * GIB,
            SignatureKind::Kdbx => GIB,
            SignatureKind::Pgp => 4 * GIB,
            SignatureKind::Blend => 16 * GIB,
            SignatureKind::Flp => 512 * MIB,
            SignatureKind::Custom => 4 * GIB,
        }
    }

    /// Short lowercase name of the detector family.
    pub const fn name(self) -> &'static str {
        match self {
            SignatureKind::Jpeg => "jpeg",
            SignatureKind::Png => "png",
            SignatureKind::Gif => "gif",
            SignatureKind::WebP => "webp",
            SignatureKind::Bmp => "bmp",
            SignatureKind::Tiff => "tiff",
            SignatureKind::Isobmff => "isobmff",
            SignatureKind::Matroska => "matroska",
            SignatureKind::Avi => "avi",
            SignatureKind::MpegPs => "mpeg_ps",
            SignatureKind::Pdf => "pdf",
            SignatureKind::Zip => "zip",
            SignatureKind::Rtf => "rtf",
            SignatureKind::Sqlite => "sqlite",
            SignatureKind::Flac => "flac",
            SignatureKind::Wav => "wav",
            SignatureKind::Ogg => "ogg",
            SignatureKind::Mp3 => "mp3",
            SignatureKind::Text => "text",
            SignatureKind::Raf => "raf",
            SignatureKind::Psd => "psd",
            SignatureKind::Exr => "exr",
            SignatureKind::SevenZip => "7z",
            SignatureKind::Rar => "rar",
            SignatureKind::Gzip => "gzip",
            SignatureKind::Zstd => "zstd",
            SignatureKind::Xz => "xz",
            SignatureKind::Bzip2 => "bzip2",
            SignatureKind::Tar => "tar",
            SignatureKind::Bplist => "bplist",
            SignatureKind::Pst => "pst",
            SignatureKind::Email => "email",
            SignatureKind::Ole2 => "ole2",
            SignatureKind::Kdbx => "kdbx",
            SignatureKind::Pgp => "pgp",
            SignatureKind::Blend => "blend",
            SignatureKind::Flp => "flp",
            SignatureKind::Custom => "custom",
        }
    }
}

impl fmt::Display for SignatureKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A file found by the carver.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CarvedFile {
    /// Sequential identifier, unique within one carving run, in delivery order.
    pub id: u64,
    /// Detector family that produced the hit.
    pub kind: SignatureKind,
    /// Broad category.
    pub category: FileCategory,
    /// Lowercase file extension without the dot, for example `"jpg"`.
    pub extension: &'static str,
    /// MIME type.
    pub mime_type: &'static str,
    /// Absolute byte offset of the first byte of the file in the source.
    pub offset: u64,
    /// Size in bytes.
    pub size: u64,
    /// How much the carver trusts this hit.
    pub confidence: Confidence,
    /// `true` when the end of the file was confirmed structurally (footer,
    /// trailer, final box, last page or frame, consistent size fields);
    /// `false` when the file was truncated, corrupt, or clamped to the
    /// configured maximum size.
    pub size_validated: bool,
    /// A deterministic file name for exporting the hit.
    pub suggested_name: String,
    /// Whether the byte range overlaps an extent already recovered from APFS
    /// metadata.
    pub overlaps_known_extent: bool,
    /// Number of bytes of the hit covered by known extents.
    pub known_extent_overlap_bytes: u64,
}

impl CarvedFile {
    /// One past the last byte of the file.
    pub fn end(&self) -> u64 {
        self.offset.saturating_add(self.size)
    }

    /// Fraction (0.0 to 1.0) of the hit covered by known extents.
    pub fn known_extent_overlap_fraction(&self) -> f64 {
        if self.size == 0 {
            0.0
        } else {
            self.known_extent_overlap_bytes as f64 / self.size as f64
        }
    }
}

/// Periodic progress report from a carving run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CarveProgress {
    /// Bytes of the scan range already scanned.
    pub bytes_scanned: u64,
    /// Total bytes in the scan range.
    pub total_bytes: u64,
    /// Files delivered so far.
    pub files_found: u64,
}

impl CarveProgress {
    /// Completed fraction, from 0.0 to 1.0.
    pub fn fraction(&self) -> f64 {
        if self.total_bytes == 0 {
            1.0
        } else {
            self.bytes_scanned as f64 / self.total_bytes as f64
        }
    }
}

/// Final result of a carving run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CarveSummary {
    /// Bytes of the scan range scanned before the run finished or stopped.
    pub bytes_scanned: u64,
    /// Total bytes in the scan range.
    pub total_bytes: u64,
    /// Files delivered to the hit callback.
    pub files_found: u64,
    /// Hits suppressed by the category filter or the overlap policy.
    pub files_filtered: u64,
    /// Whether the run stopped early because the stop flag was raised.
    pub cancelled: bool,
    /// Bytes that could not be read (I/O errors) and were treated as zeros.
    pub unreadable_bytes: u64,
}
