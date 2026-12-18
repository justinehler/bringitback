//! Coarse content categories shared by filesystem entries and carved hits.

use bib_carver::FileCategory;
use bib_fs::EntryKind;
use serde::{Deserialize, Serialize};

/// What kind of content an entry holds, for filtering and grouping in the UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryCategory {
    /// A directory.
    Folder,
    /// Still images and camera RAW files.
    Photo,
    /// Video.
    Video,
    /// Audio.
    Audio,
    /// Documents (office, PDF, iWork, e-books).
    Document,
    /// Archives and disk images.
    Archive,
    /// Databases.
    Database,
    /// Plain text and source code.
    Text,
    /// Anything else.
    #[default]
    Other,
}

impl EntryCategory {
    /// Every category.
    pub const ALL: [EntryCategory; 9] = [
        EntryCategory::Folder,
        EntryCategory::Photo,
        EntryCategory::Video,
        EntryCategory::Audio,
        EntryCategory::Document,
        EntryCategory::Archive,
        EntryCategory::Database,
        EntryCategory::Text,
        EntryCategory::Other,
    ];

    /// Stable lowercase identifier (identical to the serde name).
    pub fn as_str(self) -> &'static str {
        match self {
            EntryCategory::Folder => "folder",
            EntryCategory::Photo => "photo",
            EntryCategory::Video => "video",
            EntryCategory::Audio => "audio",
            EntryCategory::Document => "document",
            EntryCategory::Archive => "archive",
            EntryCategory::Database => "database",
            EntryCategory::Text => "text",
            EntryCategory::Other => "other",
        }
    }

    /// Parses [`as_str`](Self::as_str) output (plural forms such as `photos` accepted).
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim().to_ascii_lowercase();
        let s = s.strip_suffix('s').unwrap_or(&s);
        Self::ALL
            .into_iter()
            .find(|c| c.as_str() == s || (s == "image" && *c == EntryCategory::Photo))
    }

    /// The category of a file named `name` (by extension).
    pub fn from_name(name: &str) -> Self {
        match extension_of(name) {
            Some(ext) => Self::from_extension(&ext),
            None => EntryCategory::Other,
        }
    }

    /// The category of a lowercase extension without the dot.
    pub fn from_extension(ext: &str) -> Self {
        match ext {
            "jpg" | "jpeg" | "jpe" | "png" | "gif" | "bmp" | "tif" | "tiff" | "webp" | "heic"
            | "heif" | "avif" | "raw" | "cr2" | "cr3" | "nef" | "arw" | "dng" | "orf" | "rw2"
            | "pef" | "raf" | "srw" | "psd" | "svg" | "ico" | "icns" => EntryCategory::Photo,
            "mp4" | "m4v" | "mov" | "avi" | "mkv" | "webm" | "wmv" | "flv" | "3gp" | "mts"
            | "m2ts" | "mpg" | "mpeg" | "vob" | "vro" => EntryCategory::Video,
            "mp3" | "m4a" | "aac" | "wav" | "flac" | "ogg" | "oga" | "opus" | "aif" | "aiff"
            | "wma" | "alac" | "caf" => EntryCategory::Audio,
            "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "odt" | "ods" | "odp"
            | "rtf" | "pages" | "numbers" | "key" | "epub" => EntryCategory::Document,
            "zip" | "rar" | "7z" | "tar" | "gz" | "tgz" | "bz2" | "xz" | "zst" | "dmg" | "iso"
            | "img" | "jar" | "apk" => EntryCategory::Archive,
            "sqlite" | "sqlite3" | "db" | "mdb" | "accdb" => EntryCategory::Database,
            "txt" | "md" | "csv" | "log" | "json" | "xml" | "html" | "htm" | "css" | "js"
            | "ts" | "py" | "rs" | "c" | "h" | "cpp" | "java" | "sh" | "yaml" | "yml" | "toml"
            | "ini" | "conf" => EntryCategory::Text,
            _ => EntryCategory::Other,
        }
    }

    /// The category of a filesystem entry.
    pub fn for_entry(kind: EntryKind, name: &str) -> Self {
        match kind {
            EntryKind::Directory => EntryCategory::Folder,
            EntryKind::File => Self::from_name(name),
            EntryKind::Symlink | EntryKind::Other => EntryCategory::Other,
        }
    }

    /// The category of a carved hit.
    pub fn from_carved(category: FileCategory) -> Self {
        match category {
            FileCategory::Photo => EntryCategory::Photo,
            FileCategory::Video => EntryCategory::Video,
            FileCategory::Document => EntryCategory::Document,
            FileCategory::Archive => EntryCategory::Archive,
            FileCategory::Audio => EntryCategory::Audio,
            FileCategory::Database => EntryCategory::Database,
            FileCategory::Text => EntryCategory::Text,
        }
    }
}

impl std::fmt::Display for EntryCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The lowercase extension of `name` (without the dot), if it has one.
pub fn extension_of(name: &str) -> Option<String> {
    let (stem, ext) = name.rsplit_once('.')?;
    if stem.is_empty() || ext.is_empty() || ext.len() > 16 {
        return None;
    }
    Some(ext.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn categories() {
        assert_eq!(
            EntryCategory::from_name("IMG_0001.HEIC"),
            EntryCategory::Photo
        );
        assert_eq!(EntryCategory::from_name(".bashrc"), EntryCategory::Other);
        assert_eq!(EntryCategory::from_name("notes.md"), EntryCategory::Text);
        assert_eq!(
            EntryCategory::from_name("Track 01.wav"),
            EntryCategory::Audio
        );
        assert_eq!(
            EntryCategory::from_name("VTS_01_1.VOB"),
            EntryCategory::Video
        );
        assert_eq!(
            EntryCategory::from_name("VR_MOVIE.VRO"),
            EntryCategory::Video
        );
        assert_eq!(EntryCategory::from_name("clip.mpg"), EntryCategory::Video);
        assert_eq!(EntryCategory::parse("Photos"), Some(EntryCategory::Photo));
        assert_eq!(EntryCategory::parse("video"), Some(EntryCategory::Video));
        assert_eq!(EntryCategory::parse("bogus"), None);
        assert_eq!(
            EntryCategory::for_entry(EntryKind::Directory, "a.jpg"),
            EntryCategory::Folder
        );
    }
}
