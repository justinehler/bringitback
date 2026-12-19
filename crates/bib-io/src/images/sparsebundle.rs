//! Apple sparse bundle disk images (`.sparsebundle`, also Time Machine network backups).
//!
//! A sparse bundle is a *directory*:
//!
//! ```text
//! disk.sparsebundle/
//!   Info.plist      CFBundleInfoDictionaryVersion, band-size, bundle-backingstore-version,
//!                   diskimage-bundle-type, size (the virtual disk's length in bytes)
//!   Info.bckup      an identical copy of Info.plist, written by macOS as a backup
//!   token           empty, or the `encrcdsa` header of an encrypted bundle
//!   bands/0, bands/1, ..., bands/1a, ...
//! ```
//!
//! Virtual byte `offset` lives in band file `bands/<offset / band-size>` (lowercase hex,
//! no leading zeros) at `offset % band-size`. A missing band is a sparse hole (zeros) and
//! a band file shorter than `band-size` reads as zeros past its end (`hdiutil` trims the
//! final band, and `compact` may truncate others).
//!
//! The reader falls back to `Info.bckup` when `Info.plist` is missing or damaged, lists
//! the `bands` directory once at open (so holes cost no system calls and band files with
//! non-canonical names, such as upper-case hex or leading zeros, are still found), and
//! keeps a bounded LRU of open band files so that even a Time Machine bundle with tens of
//! thousands of bands never exhausts file descriptors. Encrypted bundles are rejected as
//! unsupported. Only regular files are opened: a band or plist that is a symlink, FIFO or
//! device node is refused, so a crafted bundle can neither hang the reader nor make it
//! read outside the bundle.

use std::collections::HashMap;
use std::ffi::OsString;
use std::io::{self, Cursor, Read};
use std::path::{Path, PathBuf};

use super::util::{corrupt, read_mapped, unsupported, Lru, Weigh};
use crate::{BlockDevice, FileBlockDevice, Result};

/// Default number of band files kept open at once.
pub const DEFAULT_HANDLE_LIMIT: usize = 64;

/// Largest `Info.plist` / `Info.bckup` read.
const MAX_PLIST_BYTES: u64 = 1 << 20;

/// Smallest and largest accepted band sizes.
const MIN_BAND: u64 = 512;
const MAX_BAND: u64 = 1 << 36;

/// The metadata of a sparse bundle, from `Info.plist` (or `Info.bckup`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SparseBundleInfo {
    /// Virtual disk length in bytes (`size`).
    pub size: u64,
    /// Bytes per band file (`band-size`).
    pub band_size: u64,
    /// `bundle-backingstore-version`, if present.
    pub backingstore_version: Option<u64>,
    /// `CFBundleInfoDictionaryVersion`, if present.
    pub dictionary_version: Option<String>,
    /// `diskimage-bundle-type`, if present (normally `com.apple.diskimage.sparsebundle`).
    pub bundle_type: Option<String>,
    /// `true` when `Info.plist` was missing or unreadable and `Info.bckup` was used.
    pub from_backup: bool,
}

/// An open band file, weighed as one entry in the handle LRU.
#[derive(Debug)]
struct Band(FileBlockDevice);

impl Weigh for Band {
    fn weight(&self) -> usize {
        1
    }
}

/// A read-only view of the virtual disk stored in a `.sparsebundle` directory.
pub struct SparseBundleBlockDevice {
    root: PathBuf,
    root_canon: PathBuf,
    bands_dir: PathBuf,
    info: SparseBundleInfo,
    /// Band indices whose canonical file (`bands/<hex>`) exists, sorted.
    present: Vec<u64>,
    /// Bands that exist only under a non-canonical name.
    aliases: HashMap<u64, OsString>,
    handles: Lru<Band>,
}

impl std::fmt::Debug for SparseBundleBlockDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SparseBundleBlockDevice")
            .field("root", &self.root)
            .field("size", &self.info.size)
            .field("band_size", &self.info.band_size)
            .field("bands_present", &self.band_count_present())
            .finish()
    }
}

/// Returns the bundle directory for `path` when `path` is a sparse bundle directory, or
/// a file directly inside one (`Info.plist`, `Info.bckup`, `token`) or inside its `bands`
/// folder.
pub(crate) fn bundle_root(path: &Path) -> Option<PathBuf> {
    let is_bundle = |dir: &Path| {
        dir.is_dir()
            && (dir.join("Info.plist").is_file() || dir.join("Info.bckup").is_file())
            && real_dir(&dir.join("bands")).is_ok()
    };
    if path.is_dir() {
        return is_bundle(path).then(|| path.to_path_buf());
    }
    let parent = path.parent()?;
    let name = path.file_name()?.to_str()?;
    if matches!(name, "Info.plist" | "Info.bckup" | "token") && is_bundle(parent) {
        return Some(parent.to_path_buf());
    }
    if parent.file_name().and_then(|n| n.to_str()) == Some("bands") {
        let root = parent.parent()?;
        if is_bundle(root) {
            return Some(root.to_path_buf());
        }
    }
    None
}

/// Reads a non-negative integer from a plist value (integers, integral reals and decimal
/// strings are all seen in the wild).
fn plist_u64(v: Option<&plist::Value>) -> Option<u64> {
    match v? {
        plist::Value::Integer(i) => i
            .as_unsigned()
            .or_else(|| i.as_signed().and_then(|s| u64::try_from(s).ok())),
        plist::Value::Real(f) if *f >= 0.0 && f.fract() == 0.0 && *f < 1.8e19 => Some(*f as u64),
        plist::Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// Parses an `Info.plist` (XML or binary).
pub(crate) fn parse_info(bytes: &[u8]) -> Result<SparseBundleInfo> {
    let value = plist::Value::from_reader(Cursor::new(bytes))
        .map_err(|e| corrupt(format!("unreadable property list: {e}")))?;
    let dict = value
        .as_dictionary()
        .ok_or_else(|| corrupt("property list is not a dictionary"))?;
    let size =
        plist_u64(dict.get("size")).ok_or_else(|| corrupt("missing or invalid `size` key"))?;
    let band_size = plist_u64(dict.get("band-size"))
        .ok_or_else(|| corrupt("missing or invalid `band-size` key"))?;
    if size == 0 {
        return Err(corrupt("sparse bundle `size` is zero"));
    }
    if !(MIN_BAND..=MAX_BAND).contains(&band_size) {
        return Err(corrupt(format!(
            "invalid sparse bundle band-size {band_size}"
        )));
    }
    let string = |k: &str| {
        dict.get(k)
            .and_then(plist::Value::as_string)
            .map(str::to_owned)
    };
    if let Some(kind) = string("diskimage-bundle-type") {
        if !kind.contains("sparsebundle") {
            return Err(unsupported(format!(
                "disk image bundle type `{kind}` is not a sparse bundle"
            )));
        }
    }
    Ok(SparseBundleInfo {
        size,
        band_size,
        backingstore_version: plist_u64(dict.get("bundle-backingstore-version")),
        dictionary_version: string("CFBundleInfoDictionaryVersion"),
        bundle_type: string("diskimage-bundle-type"),
        from_backup: false,
    })
}

/// Fails unless `path` itself is a real directory (never a symbolic link).
fn real_dir(path: &Path) -> io::Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.file_type().is_symlink() && meta.is_dir() {
        Ok(())
    } else {
        Err(corrupt(format!(
            "{} is not a real directory (symlink or non-directory)",
            path.display()
        )))
    }
}

/// Fails unless `path` itself is a regular file: a symlink (which could point outside
/// the bundle), a FIFO (opening it would block until a writer appears), a socket or a
/// device node is refused. `NotFound` is passed through unchanged.
fn regular_file(path: &Path) -> io::Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.file_type().is_symlink() && meta.is_file() {
        Ok(())
    } else {
        Err(corrupt(format!(
            "{} is not a regular file (symlink, FIFO or device)",
            path.display()
        )))
    }
}

fn read_small(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    regular_file(path)?;
    let file = std::fs::File::open(path)?;
    let mut v = Vec::new();
    file.take(max + 1).read_to_end(&mut v)?;
    if v.len() as u64 > max {
        return Err(corrupt(format!(
            "{} is larger than {max} bytes",
            path.display()
        )));
    }
    Ok(v)
}

/// Loads `Info.plist`, falling back to `Info.bckup`.
fn load_info(root: &Path) -> Result<SparseBundleInfo> {
    let primary =
        read_small(&root.join("Info.plist"), MAX_PLIST_BYTES).and_then(|b| parse_info(&b));
    let err = match primary {
        Ok(info) => return Ok(info),
        // A valid plist describing something else is not "damaged": don't second-guess it.
        Err(e) if e.kind() == io::ErrorKind::Unsupported => return Err(e),
        Err(e) => e,
    };
    match read_small(&root.join("Info.bckup"), MAX_PLIST_BYTES).and_then(|b| parse_info(&b)) {
        Ok(mut info) => {
            info.from_backup = true;
            Ok(info)
        }
        Err(backup) => Err(io::Error::new(
            if backup.kind() == io::ErrorKind::Unsupported {
                io::ErrorKind::Unsupported
            } else {
                io::ErrorKind::InvalidData
            },
            format!("sparse bundle Info.plist: {err}; Info.bckup: {backup}"),
        )),
    }
}

/// Parses a band file name: 1-16 hex digits, any case.
fn band_index(name: &str) -> Option<u64> {
    if name.is_empty() || name.len() > 16 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(name, 16).ok()
}

impl SparseBundleBlockDevice {
    /// Opens the sparse bundle at `path` (the `.sparsebundle` directory, or a file inside
    /// it), keeping at most [`DEFAULT_HANDLE_LIMIT`] band files open.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_handle_limit(path, DEFAULT_HANDLE_LIMIT)
    }

    /// Opens the sparse bundle at `path`, keeping at most `max_open_bands` band files
    /// open at once.
    pub fn open_with_handle_limit(path: impl AsRef<Path>, max_open_bands: usize) -> Result<Self> {
        let path = path.as_ref();
        let root = bundle_root(path).ok_or_else(|| {
            io::Error::new(
                if path.exists() {
                    io::ErrorKind::InvalidData
                } else {
                    io::ErrorKind::NotFound
                },
                format!(
                    "{} is not a sparse bundle (no Info.plist/Info.bckup and bands folder)",
                    path.display()
                ),
            )
        })?;
        let root_canon = std::fs::canonicalize(&root)?;
        let bands = root_canon.join("bands");
        real_dir(&bands)?;
        let bands_dir = std::fs::canonicalize(&bands)?;
        if !bands_dir.starts_with(&root_canon) {
            return Err(corrupt(format!(
                "{} escapes sparse bundle root {}",
                bands.display(),
                root.display()
            )));
        }
        if let Ok(token) = read_small(&root_canon.join("token"), MAX_PLIST_BYTES) {
            if token.starts_with(b"encrcdsa") || token.starts_with(b"cdsaencr") {
                return Err(unsupported("encrypted sparse bundles are not supported"));
            }
        }
        let info = load_info(&root_canon)?;
        let band_count = info.size.div_ceil(info.band_size);
        let mut present = Vec::new();
        let mut aliases = HashMap::new();
        for entry in std::fs::read_dir(&bands_dir)? {
            let entry = entry?;
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            let name = entry.file_name();
            let Some(index) = name.to_str().and_then(band_index) else {
                continue;
            };
            if index >= band_count {
                continue;
            }
            if name.to_str() == Some(format!("{index:x}").as_str()) {
                present.push(index);
            } else {
                aliases.entry(index).or_insert(name);
            }
        }
        present.sort_unstable();
        present.dedup();
        aliases.retain(|i, _| present.binary_search(i).is_err());
        Ok(Self {
            root,
            root_canon,
            bands_dir,
            info,
            present,
            aliases,
            handles: Lru::with_max_bytes(max_open_bands.max(1), usize::MAX),
        })
    }

    /// The bundle directory.
    pub fn path(&self) -> &Path {
        &self.root
    }

    /// The bundle's metadata.
    pub fn info(&self) -> &SparseBundleInfo {
        &self.info
    }

    /// Bytes per band.
    pub fn band_size(&self) -> u64 {
        self.info.band_size
    }

    /// Number of band files present (the rest of the disk is sparse).
    pub fn band_count_present(&self) -> usize {
        self.present.len() + self.aliases.len()
    }

    fn band_path(&self, index: u64) -> Option<PathBuf> {
        if self.present.binary_search(&index).is_ok() {
            return Some(self.bands_dir.join(format!("{index:x}")));
        }
        self.aliases
            .get(&index)
            .map(|name| self.bands_dir.join(name))
    }

    /// Band files currently held open.
    #[cfg(test)]
    pub(crate) fn open_handles(&self) -> usize {
        self.handles.cached_bytes()
    }
}

impl BlockDevice for SparseBundleBlockDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        read_mapped(
            self.info.size,
            self.info.band_size,
            offset,
            buf,
            |band, within, dst| {
                let Some(path) = self.band_path(band) else {
                    dst.fill(0);
                    return Ok(());
                };
                let handle = match self.handles.get_or_load(band, || {
                    real_dir(&self.bands_dir)?;
                    let bands_now = std::fs::canonicalize(&self.bands_dir)?;
                    if bands_now != self.bands_dir || !bands_now.starts_with(&self.root_canon) {
                        return Err(corrupt(format!(
                            "{} escapes sparse bundle root {}",
                            self.bands_dir.display(),
                            self.root.display()
                        )));
                    }
                    regular_file(&path)?;
                    let band_canon = std::fs::canonicalize(&path)?;
                    if !band_canon.starts_with(&self.bands_dir) {
                        return Err(corrupt(format!(
                            "{} escapes bands directory {}",
                            path.display(),
                            self.bands_dir.display()
                        )));
                    }
                    FileBlockDevice::open(&band_canon).map(Band)
                }) {
                    Ok(h) => h,
                    // Deleted since the bundle was opened: still a hole.
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        dst.fill(0);
                        return Ok(());
                    }
                    Err(e) => {
                        return Err(io::Error::new(
                            e.kind(),
                            format!("sparse bundle band {}: {e}", path.display()),
                        ))
                    }
                };
                // Short (trimmed or truncated) bands read as zeros past their end.
                let mut done = 0usize;
                while let Some(rest) = dst.get_mut(done..).filter(|r| !r.is_empty()) {
                    let n = handle.0.read_at(within + done as u64, rest)?;
                    if n == 0 {
                        rest.fill(0);
                        break;
                    }
                    done += n;
                }
                Ok(())
            },
        )
    }

    fn len(&self) -> u64 {
        self.info.size
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::images::testgen::{self, assert_reads_match, pattern, scratch_dir, BundleOpts};

    fn sample(len: usize, band: usize) -> Vec<u8> {
        let mut data = pattern(len);
        // Whole-band holes, a band with a zero tail (trimmed file) and a partial last band.
        data[band..3 * band].fill(0);
        data[5 * band + band / 3..6 * band].fill(0);
        data
    }

    #[test]
    fn round_trip_with_holes_and_short_bands() {
        let dir = scratch_dir("sb-rt");
        let band = 4096usize;
        let data = sample(band * 9 + 1234, band);
        let root = testgen::sparsebundle(
            &dir,
            "disk.sparsebundle",
            &data,
            band,
            BundleOpts::default(),
        );
        let dev = SparseBundleBlockDevice::open(&root).unwrap();
        assert_eq!(dev.band_size(), band as u64);
        assert!(!dev.info().from_backup);
        assert_eq!(dev.info().backingstore_version, Some(1));
        // Bands 1 and 2 are holes; band 5 is trimmed.
        assert_eq!(dev.band_count_present(), 8);
        assert!(std::fs::metadata(root.join("bands/5")).unwrap().len() < band as u64);
        assert_reads_match(&dev, &data);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn info_bckup_fallback_and_damage() {
        let dir = scratch_dir("sb-bckup");
        let band = 8192usize;
        let data = sample(band * 7, band);
        let root =
            testgen::sparsebundle(&dir, "a.sparsebundle", &data, band, BundleOpts::default());
        // Corrupt Info.plist: Info.bckup takes over.
        std::fs::write(
            root.join("Info.plist"),
            b"<?xml version=\"1.0\"?><plist><dict><key>si",
        )
        .unwrap();
        let dev = SparseBundleBlockDevice::open(&root).unwrap();
        assert!(dev.info().from_backup);
        assert_reads_match(&dev, &data);
        // Missing Info.plist: still opens, from a path inside the bundle too.
        std::fs::remove_file(root.join("Info.plist")).unwrap();
        let dev = SparseBundleBlockDevice::open(root.join("Info.bckup")).unwrap();
        assert!(dev.info().from_backup);
        assert_reads_match(&dev, &data);
        let dev = SparseBundleBlockDevice::open(root.join("bands").join("0")).unwrap();
        assert_eq!(dev.len(), data.len() as u64);
        // A plist missing keys, or with nonsense values, falls back too; both bad is an error.
        for bad in [
            &b"garbage"[..],
            &br#"<plist version="1.0"><dict><key>size</key><integer>100</integer></dict></plist>"#[..],
            &br#"<plist version="1.0"><dict><key>size</key><integer>0</integer><key>band-size</key><integer>4096</integer></dict></plist>"#[..],
            &br#"<plist version="1.0"><dict><key>size</key><integer>4096</integer><key>band-size</key><integer>1</integer></dict></plist>"#[..],
            &br#"<plist version="1.0"><array/></plist>"#[..],
        ] {
            std::fs::write(root.join("Info.plist"), bad).unwrap();
            assert!(SparseBundleBlockDevice::open(&root).unwrap().info().from_backup);
            std::fs::write(root.join("Info.bckup"), bad).unwrap();
            let err = SparseBundleBlockDevice::open(&root).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
            std::fs::write(root.join("Info.bckup"), testgen::sparsebundle_plist(data.len() as u64, band as u64)).unwrap();
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn binary_plist_string_numbers_and_odd_names() {
        let dir = scratch_dir("sb-odd");
        let band = 2048usize;
        let data = sample(band * 8, band);
        let opts = BundleOpts {
            binary_plist: true,
            upper_case_names: true,
        };
        let root = testgen::sparsebundle(&dir, "b.sparsebundle", &data, band, opts);
        // A stray directory and junk names inside `bands` are ignored.
        std::fs::create_dir(root.join("bands").join("ff")).unwrap();
        std::fs::write(root.join("bands").join(".DS_Store"), b"junk").unwrap();
        std::fs::write(root.join("bands").join("ffffffff"), b"beyond the disk").unwrap();
        let dev = SparseBundleBlockDevice::open(&root).unwrap();
        assert_reads_match(&dev, &data);
        // Numbers stored as strings.
        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
            <key>band-size</key><string>{band}</string><key>size</key><string>{}</string>
            </dict></plist>"#,
            data.len()
        );
        std::fs::write(root.join("Info.plist"), plist).unwrap();
        let dev = SparseBundleBlockDevice::open(&root).unwrap();
        assert!(!dev.info().from_backup);
        assert_reads_match(&dev, &data);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn handle_cache_is_bounded_across_thousands_of_bands() {
        let dir = scratch_dir("sb-many");
        let band = 512usize;
        let data = pattern(band * 3000);
        let root =
            testgen::sparsebundle(&dir, "tm.sparsebundle", &data, band, BundleOpts::default());
        let dev = SparseBundleBlockDevice::open_with_handle_limit(&root, 8).unwrap();
        assert_eq!(dev.band_count_present(), 3000);
        let mut all = vec![0u8; data.len()];
        dev.read_exact_at(0, &mut all).unwrap();
        assert!(all == data);
        assert!(
            dev.open_handles() <= 8,
            "{} handles open",
            dev.open_handles()
        );
        // Random access stays correct as handles are evicted and reopened.
        for i in (0..3000u64).rev().step_by(7) {
            let mut b = [0u8; 700];
            let off = i * band as u64 + 100;
            let n = dev.read_at(off, &mut b).unwrap();
            assert_eq!(b[..n], data[off as usize..off as usize + n]);
        }
        assert!(dev.open_handles() <= 8);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rejects_encrypted_missing_and_foreign_bundles() {
        let dir = scratch_dir("sb-bad");
        let data = pattern(8192);
        let root =
            testgen::sparsebundle(&dir, "e.sparsebundle", &data, 4096, BundleOpts::default());
        // Band deleted after open reads as a hole.
        let dev = SparseBundleBlockDevice::open(&root).unwrap();
        std::fs::remove_file(root.join("bands").join("1")).unwrap();
        let mut b = vec![0xAAu8; 4096];
        dev.read_exact_at(4096, &mut b).unwrap();
        assert!(b.iter().all(|&x| x == 0));
        std::fs::write(root.join("token"), b"encrcdsa\0\0\0\x02").unwrap();
        let err = SparseBundleBlockDevice::open(&root).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        std::fs::write(root.join("token"), b"").unwrap();
        let foreign = br#"<plist version="1.0"><dict><key>size</key><integer>8192</integer><key>band-size</key><integer>4096</integer><key>diskimage-bundle-type</key><string>com.example.other</string></dict></plist>"#;
        std::fs::write(root.join("Info.plist"), foreign).unwrap();
        assert_eq!(
            SparseBundleBlockDevice::open(&root).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            SparseBundleBlockDevice::open(dir.join("nope.sparsebundle"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        // A plain directory is not a bundle; nor is a bundle without its bands folder.
        assert!(SparseBundleBlockDevice::open(&dir).is_err());
        std::fs::remove_dir_all(root.join("bands")).unwrap();
        assert!(SparseBundleBlockDevice::open(&root).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_and_fifo_members_are_refused() {
        let dir = scratch_dir("sb-links");
        let band = 4096usize;
        let data = sample(band * 7, band);
        let root =
            testgen::sparsebundle(&dir, "l.sparsebundle", &data, band, BundleOpts::default());
        // A band replaced by a symlink to a file outside the bundle: reading it fails
        // instead of following the link.
        let outside = dir.join("outside.bin");
        std::fs::write(&outside, vec![0x77u8; band]).unwrap();
        std::fs::remove_file(root.join("bands/0")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("bands/0")).unwrap();
        let dev = SparseBundleBlockDevice::open(&root).unwrap();
        let mut buf = vec![0u8; 512];
        let err = dev.read_at(0, &mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        // Other bands still read.
        dev.read_exact_at(3 * band as u64, &mut buf).unwrap();
        // A symlinked Info.plist is not followed (Info.bckup takes over).
        let plist = std::fs::read(root.join("Info.plist")).unwrap();
        let elsewhere = dir.join("elsewhere.plist");
        std::fs::write(&elsewhere, &plist).unwrap();
        std::fs::remove_file(root.join("Info.plist")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, root.join("Info.plist")).unwrap();
        let dev = SparseBundleBlockDevice::open(&root).unwrap();
        assert!(dev.info().from_backup);
        // A FIFO in place of Info.bckup must not block the open.
        std::fs::remove_file(root.join("Info.bckup")).unwrap();
        let made = std::process::Command::new("mkfifo")
            .arg(root.join("Info.bckup"))
            .status()
            .is_ok_and(|s| s.success());
        if made {
            assert!(SparseBundleBlockDevice::open(&root).is_err());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_bands_directory_is_refused() {
        let dir = scratch_dir("sb-bands-link");
        let band = 4096usize;
        let data = pattern(band * 2);
        let root = testgen::sparsebundle(
            &dir,
            "escape.sparsebundle",
            &data,
            band,
            BundleOpts::default(),
        );
        // Move the real bands folder outside the bundle and replace `bands` with a symlink.
        let external = dir.join("external-bands");
        std::fs::create_dir(&external).unwrap();
        std::fs::write(external.join("0"), vec![0x5Au8; band]).unwrap();
        std::fs::remove_dir_all(root.join("bands")).unwrap();
        std::os::unix::fs::symlink(&external, root.join("bands")).unwrap();

        let err = SparseBundleBlockDevice::open(&root).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        // Opening via a band file inside the symlinked `bands` folder is refused too.
        let err = SparseBundleBlockDevice::open(root.join("bands/0")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn band_names() {
        assert_eq!(band_index("0"), Some(0));
        assert_eq!(band_index("1a"), Some(26));
        assert_eq!(band_index("1A"), Some(26));
        assert_eq!(band_index("001a"), Some(26));
        assert_eq!(band_index("+1"), None);
        assert_eq!(band_index(""), None);
        assert_eq!(band_index("x1"), None);
        assert_eq!(band_index("12345678901234567"), None);
    }
}
