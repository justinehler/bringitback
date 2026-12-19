//! Deterministic property suite of the read-only loopback NFS server (Track B3),
//! driven over TCP by an independent pure-Rust ONC RPC / XDR client: randomized
//! MOUNT, LOOKUP, GETATTR, ACCESS, READ and READDIR(PLUS) pagination against the
//! recovery context, read-only refusals, forged handles, owner restrictions and
//! hostile record framing.
#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod prop_support;

/// Off macOS, Linux, and Windows the server refuses to start.
#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
#[test]
fn mount_server_is_unsupported_off_macos_and_linux() {
    let ctx = prop_support::carved_context(vec![0u8; 8192], &[(0, 4096, "a.jpg".into())]);
    match bib_engine::MountServer::start(ctx, bib_engine::MountOptions::default()) {
        Err(bib_engine::EngineError::Unsupported(_)) => {}
        other => panic!("expected an unsupported error, got {other:?}"),
    }
}

#[cfg(unix)]
mod nfs {
    use std::collections::{BTreeSet, HashMap};
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpStream};
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use bib_engine::{
        default_registry, testing, MountHandle, MountOptions, MountServer, RecoveryContext,
        ScanSession, Source,
    };
    use bib_fs::{EntryKind, EntrySource, FsEntry, RecoveryHealth};

    use super::prop_support::{carve_meta, carved_context, Hit, Rng};

    const NFS: u32 = 100_003;
    const MOUNT: u32 = 100_005;

    const OK: u32 = 0;
    const NOENT: u32 = 2;
    const ACCES: u32 = 13;
    const NOTDIR: u32 = 20;
    const ISDIR: u32 = 21;
    const ROFS: u32 = 30;
    const NAMETOOLONG: u32 = 63;
    const STALE: u32 = 70;
    const BADHANDLE: u32 = 10001;
    const BAD_COOKIE: u32 = 10003;
    const TOOSMALL: u32 = 10005;

    /// Bytes of a call header with this client's credential (before the arguments).
    const HDR: usize = 72;

    /// Every NFSv3 procedure that would modify the filesystem.
    const MUTATING: [u32; 11] = [2, 7, 8, 9, 10, 11, 12, 13, 14, 15, 21];

    // ------------------------------------------------------------------ XDR

    #[derive(Default)]
    struct W(Vec<u8>);

    impl W {
        fn u32(&mut self, v: u32) -> &mut Self {
            self.0.extend_from_slice(&v.to_be_bytes());
            self
        }
        fn u64(&mut self, v: u64) -> &mut Self {
            self.0.extend_from_slice(&v.to_be_bytes());
            self
        }
        fn opaque(&mut self, d: &[u8]) -> &mut Self {
            self.u32(d.len() as u32);
            self.0.extend_from_slice(d);
            self.0.resize(self.0.len() + (4 - d.len() % 4) % 4, 0);
            self
        }
    }

    struct R<'a> {
        d: &'a [u8],
        pos: usize,
    }

    impl<'a> R<'a> {
        fn new(d: &'a [u8]) -> Self {
            Self { d, pos: 0 }
        }
        fn u32(&mut self) -> u32 {
            let v = u32::from_be_bytes(self.d[self.pos..self.pos + 4].try_into().unwrap());
            self.pos += 4;
            v
        }
        fn u64(&mut self) -> u64 {
            let v = u64::from_be_bytes(self.d[self.pos..self.pos + 8].try_into().unwrap());
            self.pos += 8;
            v
        }
        fn bool(&mut self) -> bool {
            match self.u32() {
                0 => false,
                1 => true,
                v => panic!("bad XDR bool {v}"),
            }
        }
        fn fixed(&mut self, n: usize) -> &'a [u8] {
            let out = &self.d[self.pos..self.pos + n];
            self.pos += n.div_ceil(4) * 4;
            assert!(self.pos <= self.d.len(), "XDR overrun");
            out
        }
        fn opaque(&mut self) -> &'a [u8] {
            let n = self.u32() as usize;
            self.fixed(n)
        }
        fn done(&self) -> bool {
            self.pos == self.d.len()
        }
    }

    /// The attributes a reply carries.
    #[derive(Debug, Clone, PartialEq)]
    struct Fattr {
        ftype: u32,
        mode: u32,
        uid: u32,
        gid: u32,
        size: u64,
        fileid: u64,
    }

    fn fattr(r: &mut R<'_>) -> Fattr {
        let ftype = r.u32();
        let mode = r.u32();
        let _nlink = r.u32();
        let uid = r.u32();
        let gid = r.u32();
        let size = r.u64();
        let used = r.u64();
        assert!(used >= size && used.is_multiple_of(4096));
        r.u64(); // rdev
        r.u64(); // fsid
        let fileid = r.u64();
        assert_ne!(fileid, 0, "fileid 0 is invalid");
        for _ in 0..3 {
            r.u32();
            let nsec = r.u32();
            assert!(nsec < 1_000_000_000);
        }
        Fattr {
            ftype,
            mode,
            uid,
            gid,
            size,
            fileid,
        }
    }

    fn post_op_attr(r: &mut R<'_>) -> Option<Fattr> {
        r.bool().then(|| fattr(r))
    }

    // ------------------------------------------------------------------ client

    /// One reply: `Ok((accept_stat, body))`, or `Err(reject words)` for MSG_DENIED.
    type Reply = Result<(u32, Vec<u8>), Vec<u32>>;

    /// A minimal ONC RPC client over TCP with an AUTH_SYS (or AUTH_NONE) credential.
    struct Client {
        s: TcpStream,
        xid: u32,
        uid: Option<u32>,
        rng: Rng,
    }

    impl Client {
        fn connect(h: &MountHandle, uid: Option<u32>, seed: u64) -> Self {
            let s = TcpStream::connect(h.local_addr()).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            s.set_nodelay(true).unwrap();
            Self {
                s,
                xid: (seed as u32) | 1,
                uid,
                rng: Rng::new(seed),
            }
        }

        /// The call record (no record marking) of `proc_` with `args`.
        fn record(&mut self, prog: u32, vers: u32, proc_: u32, args: &[u8]) -> Vec<u8> {
            self.xid = self.xid.wrapping_add(1);
            let mut w = W::default();
            w.u32(self.xid).u32(0).u32(2).u32(prog).u32(vers).u32(proc_);
            match self.uid {
                Some(uid) => {
                    let mut cred = W::default();
                    cred.u32(7).opaque(b"prop-client").u32(uid).u32(20).u32(0);
                    w.u32(1).opaque(&cred.0);
                }
                None => {
                    w.u32(0).u32(0);
                }
            }
            w.u32(0).u32(0); // verifier: AUTH_NONE
            w.0.extend_from_slice(args);
            w.0
        }

        /// Sends `rec` split into random fragments, sometimes after empty ones.
        fn send(&mut self, rec: &[u8]) {
            let mut out = Vec::new();
            for _ in 0..self.rng.below(4) {
                out.extend_from_slice(&0u32.to_be_bytes()); // empty, not last
            }
            let mut rest = rec;
            while !rest.is_empty() {
                let take = if self.rng.chance(1, 3) {
                    1 + self.rng.usize(rest.len())
                } else {
                    rest.len()
                };
                let last = take == rest.len();
                let hdr = take as u32 | if last { 0x8000_0000 } else { 0 };
                out.extend_from_slice(&hdr.to_be_bytes());
                out.extend_from_slice(&rest[..take]);
                rest = &rest[take..];
            }
            self.s.write_all(&out).unwrap();
        }

        /// The next reply record; `None` when the server closed the connection.
        fn recv(&mut self) -> Option<Vec<u8>> {
            let mut body = Vec::new();
            loop {
                let mut hdr = [0u8; 4];
                if self.s.read_exact(&mut hdr).is_err() {
                    return None;
                }
                let h = u32::from_be_bytes(hdr);
                let mut frag = vec![0u8; (h & 0x7FFF_FFFF) as usize];
                if self.s.read_exact(&mut frag).is_err() {
                    return None;
                }
                body.extend(frag);
                if h & 0x8000_0000 != 0 {
                    return Some(body);
                }
            }
        }

        fn parse(&self, body: &[u8]) -> Reply {
            let mut r = R::new(body);
            assert_eq!(r.u32(), self.xid, "reply xid");
            assert_eq!(r.u32(), 1, "a REPLY");
            if r.u32() != 0 {
                let mut words = Vec::new();
                while !r.done() {
                    words.push(r.u32());
                }
                return Err(words);
            }
            r.u32(); // verifier flavor
            r.opaque();
            let stat = r.u32();
            Ok((stat, body[r.pos..].to_vec()))
        }

        fn call(&mut self, prog: u32, vers: u32, proc_: u32, args: &[u8]) -> Reply {
            let rec = self.record(prog, vers, proc_, args);
            self.send(&rec);
            let body = self.recv().expect("the server answered");
            self.parse(&body)
        }

        fn nfs(&mut self, proc_: u32, args: &[u8]) -> Vec<u8> {
            let (stat, body) = self.call(NFS, 3, proc_, args).unwrap();
            assert_eq!(stat, 0, "accepted NFS proc {proc_}");
            body
        }

        fn mnt(&mut self, path: &str) -> Result<Vec<u8>, u32> {
            let mut a = W::default();
            a.opaque(path.as_bytes());
            let (stat, body) = self.call(MOUNT, 3, 1, &a.0).unwrap();
            assert_eq!(stat, 0);
            let mut r = R::new(&body);
            match r.u32() {
                0 => {
                    let fh = r.opaque().to_vec();
                    assert_eq!(r.u32(), 1, "one auth flavor");
                    assert_eq!(r.u32(), 1, "AUTH_SYS");
                    assert!(r.done());
                    Ok(fh)
                }
                e => Err(e),
            }
        }

        fn getattr(&mut self, fh: &[u8]) -> Result<Fattr, u32> {
            let body = self.nfs(1, &W::default().opaque(fh).0);
            let mut r = R::new(&body);
            let status = r.u32();
            let out = if status == OK {
                Ok(fattr(&mut r))
            } else {
                Err(status)
            };
            assert!(r.done());
            out
        }

        fn lookup(&mut self, dir: &[u8], name: &[u8]) -> Result<(Vec<u8>, Fattr), u32> {
            let body = self.nfs(3, &W::default().opaque(dir).opaque(name).0);
            let mut r = R::new(&body);
            let status = r.u32();
            let out = if status == OK {
                let fh = r.opaque().to_vec();
                let attr = post_op_attr(&mut r).expect("object attributes");
                assert!(post_op_attr(&mut r).is_some(), "directory attributes");
                Ok((fh, attr))
            } else {
                // A forged handle carries no attributes; a real folder does.
                post_op_attr(&mut r);
                Err(status)
            };
            assert!(r.done());
            out
        }

        fn access(&mut self, fh: &[u8], want: u32) -> Result<u32, u32> {
            let body = self.nfs(4, &W::default().opaque(fh).u32(want).0);
            let mut r = R::new(&body);
            let status = r.u32();
            post_op_attr(&mut r);
            let out = if status == OK {
                Ok(r.u32())
            } else {
                Err(status)
            };
            assert!(r.done());
            out
        }

        /// READ: `(data, eof)`.
        fn read(&mut self, fh: &[u8], offset: u64, count: u32) -> Result<(Vec<u8>, bool), u32> {
            let body = self.nfs(6, &W::default().opaque(fh).u64(offset).u32(count).0);
            let mut r = R::new(&body);
            let status = r.u32();
            post_op_attr(&mut r);
            let out = if status == OK {
                let n = r.u32() as usize;
                let eof = r.bool();
                let data = r.opaque().to_vec();
                assert_eq!(data.len(), n, "READ count matches its data");
                Ok((data, eof))
            } else {
                Err(status)
            };
            assert!(r.done());
            out
        }

        /// One READDIR(PLUS) page.
        fn readdir(&mut self, fh: &[u8], plus: bool, page: Page) -> Result<Listed, u32> {
            let mut a = W::default();
            a.opaque(fh).u64(page.cookie);
            a.0.extend_from_slice(&page.verf);
            if plus {
                a.u32(page.dircount).u32(page.maxcount);
            } else {
                a.u32(page.maxcount);
            }
            let body = self.nfs(if plus { 17 } else { 16 }, &a.0);
            let mut r = R::new(&body);
            let status = r.u32();
            post_op_attr(&mut r);
            if status != OK {
                assert!(r.done());
                return Err(status);
            }
            if !plus {
                assert!(body.len() <= page.maxcount as usize, "READDIR within count");
            } else {
                assert!(
                    body.len() <= page.maxcount as usize,
                    "READDIRPLUS within maxcount"
                );
            }
            let verf: [u8; 8] = r.fixed(8).try_into().unwrap();
            let mut entries = Vec::new();
            while r.bool() {
                let fileid = r.u64();
                let name = r.opaque().to_vec();
                let cookie = r.u64();
                let (attr, handle) = if plus {
                    let attr = post_op_attr(&mut r);
                    let handle = r.bool().then(|| r.opaque().to_vec());
                    (attr, handle)
                } else {
                    (None, None)
                };
                entries.push(DirEntry {
                    fileid,
                    name,
                    cookie,
                    attr,
                    handle,
                });
            }
            let eof = r.bool();
            assert!(r.done());
            Ok(Listed { verf, entries, eof })
        }

        /// The whole listing of `fh`, page by page with random sizes (`.` and `..`
        /// dropped), growing a page only when the server answers TOOSMALL.
        fn list_all(&mut self, fh: &[u8], plus: bool) -> Vec<DirEntry> {
            let mut page = Page {
                cookie: 0,
                verf: [0; 8],
                dircount: self.rng.range(16, 1024) as u32,
                maxcount: self.rng.range(48, 2048) as u32,
            };
            let mut out = Vec::new();
            for _ in 0..100_000 {
                match self.readdir(fh, plus, page) {
                    Err(TOOSMALL) => {
                        page.maxcount = page.maxcount.saturating_mul(2);
                        page.dircount = page.dircount.saturating_mul(2);
                    }
                    Err(e) => panic!("READDIR failed with {e}"),
                    Ok(l) => {
                        assert!(!l.entries.is_empty() || l.eof, "progress or eof");
                        for e in &l.entries {
                            assert!(e.cookie > page.cookie, "cookies increase");
                            page.cookie = e.cookie;
                        }
                        page.verf = l.verf;
                        out.extend(
                            l.entries
                                .into_iter()
                                .filter(|e| e.name != b"." && e.name != b".."),
                        );
                        if l.eof {
                            return out;
                        }
                        // Re-randomize the page size for the next round.
                        page.dircount = self.rng.range(16, 1024) as u32;
                        page.maxcount = self.rng.range(48, 2048) as u32;
                    }
                }
            }
            panic!("listing never ended");
        }

        /// NULL on this connection; `false` when it is closed.
        fn ping(&mut self) -> bool {
            let rec = self.record(NFS, 3, 0, &[]);
            let hdr = (0x8000_0000u32 | rec.len() as u32).to_be_bytes();
            if self.s.write_all(&[&hdr[..], &rec[..]].concat()).is_err() {
                return false;
            }
            match self.recv() {
                Some(body) => self.parse(&body) == Ok((0, Vec::new())),
                None => false,
            }
        }
    }

    #[derive(Debug, Clone, Copy)]
    struct Page {
        cookie: u64,
        verf: [u8; 8],
        dircount: u32,
        maxcount: u32,
    }

    #[derive(Debug, Clone)]
    struct DirEntry {
        fileid: u64,
        name: Vec<u8>,
        cookie: u64,
        attr: Option<Fattr>,
        handle: Option<Vec<u8>>,
    }

    struct Listed {
        verf: [u8; 8],
        entries: Vec<DirEntry>,
        eof: bool,
    }

    fn opts() -> MountOptions {
        MountOptions {
            require_reserved_port: false,
            ..MountOptions::default()
        }
    }

    /// Asserts a mutating procedure is refused as a read-only filesystem.
    fn assert_rofs(c: &mut Client, proc_: u32, args: &[u8]) {
        let body = c.nfs(proc_, args);
        let mut r = R::new(&body);
        assert_eq!(r.u32(), ROFS, "proc {proc_} is refused");
        let wcc_words = match proc_ {
            14 => 4,
            15 => 3,
            _ => 2,
        };
        for _ in 0..wcc_words {
            assert!(!r.bool(), "no attributes with a refusal");
        }
        assert!(r.done());
    }

    // ------------------------------------------------------------------ fixtures

    /// Random carved hits with colliding names: long CJK names (252+ bytes) equal
    /// up to the 255-byte limit, names that look like numbered collisions, and
    /// names that are not valid NFS components.
    fn colliding_hits(rng: &mut Rng, img_len: u64, n: usize) -> Vec<Hit> {
        let cjk = "写真".repeat(42); // 252 bytes
        let pool: Vec<String> = vec![
            format!("{cjk}.jpg"),
            format!("{cjk}A.jpg"),
            format!("{cjk}B.jpg"),
            format!("{cjk}写.jpg"),
            format!("{cjk}{cjk}"),
            "photo.jpg".into(),
            "photo (1).jpg".into(),
            "photo (2).jpg".into(),
            "PHOTO.jpg".into(),
            "a/b.jpg".into(),
            "nul\0byte.jpg".into(),
            ".".into(),
            "..".into(),
            String::new(),
            "_".into(),
        ];
        let mut offsets = BTreeSet::new();
        while offsets.len() < n {
            offsets.insert(rng.below(img_len / 512 - 64) * 512);
        }
        offsets
            .into_iter()
            .map(|off| {
                let size = rng.range(0, 24 * 1024).min(img_len - off);
                (off, size, rng.pick(&pool).clone())
            })
            .collect()
    }

    /// Walks from the mount root down to the only folder holding files.
    fn carved_folder(c: &mut Client, root: &[u8]) -> Vec<u8> {
        let mut dir = root.to_vec();
        for _ in 0..4 {
            let listed = c.list_all(&dir, true);
            if listed.iter().any(|e| e.attr.as_ref().unwrap().ftype == 1) {
                return dir;
            }
            assert_eq!(listed.len(), 1, "one synthetic folder per level");
            dir = listed[0].handle.clone().unwrap();
        }
        panic!("no carved folder");
    }

    fn assert_valid_component(name: &[u8]) {
        assert!(
            !name.is_empty() && name.len() <= 255,
            "{} bytes",
            name.len()
        );
        assert!(name != b"." && name != b"..");
        assert!(!name.contains(&b'/') && !name.contains(&0));
        assert!(std::str::from_utf8(name).is_ok(), "names stay UTF-8");
    }

    // ------------------------------------------------------------------ tests

    #[test]
    fn listings_lookups_and_reads_match_the_recovery_context() {
        let mut rng = Rng::new(0xB3_0001);
        let img_len = 1u64 << 20;
        let img = rng.bytes(img_len as usize);
        let hits = colliding_hits(&mut rng, img_len, 48);
        let twin = carved_context(img.clone(), &hits);
        let h = MountServer::start(carved_context(img.clone(), &hits), opts()).unwrap();
        let mut c = Client::connect(&h, Some(501), 1);
        assert_eq!(c.mnt("/nope"), Err(2), "unknown export");
        let root = c.mnt("/").unwrap();
        assert_eq!(c.mnt(h.export_path()).unwrap(), root);
        let root_attr = c.getattr(&root).unwrap();
        assert_eq!(
            (root_attr.ftype, root_attr.fileid, root_attr.uid),
            (2, 1, 501)
        );
        let dir = carved_folder(&mut c, &root);

        // The full listing: one uniquely named entry per hit.
        let reference = c.list_all(&dir, true);
        let ids: HashMap<u64, &Hit> = {
            let mut by_offset: Vec<&Hit> = hits.iter().collect();
            by_offset.sort_by_key(|h| h.0);
            super::prop_support::carved_ids(&twin)
                .into_iter()
                .zip(by_offset)
                .map(|(id, hit)| (id as u64, hit))
                .collect()
        };
        assert_eq!(reference.len(), hits.len(), "no entry lost or duplicated");
        let mut names = BTreeSet::new();
        for e in &reference {
            assert_valid_component(&e.name);
            assert!(
                names.insert(e.name.clone()),
                "duplicate name {:?}",
                String::from_utf8_lossy(&e.name)
            );
            let hit = ids[&(e.fileid - 1)];
            let attr = e.attr.as_ref().unwrap();
            assert_eq!((attr.ftype, attr.size, attr.fileid), (1, hit.1, e.fileid));
            // Valid names keep their extension when shortened.
            if hit.2.len() > 255 && hit.2.ends_with(".jpg") {
                assert!(e.name.ends_with(b".jpg"));
            }
        }
        let fileids: BTreeSet<u64> = reference.iter().map(|e| e.fileid).collect();
        assert_eq!(fileids, ids.keys().map(|id| id + 1).collect());

        // Paginated READDIR and READDIRPLUS give exactly the same sequence.
        for round in 0..12 {
            let listed = c.list_all(&dir, round % 2 == 0);
            let got: Vec<(&[u8], u64)> = listed.iter().map(|e| (&e.name[..], e.fileid)).collect();
            let want: Vec<(&[u8], u64)> =
                reference.iter().map(|e| (&e.name[..], e.fileid)).collect();
            assert_eq!(got, want, "round {round}");
        }
        // Resuming from any cookie without a verifier continues the same sequence.
        for _ in 0..8 {
            let k = rng.range(2, reference.len() as u64 + 2);
            let l = c
                .readdir(
                    &dir,
                    false,
                    Page {
                        cookie: k,
                        verf: [0; 8],
                        dircount: 0,
                        maxcount: 1 << 20,
                    },
                )
                .unwrap();
            assert!(l.eof);
            let got: Vec<u64> = l.entries.iter().map(|e| e.fileid).collect();
            let want: Vec<u64> = reference[(k - 2) as usize..]
                .iter()
                .map(|e| e.fileid)
                .collect();
            assert_eq!(got, want);
        }
        let past = reference.len() as u64 + 3;
        let bad = Page {
            cookie: past,
            verf: [0; 8],
            dircount: 4096,
            maxcount: 4096,
        };
        assert_eq!(c.readdir(&dir, true, bad).err(), Some(BAD_COOKIE));
        let wrong_verf = Page {
            cookie: 2,
            verf: [0xEE; 8],
            dircount: 4096,
            maxcount: 4096,
        };
        assert_eq!(c.readdir(&dir, false, wrong_verf).err(), Some(BAD_COOKIE));
        let tiny = Page {
            cookie: 0,
            verf: [0; 8],
            dircount: 8,
            maxcount: 8,
        };
        assert_eq!(c.readdir(&dir, true, tiny).err(), Some(TOOSMALL));

        // LOOKUP finds every listed name with the same handle; READ matches the
        // context byte for byte.
        let mut served = 0u64;
        for e in &reference {
            let (fh, attr) = c.lookup(&dir, &e.name).unwrap();
            assert_eq!(Some(&fh), e.handle.as_ref());
            assert_eq!(Some(&attr), e.attr.as_ref());
            assert_eq!(c.getattr(&fh).unwrap(), attr);
            assert_eq!(c.access(&fh, 0x3F), Ok(0x01), "files: READ only");
            let id = e.fileid - 1;
            let size = attr.size;
            for _ in 0..4 {
                let offset = match rng.below(4) {
                    0 => 0,
                    1 => size + rng.below(10_000), // at or past EOF
                    _ => rng.below(size + 1),
                };
                let count = match rng.below(5) {
                    0 => 0,
                    1 => 1,
                    _ => rng.range(1, 40_000) as u32,
                };
                let (data, eof) = c.read(&fh, offset, count).unwrap();
                let want = twin
                    .read_entry_range(id as i64, offset, count as usize)
                    .unwrap();
                assert_eq!(data, want, "READ {id} at {offset}+{count}");
                let hit = ids[&id];
                let lo = (hit.0 + offset.min(size)) as usize;
                let hi = (hit.0 + (offset.saturating_add(u64::from(count))).min(size)) as usize;
                assert_eq!(data, img[lo..hi]);
                assert_eq!(eof, offset + data.len() as u64 >= size);
                served += data.len() as u64;
            }
            assert_eq!(c.lookup(&fh, b"x").err(), Some(NOTDIR));
            assert_eq!(c.readdir(&fh, false, tiny).err(), Some(NOTDIR));
        }
        assert_eq!(h.stats().bytes_read.load(Ordering::Relaxed), served);

        // Folder semantics.
        assert_eq!(c.read(&dir, 0, 16).err(), Some(ISDIR));
        assert_eq!(
            c.access(&dir, 0x3F),
            Ok(0x23),
            "folders: READ | LOOKUP | EXECUTE"
        );
        assert_eq!(c.lookup(&dir, b".").unwrap().0, dir);
        let parent = c.lookup(&dir, b"..").unwrap().0;
        assert_ne!(parent, dir);
        assert_eq!(c.lookup(&root, b"..").unwrap().0, root);
        assert_eq!(c.lookup(&dir, b"missing.jpg").err(), Some(NOENT));
        assert_eq!(c.lookup(&dir, &[b'a'; 256]).err(), Some(NAMETOOLONG));

        // Every mutating procedure is refused and counted.
        let before = h.stats().rofs_refusals.load(Ordering::Relaxed);
        let mut refused = 0;
        for _ in 0..40 {
            let proc_ = *rng.pick(&MUTATING);
            let target = if rng.chance(1, 2) {
                dir.clone()
            } else {
                reference[0].handle.clone().unwrap()
            };
            let mut args = W::default();
            args.opaque(&target);
            let tail = rng.usize(64);
            args.0.extend(rng.bytes(tail));
            assert_rofs(&mut c, proc_, &args.0);
            refused += 1;
        }
        assert_eq!(
            h.stats().rofs_refusals.load(Ordering::Relaxed) - before,
            refused
        );
        // Nothing changed.
        let after = c.list_all(&dir, true);
        assert_eq!(
            after
                .iter()
                .map(|e| (&e.name, e.fileid))
                .collect::<Vec<_>>(),
            reference
                .iter()
                .map(|e| (&e.name, e.fileid))
                .collect::<Vec<_>>()
        );
        drop(c);
        h.shutdown();
    }

    /// A metadata-only session over a blank disk whose roots are `roots` (with
    /// children), built from filesystem entries.
    fn fs_context(entries: &[FsEntry]) -> RecoveryContext {
        let device = Arc::new(bib_io::MemoryBlockDevice::new(vec![0u8; 1 << 16]));
        let source = Source::from_device("mem", device).unwrap();
        let mut session = ScanSession::in_memory().unwrap();
        testing::put_scan_meta(&mut session, &carve_meta(&source)).unwrap();
        testing::insert_fs_entries(&mut session, entries).unwrap();
        testing::resolve_parents(&mut session).unwrap();
        RecoveryContext::with_source(&default_registry(), session, source, None).unwrap()
    }

    fn fs_entry(id: u64, parent: Option<u64>, name: &str, kind: EntryKind, size: u64) -> FsEntry {
        FsEntry {
            id,
            parent_id: parent,
            name: name.into(),
            path: format!("/{name}"),
            kind,
            size,
            created: None,
            modified: Some(1_700_000_000_000 + id as i64 * 1000),
            accessed: None,
            deleted: false,
            source: EntrySource::Live,
            health: RecoveryHealth::Intact,
            extents: Vec::new(),
            fs_meta: serde_json::Value::Null,
        }
    }

    #[test]
    fn a_lone_root_folder_is_flattened_and_siblings_stay_unique() {
        let mut rng = Rng::new(0xB3_0002);
        let long = "日本語".repeat(28); // 252 bytes
        let names = [
            format!("{long}.txt"),
            format!("{long}x.txt"),
            format!("{long}y.txt"),
            "a.txt".into(),
            "a (1).txt".into(),
            "/".into(),
            String::new(),
        ];
        for trial in 0..3 {
            let lone = trial != 2;
            let mut entries = vec![FsEntry {
                path: "/".into(),
                ..fs_entry(2, None, "/", EntryKind::Directory, 0)
            }];
            if !lone {
                entries.push(fs_entry(3, None, "extra", EntryKind::Directory, 0));
            }
            let n = 10 + rng.usize(20);
            for i in 0..n {
                let kind = if rng.chance(1, 5) {
                    EntryKind::Directory
                } else {
                    EntryKind::File
                };
                let size = if kind == EntryKind::File {
                    rng.below(1 << 20)
                } else {
                    0
                };
                entries.push(fs_entry(
                    100 + i as u64,
                    Some(2),
                    rng.pick(&names).as_str(),
                    kind,
                    size,
                ));
            }
            let children = entries.len() - if lone { 1 } else { 2 };
            let h = MountServer::start(fs_context(&entries), opts()).unwrap();
            let mut c = Client::connect(&h, Some(77), 10 + trial);
            let root = c.mnt("/").unwrap();
            let top = c.list_all(&root, true);
            let dir = if lone {
                root.clone()
            } else {
                let mut top_names: Vec<&[u8]> = top.iter().map(|e| &e.name[..]).collect();
                top_names.sort_unstable();
                assert_eq!(
                    top_names,
                    vec![&b"_"[..], b"extra"],
                    "\"/\" served as \"_\""
                );
                c.lookup(&root, b"_").unwrap().0
            };
            let listed = c.list_all(&dir, rng.chance(1, 2));
            assert_eq!(listed.len(), children, "trial {trial}");
            let mut seen = BTreeSet::new();
            let mut fileids = BTreeSet::new();
            let mut got_shape = Vec::new();
            for e in &listed {
                assert_valid_component(&e.name);
                assert!(seen.insert(e.name.clone()));
                assert!(fileids.insert(e.fileid), "one entry per file id");
                let (fh, attr) = c.lookup(&dir, &e.name).unwrap();
                got_shape.push((attr.ftype, if attr.ftype == 2 { 0 } else { attr.size }));
                assert_eq!(attr.fileid, e.fileid);
                if attr.ftype == 2 {
                    // ".." of a top-level folder is the mount root when flattened.
                    let up = c.lookup(&fh, b"..").unwrap().0;
                    assert_eq!(up == root, lone);
                    assert_eq!(up, dir);
                }
            }
            // Every child is served exactly once, with its own kind and size.
            let mut want_shape: Vec<(u32, u64)> = entries
                .iter()
                .filter(|e| e.parent_id == Some(2))
                .map(|e| (if e.kind == EntryKind::Directory { 2 } else { 1 }, e.size))
                .collect();
            want_shape.sort_unstable();
            got_shape.sort_unstable();
            assert_eq!(got_shape, want_shape, "trial {trial}");
            drop(c);
            h.shutdown();
        }
    }

    #[test]
    fn forged_handles_and_other_users_are_refused() {
        let mut rng = Rng::new(0xB3_0003);
        let img = rng.bytes(1 << 16);
        let hits: Vec<Hit> = (0..4)
            .map(|i| (i * 8192, 4096, format!("f{i}.jpg")))
            .collect();
        let owner = Some((4242, 4243));
        let h = MountServer::start(
            carved_context(img.clone(), &hits),
            MountOptions { owner, ..opts() },
        )
        .unwrap();
        let other = MountServer::start(carved_context(img, &hits), opts()).unwrap();

        let mut me = Client::connect(&h, Some(4242), 20);
        let root = me.mnt("/").unwrap();
        let attr = me.getattr(&root).unwrap();
        assert_eq!((attr.uid, attr.gid, attr.mode), (4242, 4243, 0o500));
        let dir = carved_folder(&mut me, &root);
        let file = me.list_all(&dir, true)[0].handle.clone().unwrap();
        let fattr = me.getattr(&file).unwrap();
        assert_eq!((fattr.mode, fattr.size), (0o400, 4096));
        assert_eq!(me.read(&file, 0, 4096).unwrap().0.len(), 4096);

        // The superuser may read; anyone else (or an anonymous caller) may not.
        let mut su = Client::connect(&h, Some(0), 21);
        assert!(su.getattr(&file).is_ok());
        assert_eq!(su.read(&file, 0, 10).unwrap().0.len(), 10);
        for uid in [Some(501), Some(4243), None] {
            let mut c = Client::connect(&h, uid, 22);
            assert_eq!(c.getattr(&root).err(), Some(ACCES));
            assert_eq!(c.getattr(&file).err(), Some(ACCES));
            assert_eq!(c.read(&file, 0, 10).err(), Some(ACCES));
            assert_eq!(c.lookup(&dir, b"f0.jpg").err(), Some(ACCES));
            let page = Page {
                cookie: 0,
                verf: [0; 8],
                dircount: 4096,
                maxcount: 4096,
            };
            assert_eq!(c.readdir(&dir, true, page).err(), Some(ACCES));
            assert_eq!(c.readdir(&dir, false, page).err(), Some(ACCES));
            assert_eq!(c.access(&file, 0x3F), Ok(0), "nothing granted");
            assert_rofs(&mut c, 7, &W::default().opaque(&file).0);
        }

        // Forged, truncated, bare and foreign handles.
        let mut c = Client::connect(&other, Some(501), 23);
        let foreign_root = c.mnt("/").unwrap();
        assert_eq!(
            me.getattr(&foreign_root).err(),
            Some(STALE),
            "another server's handle"
        );
        assert_eq!(c.getattr(&root).err(), Some(STALE));
        for _ in 0..200 {
            let fh = match rng.below(5) {
                0 => {
                    let len = rng.usize(65);
                    let len = if len == 16 { 17 } else { len };
                    rng.bytes(len)
                }
                1 => rng.bytes(16),
                2 => {
                    let mut f = file.clone();
                    let bit = rng.usize(128);
                    f[bit / 8] ^= 1 << (bit % 8);
                    f
                }
                3 => {
                    let mut f = root.clone();
                    f[..8].copy_from_slice(&rng.next_u64().to_be_bytes());
                    f
                }
                _ => Vec::new(),
            };
            let want = if fh.len() == 16 { STALE } else { BADHANDLE };
            match rng.below(5) {
                0 => assert_eq!(me.getattr(&fh).err(), Some(want)),
                1 => assert_eq!(me.lookup(&fh, b"f0.jpg").err(), Some(want)),
                2 => assert_eq!(me.read(&fh, 0, 16).err(), Some(want)),
                3 => assert_eq!(me.access(&fh, 1).err(), Some(want)),
                _ => {
                    let page = Page {
                        cookie: 0,
                        verf: [0; 8],
                        dircount: 512,
                        maxcount: 512,
                    };
                    assert_eq!(me.readdir(&fh, rng.chance(1, 2), page).err(), Some(want));
                }
            }
        }
        assert!(me.ping());
        drop((me, su, c));
        h.shutdown();
        other.shutdown();
    }

    /// Opens a connection, retrying while the server still counts closed ones.
    fn fresh(h: &MountHandle, seed: u64) -> Client {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let mut c = Client::connect(h, Some(501), seed);
            c.s.set_read_timeout(Some(Duration::from_millis(500)))
                .unwrap();
            if c.ping() {
                c.s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                return c;
            }
            assert!(
                Instant::now() < deadline,
                "the server stopped accepting connections"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn hostile_records_never_panic_or_leak_connections() {
        let mut rng = Rng::new(0xB3_0004);
        let img = rng.bytes(1 << 16);
        let hits: Vec<Hit> = (0..3)
            .map(|i| (i * 8192, 5000, format!("g{i}.jpg")))
            .collect();
        let max = 3;
        let h = MountServer::start(
            carved_context(img, &hits),
            MountOptions {
                max_connections: max,
                ..opts()
            },
        )
        .unwrap();
        let mut c = fresh(&h, 30);
        assert_eq!(c.record(NFS, 3, 0, &[]).len(), HDR);
        let root = c.mnt("/").unwrap();
        let dir = carved_folder(&mut c, &root);
        let file = c.list_all(&dir, true)[0].handle.clone().unwrap();

        // RPC-level errors keep the connection.
        assert_eq!(
            c.call(424_242, 1, 0, &[]),
            Ok((1, Vec::new())),
            "PROG_UNAVAIL"
        );
        let mut mism = W::default();
        mism.u32(3).u32(3);
        assert_eq!(c.call(NFS, 2, 0, &[]), Ok((2, mism.0)), "PROG_MISMATCH");
        assert_eq!(c.call(NFS, 3, 99, &[]), Ok((3, Vec::new())), "PROC_UNAVAIL");
        assert_eq!(c.call(MOUNT, 3, 99, &[]), Ok((3, Vec::new())));
        let mut rec = c.record(NFS, 3, 0, &[]);
        rec[8..12].copy_from_slice(&3u32.to_be_bytes());
        c.send(&rec);
        let body = c.recv().unwrap();
        assert_eq!(c.parse(&body), Err(vec![0, 2, 2]), "RPC_MISMATCH");
        assert!(c.ping());

        // Truncated arguments of every read procedure: GARBAGE_ARGS or an error
        // status, never a panic, and the connection stays usable.
        let page = W::default()
            .opaque(&dir)
            .u64(0)
            .u64(0)
            .u32(512)
            .u32(512)
            .0
            .clone();
        let valid: Vec<(u32, u32, Vec<u8>)> = vec![
            (MOUNT, 1, W::default().opaque(b"/").0.clone()),
            (MOUNT, 3, W::default().opaque(b"/").0.clone()),
            (NFS, 1, W::default().opaque(&file).0.clone()),
            (
                NFS,
                3,
                W::default().opaque(&dir).opaque(b"g0.jpg").0.clone(),
            ),
            (NFS, 4, W::default().opaque(&file).u32(1).0.clone()),
            (NFS, 5, W::default().opaque(&file).0.clone()),
            (NFS, 6, W::default().opaque(&file).u64(0).u32(100).0.clone()),
            (NFS, 16, page[..page.len() - 4].to_vec()),
            (NFS, 17, page.clone()),
            (NFS, 18, W::default().opaque(&root).0.clone()),
            (NFS, 19, W::default().opaque(&root).0.clone()),
            (NFS, 20, W::default().opaque(&root).0.clone()),
        ];
        for (prog, proc_, args) in &valid {
            let (stat, _) = c.call(*prog, 3, *proc_, args).unwrap();
            assert_eq!(stat, 0, "valid args of {prog}/{proc_}");
            for cut in [0, 1, 4, args.len() / 2, args.len().saturating_sub(1)] {
                if cut >= args.len() {
                    continue;
                }
                let (stat, body) = c.call(*prog, 3, *proc_, &args[..cut]).unwrap();
                assert!(
                    stat == 0 || (stat == 4 && body.is_empty()),
                    "{prog}/{proc_} cut at {cut}: {stat}"
                );
            }
        }
        assert!(c.ping());

        // Random mutations of valid calls: a reply or a closed connection.
        let mut closed = 0;
        for round in 0..80 {
            let (prog, proc_, args) = rng.pick(&valid).clone();
            let mut rec = c.record(prog, 3, proc_, &args);
            for _ in 0..rng.range(1, 4) {
                let at = if rng.chance(4, 5) && rec.len() > HDR {
                    HDR + rng.usize(rec.len() - HDR)
                } else {
                    rng.usize(rec.len())
                };
                rec[at] = rng.next_u64() as u8;
            }
            if rng.chance(1, 4) {
                let keep = if rec.len() > HDR && rng.chance(4, 5) {
                    HDR
                } else {
                    0
                };
                rec.truncate(keep + rng.usize(rec.len() - keep + 1));
            }
            if rec.is_empty() {
                rec.push(0);
            }
            c.send(&rec);
            match c.recv() {
                Some(body) => {
                    let mut r = R::new(&body);
                    r.u32();
                    assert_eq!(r.u32(), 1, "round {round}: a REPLY");
                }
                None => {
                    closed += 1;
                    c = fresh(&h, 100 + round);
                }
            }
        }
        assert!(
            closed < 40,
            "most mutated calls are answered ({closed} closed)"
        );

        // Framing attacks: empty last fragment, too many empty fragments, an
        // oversized record, a record cut short, and raw noise. Each connection is
        // closed by the server without a reply.
        let framings: Vec<Vec<u8>> = vec![
            0x8000_0000u32.to_be_bytes().to_vec(),
            std::iter::repeat_n(0u32.to_be_bytes(), 17)
                .flatten()
                .collect(),
            (0x8000_0000u32 | (3 << 20)).to_be_bytes().to_vec(),
            [&(0x8000_0000u32 | 100).to_be_bytes()[..], &[1u8; 10]].concat(),
            rng.bytes(64),
        ];
        for (i, raw) in framings.iter().enumerate() {
            let mut bad = fresh(&h, 200 + i as u64);
            bad.s.write_all(raw).unwrap();
            bad.s.shutdown(Shutdown::Write).unwrap();
            let mut rest = Vec::new();
            let _ = bad.s.read_to_end(&mut rest);
            // A noise record may happen to parse as a call; nothing else answers.
            assert!(rest.is_empty() || i == 4, "framing {i} got a reply");
        }
        // Sixteen empty fragments before a real one are fine.
        let mut ok = fresh(&h, 300);
        let rec = ok.record(NFS, 3, 0, &[]);
        let mut raw: Vec<u8> = std::iter::repeat_n(0u32.to_be_bytes(), 16)
            .flatten()
            .collect();
        raw.extend_from_slice(&(0x8000_0000u32 | rec.len() as u32).to_be_bytes());
        raw.extend_from_slice(&rec);
        ok.s.write_all(&raw).unwrap();
        let body = ok.recv().unwrap();
        assert_eq!(ok.parse(&body), Ok((0, Vec::new())));
        drop((c, ok));

        // No connection leaked: all `max` slots serve at once again.
        let clients: Vec<Client> = (0..max as u64).map(|i| fresh(&h, 400 + i)).collect();
        let mut clients = clients;
        for c in &mut clients {
            assert!(c.ping());
            assert_eq!(c.getattr(&file).unwrap().size, 5000);
        }
        drop(clients);
        h.shutdown();
    }
}
