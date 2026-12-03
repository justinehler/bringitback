//! XDR-encoded name/value lists (`nvlist_pack(..., NV_ENCODE_XDR)`): the pool
//! configuration in vdev labels and the MOS `config` object.
//!
//! Decoding is bounded (depth, pair count, sizes) and tolerant: pairs of unknown types
//! are skipped using their encoded size. An encoder is provided for test generators.

/// `data_type_t` values used here.
pub mod dtype {
    /// Flag-only boolean.
    pub const BOOLEAN: u32 = 1;
    /// `uchar_t`.
    pub const BYTE: u32 = 2;
    /// `int16_t`.
    pub const INT16: u32 = 3;
    /// `uint16_t`.
    pub const UINT16: u32 = 4;
    /// `int32_t`.
    pub const INT32: u32 = 5;
    /// `uint32_t`.
    pub const UINT32: u32 = 6;
    /// `int64_t`.
    pub const INT64: u32 = 7;
    /// `uint64_t`.
    pub const UINT64: u32 = 8;
    /// String.
    pub const STRING: u32 = 9;
    /// Byte array.
    pub const BYTE_ARRAY: u32 = 10;
    /// `uint64_t` array.
    pub const UINT64_ARRAY: u32 = 16;
    /// String array.
    pub const STRING_ARRAY: u32 = 17;
    /// `hrtime_t`.
    pub const HRTIME: u32 = 18;
    /// Nested list.
    pub const NVLIST: u32 = 19;
    /// Array of nested lists.
    pub const NVLIST_ARRAY: u32 = 20;
    /// `boolean_t` value.
    pub const BOOLEAN_VALUE: u32 = 21;
    /// `int8_t`.
    pub const INT8: u32 = 22;
    /// `uint8_t`.
    pub const UINT8: u32 = 23;
}

/// A decoded value.
#[derive(Debug, Clone, PartialEq)]
pub enum NvValue {
    /// Any integer type (signed values are stored two's-complement).
    U64(u64),
    /// Boolean (flag-only booleans decode as `true`).
    Bool(bool),
    /// String.
    Str(String),
    /// Byte array.
    Bytes(Vec<u8>),
    /// `uint64_t` array.
    U64Array(Vec<u64>),
    /// String array.
    StrArray(Vec<String>),
    /// Nested list.
    List(NvList),
    /// Array of nested lists.
    ListArray(Vec<NvList>),
    /// A type this decoder skips (the raw data type).
    Unknown(u32),
}

/// An ordered name/value list.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct NvList {
    /// Pairs in encoded order.
    pub pairs: Vec<(String, NvValue)>,
}

impl NvList {
    /// The first value named `name`.
    pub fn get(&self, name: &str) -> Option<&NvValue> {
        self.pairs.iter().find(|(n, _)| n == name).map(|(_, v)| v)
    }

    /// An integer value.
    pub fn u64(&self, name: &str) -> Option<u64> {
        match self.get(name)? {
            NvValue::U64(v) => Some(*v),
            NvValue::Bool(b) => Some(u64::from(*b)),
            _ => None,
        }
    }

    /// A string value.
    pub fn str(&self, name: &str) -> Option<&str> {
        match self.get(name)? {
            NvValue::Str(s) => Some(s),
            _ => None,
        }
    }

    /// A nested list.
    pub fn list(&self, name: &str) -> Option<&NvList> {
        match self.get(name)? {
            NvValue::List(l) => Some(l),
            _ => None,
        }
    }

    /// An array of nested lists.
    pub fn lists(&self, name: &str) -> Option<&[NvList]> {
        match self.get(name)? {
            NvValue::ListArray(l) => Some(l),
            _ => None,
        }
    }

    /// Names of every pair.
    pub fn names(&self) -> Vec<String> {
        self.pairs.iter().map(|(n, _)| n.clone()).collect()
    }

    /// Builder: appends a pair.
    pub fn with(mut self, name: &str, v: NvValue) -> Self {
        self.pairs.push((name.to_string(), v));
        self
    }

    /// Converts to JSON for display.
    pub fn to_json(&self) -> serde_json::Value {
        let mut m = serde_json::Map::new();
        for (n, v) in &self.pairs {
            m.insert(n.clone(), v.to_json());
        }
        serde_json::Value::Object(m)
    }
}

impl NvValue {
    fn to_json(&self) -> serde_json::Value {
        use serde_json::json;
        match self {
            NvValue::U64(v) => json!(v),
            NvValue::Bool(b) => json!(b),
            NvValue::Str(s) => json!(s),
            NvValue::Bytes(b) => json!(crate::bytes::to_hex(b)),
            NvValue::U64Array(a) => json!(a),
            NvValue::StrArray(a) => json!(a),
            NvValue::List(l) => l.to_json(),
            NvValue::ListArray(l) => {
                serde_json::Value::Array(l.iter().map(NvList::to_json).collect())
            }
            NvValue::Unknown(t) => json!(format!("<type {t}>")),
        }
    }
}

const MAX_DEPTH: usize = 16;
const MAX_PAIRS: usize = 100_000;
const MAX_ELEMS: usize = 1 << 20;

struct Xdr<'a> {
    b: &'a [u8],
    pos: usize,
    pairs: usize,
}

impl Xdr<'_> {
    fn u32(&mut self) -> Result<u32, String> {
        let v = self
            .b
            .get(self.pos..self.pos + 4)
            .and_then(|s| s.try_into().ok())
            .map(u32::from_be_bytes)
            .ok_or("nvlist: truncated")?;
        self.pos += 4;
        Ok(v)
    }

    fn u64(&mut self) -> Result<u64, String> {
        Ok((u64::from(self.u32()?) << 32) | u64::from(self.u32()?))
    }

    fn opaque(&mut self, len: usize) -> Result<&[u8], String> {
        let end = self.pos.checked_add(len).ok_or("nvlist: overflow")?;
        let s = self.b.get(self.pos..end).ok_or("nvlist: truncated")?;
        self.pos = end
            .checked_add((4 - len % 4) % 4)
            .ok_or("nvlist: overflow")?;
        Ok(s)
    }

    fn string(&mut self) -> Result<String, String> {
        let len = self.u32()? as usize;
        let s = self.opaque(len)?;
        Ok(String::from_utf8_lossy(s).into_owned())
    }

    fn list(&mut self, depth: usize) -> Result<NvList, String> {
        if depth > MAX_DEPTH {
            return Err("nvlist: nested too deeply".into());
        }
        let _version = self.u32()?;
        let _flags = self.u32()?;
        let mut out = NvList::default();
        loop {
            let start = self.pos;
            let enc = self.u32()? as usize;
            let dec = self.u32()?;
            if enc == 0 && dec == 0 {
                break;
            }
            self.pairs += 1;
            if self.pairs > MAX_PAIRS {
                return Err("nvlist: too many pairs".into());
            }
            let end = start.checked_add(enc).ok_or("nvlist: overflow")?;
            if enc < 24 || end > self.b.len() {
                return Err("nvlist: bad pair size".into());
            }
            let name = self.string()?;
            let t = self.u32()?;
            let nelem = self.u32()? as usize;
            let v = self.value(t, nelem, depth)?;
            if self.pos > end {
                return Err("nvlist: value overruns its pair".into());
            }
            out.pairs.push((name, v));
            // The encoded size covers the whole pair, nested lists included.
            self.pos = end;
        }
        Ok(out)
    }

    fn value(&mut self, t: u32, nelem: usize, depth: usize) -> Result<NvValue, String> {
        if nelem > MAX_ELEMS {
            return Err("nvlist: too many elements".into());
        }
        Ok(match t {
            dtype::BOOLEAN => NvValue::Bool(true),
            dtype::BOOLEAN_VALUE => NvValue::Bool(self.u32()? != 0),
            dtype::BYTE | dtype::UINT8 | dtype::UINT16 | dtype::UINT32 => {
                NvValue::U64(u64::from(self.u32()?))
            }
            dtype::INT8 | dtype::INT16 | dtype::INT32 => {
                NvValue::U64(i64::from(self.u32()? as i32) as u64)
            }
            dtype::UINT64 | dtype::INT64 | dtype::HRTIME => NvValue::U64(self.u64()?),
            dtype::STRING => NvValue::Str(self.string()?),
            dtype::BYTE_ARRAY => NvValue::Bytes(self.opaque(nelem)?.to_vec()),
            dtype::UINT64_ARRAY => {
                let n = self.u32()? as usize;
                if n > MAX_ELEMS {
                    return Err("nvlist: too many elements".into());
                }
                let mut v = Vec::with_capacity(n.min(4096));
                for _ in 0..n {
                    v.push(self.u64()?);
                }
                NvValue::U64Array(v)
            }
            dtype::STRING_ARRAY => {
                let mut v = Vec::with_capacity(nelem.min(4096));
                for _ in 0..nelem {
                    v.push(self.string()?);
                }
                NvValue::StrArray(v)
            }
            dtype::NVLIST => NvValue::List(self.list(depth + 1)?),
            dtype::NVLIST_ARRAY => {
                let mut v = Vec::with_capacity(nelem.min(256));
                for _ in 0..nelem {
                    v.push(self.list(depth + 1)?);
                }
                NvValue::ListArray(v)
            }
            other => NvValue::Unknown(other),
        })
    }
}

/// Decodes a packed nvlist (4-byte header, then the XDR stream).
pub fn unpack(buf: &[u8]) -> Result<NvList, String> {
    let enc = *buf.first().ok_or("nvlist: empty")?;
    if enc != 1 {
        return Err(format!("nvlist: unsupported encoding {enc}"));
    }
    let mut x = Xdr {
        b: buf,
        pos: 4,
        pairs: 0,
    };
    x.list(0)
}

/// Encodes a packed XDR nvlist (with the 4-byte header).
pub fn pack(list: &NvList) -> Vec<u8> {
    let mut out = vec![1u8, 1, 0, 0];
    encode_list(list, &mut out);
    out
}

fn align8(n: usize) -> usize {
    (n + 7) & !7
}

fn xdr_string(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s.as_bytes());
    out.resize(out.len() + (4 - s.len() % 4) % 4, 0);
}

fn encode_list(list: &NvList, out: &mut Vec<u8>) {
    out.extend_from_slice(&0u32.to_be_bytes()); // version
    out.extend_from_slice(&1u32.to_be_bytes()); // NV_UNIQUE_NAME
    for (name, v) in &list.pairs {
        let start = out.len();
        out.extend_from_slice(&[0; 8]); // sizes, patched below
        xdr_string(out, name);
        let (t, nelem, native) = match v {
            NvValue::U64(_) => (dtype::UINT64, 1, 8),
            NvValue::Bool(_) => (dtype::BOOLEAN_VALUE, 1, 4),
            NvValue::Str(s) => (dtype::STRING, 1, s.len() + 1),
            NvValue::Bytes(b) => (dtype::BYTE_ARRAY, b.len(), b.len()),
            NvValue::U64Array(a) => (dtype::UINT64_ARRAY, a.len(), a.len() * 8),
            NvValue::StrArray(a) => (
                dtype::STRING_ARRAY,
                a.len(),
                a.len() * 8 + a.iter().map(|s| s.len() + 1).sum::<usize>(),
            ),
            NvValue::List(_) => (dtype::NVLIST, 1, 24),
            NvValue::ListArray(l) => (dtype::NVLIST_ARRAY, l.len(), l.len() * (8 + 24)),
            NvValue::Unknown(t) => (*t, 0, 0),
        };
        out.extend_from_slice(&t.to_be_bytes());
        out.extend_from_slice(&(nelem as u32).to_be_bytes());
        match v {
            NvValue::U64(x) => out.extend_from_slice(&x.to_be_bytes()),
            NvValue::Bool(b) => out.extend_from_slice(&u32::from(*b).to_be_bytes()),
            NvValue::Str(s) => xdr_string(out, s),
            NvValue::Bytes(b) => {
                out.extend_from_slice(b);
                out.resize(out.len() + (4 - b.len() % 4) % 4, 0);
            }
            NvValue::U64Array(a) => {
                out.extend_from_slice(&(a.len() as u32).to_be_bytes());
                for x in a {
                    out.extend_from_slice(&x.to_be_bytes());
                }
            }
            NvValue::StrArray(a) => {
                for s in a {
                    xdr_string(out, s);
                }
            }
            NvValue::List(l) => encode_list(l, out),
            NvValue::ListArray(ls) => {
                for l in ls {
                    encode_list(l, out);
                }
            }
            NvValue::Unknown(_) => {}
        }
        // The encoded size covers the whole pair, nested lists included.
        let enc = (out.len() - start) as u32;
        let dec = (align8(16 + name.len() + 1) + align8(native)) as u32;
        crate::bytes::put(out, start, &enc.to_be_bytes());
        crate::bytes::put(out, start + 4, &dec.to_be_bytes());
    }
    out.extend_from_slice(&[0; 8]);
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_garbage() {
        let child = NvList::default()
            .with("type", NvValue::Str("disk".into()))
            .with("ashift", NvValue::U64(12));
        let l = NvList::default()
            .with("version", NvValue::U64(5000))
            .with("name", NvValue::Str("tank".into()))
            .with("vdev_tree", NvValue::List(child.clone()))
            .with("children", NvValue::ListArray(vec![child.clone(), child]))
            .with("arr", NvValue::U64Array(vec![1, 2, 3]))
            .with("flag", NvValue::Bool(true))
            .with("after", NvValue::U64(7));
        let packed = pack(&l);
        let d = unpack(&packed).unwrap();
        assert_eq!(d, l);
        assert_eq!(d.list("vdev_tree").unwrap().u64("ashift"), Some(12));
        assert_eq!(d.u64("after"), Some(7));
        for cut in 0..packed.len() {
            let _ = unpack(&packed[..cut]);
        }
        let mut bad = packed.clone();
        for i in (4..bad.len()).step_by(7) {
            bad[i] ^= 0x5A;
            let _ = unpack(&bad);
        }
    }
}
