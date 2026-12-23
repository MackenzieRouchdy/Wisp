//! A streaming tar reader for image layers: POSIX ustar, pax extended headers
//! and GNU long names. It only parses: deciding what an entry may do to the
//! output tree is the unpacker's job. Header checksums are verified and pax or
//! long-name metadata is size-limited, since layers are untrusted.
use std::io::{self, Read};

const BLOCK: usize = 512;
/// Largest pax extended header or GNU long-name payload accepted.
const MAX_META: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Symlink,
    Hardlink,
    CharDevice,
    BlockDevice,
    Fifo,
    /// Any other type flag (the unpacker drops and reports it).
    Other(u8),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub path: Vec<u8>,
    pub link: Vec<u8>,
    pub kind: Kind,
    pub mode: u32,
    pub size: u64,
    pub mtime: i64,
}

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("tar: {}", msg.into()))
}

/// NUL-terminated field contents.
fn field(bytes: &[u8]) -> &[u8] {
    match bytes.iter().position(|&b| b == 0) {
        Some(end) => &bytes[..end],
        None => bytes,
    }
}

/// An octal number padded with spaces or NULs, or GNU base-256 when the high
/// bit of the first byte is set. Negative base-256 values are rejected.
fn number(bytes: &[u8], what: &str) -> io::Result<u64> {
    if bytes.first().is_some_and(|b| b & 0x80 != 0) {
        if bytes[0] & 0x40 != 0 {
            return Err(bad(format!("negative {what}")));
        }
        let mut value: u64 = (bytes[0] & 0x3f) as u64;
        for &b in &bytes[1..] {
            value = value
                .checked_mul(256)
                .and_then(|v| v.checked_add(b as u64))
                .ok_or_else(|| bad(format!("{what} out of range")))?;
        }
        return Ok(value);
    }
    let text = field(bytes);
    let digits: &[u8] = {
        let start = text.iter().position(|&b| b != b' ').unwrap_or(text.len());
        let end = text.iter().rposition(|&b| b != b' ').map_or(start, |e| e + 1);
        &text[start..end]
    };
    if digits.is_empty() {
        return Ok(0);
    }
    let mut value: u64 = 0;
    for &b in digits {
        if !(b'0'..=b'7').contains(&b) {
            return Err(bad(format!("invalid octal {what}")));
        }
        value = value
            .checked_mul(8)
            .and_then(|v| v.checked_add((b - b'0') as u64))
            .ok_or_else(|| bad(format!("{what} out of range")))?;
    }
    Ok(value)
}

fn checksum_ok(header: &[u8; BLOCK]) -> io::Result<bool> {
    let stored = number(&header[148..156], "checksum")?;
    let mut unsigned: u64 = 0;
    let mut signed: i64 = 0;
    for (i, &b) in header.iter().enumerate() {
        let b = if (148..156).contains(&i) { b' ' } else { b };
        unsigned += b as u64;
        signed += (b as i8) as i64;
    }
    Ok(stored == unsigned || stored as i64 == signed)
}

#[derive(Default)]
struct Pending {
    path: Option<Vec<u8>>,
    link: Option<Vec<u8>>,
    size: Option<u64>,
    mtime: Option<i64>,
}

/// Parse pax records (`"<len> <key>=<value>\n"`) into `pending`.
fn apply_pax(data: &[u8], pending: &mut Pending) -> io::Result<()> {
    let mut rest = data;
    while !rest.is_empty() {
        let space = rest.iter().position(|&b| b == b' ').ok_or_else(|| bad("malformed pax record"))?;
        let len: usize = std::str::from_utf8(&rest[..space])
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| bad("malformed pax record length"))?;
        if len <= space + 1 || len > rest.len() || rest[len - 1] != b'\n' {
            return Err(bad("malformed pax record"));
        }
        let record = &rest[space + 1..len - 1];
        rest = &rest[len..];
        let eq = record.iter().position(|&b| b == b'=').ok_or_else(|| bad("malformed pax record"))?;
        let (key, value) = (&record[..eq], &record[eq + 1..]);
        match key {
            b"path" => pending.path = Some(value.to_vec()),
            b"linkpath" => pending.link = Some(value.to_vec()),
            b"size" => {
                let size = std::str::from_utf8(value)
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| bad("invalid pax size"))?;
                pending.size = Some(size);
            }
            b"mtime" => {
                // Seconds with an optional fraction; keep whole seconds.
                let whole = value.split(|&b| b == b'.').next().unwrap_or_default();
                if let Some(secs) = std::str::from_utf8(whole).ok().and_then(|s| s.parse().ok()) {
                    pending.mtime = Some(secs);
                }
            }
            b"GNU.sparse.major" | b"GNU.sparse.map" | b"GNU.sparse.size" => {
                return Err(bad("sparse files are not supported"));
            }
            _ => {} // xattrs, ownership names, times: not applied
        }
    }
    Ok(())
}

pub struct TarReader<R> {
    inner: R,
    /// Unread data bytes of the current entry, then its block padding.
    remaining: u64,
    padding: u64,
    done: bool,
}

impl<R: Read> TarReader<R> {
    pub fn new(inner: R) -> Self {
        Self { inner, remaining: 0, padding: 0, done: false }
    }

    pub fn get_ref(&self) -> &R {
        &self.inner
    }

    /// The underlying reader, positioned just after the end-of-archive marker.
    pub fn into_inner(self) -> R {
        self.inner
    }

    /// Read a whole block, or return `false` at a clean end of input.
    fn read_block(&mut self, block: &mut [u8; BLOCK]) -> io::Result<bool> {
        let mut filled = 0;
        while filled < BLOCK {
            match self.inner.read(&mut block[filled..]) {
                Ok(0) if filled == 0 => return Ok(false),
                Ok(0) => return Err(bad("truncated header block")),
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(true)
    }

    fn skip(&mut self, mut count: u64) -> io::Result<()> {
        let mut buf = [0_u8; 8192];
        while count > 0 {
            let want = count.min(buf.len() as u64) as usize;
            let n = self.inner.read(&mut buf[..want])?;
            if n == 0 {
                return Err(bad("truncated entry data"));
            }
            count -= n as u64;
        }
        Ok(())
    }

    fn finish_entry(&mut self) -> io::Result<()> {
        let count = self.remaining + self.padding;
        self.remaining = 0;
        self.padding = 0;
        self.skip(count)
    }

    fn begin_data(&mut self, size: u64) {
        self.remaining = size;
        self.padding = (BLOCK as u64 - size % BLOCK as u64) % BLOCK as u64;
    }

    fn read_meta(&mut self, size: u64) -> io::Result<Vec<u8>> {
        if size > MAX_META {
            return Err(bad("extended header too large"));
        }
        self.begin_data(size);
        let mut data = vec![0_u8; size as usize];
        self.read_exact_data(&mut data)?;
        self.finish_entry()?;
        Ok(data)
    }

    fn read_exact_data(&mut self, mut buf: &mut [u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let n = self.read_data(buf)?;
            if n == 0 {
                return Err(bad("truncated entry data"));
            }
            buf = &mut buf[n..];
        }
        Ok(())
    }

    /// The next entry, or `None` after the end-of-archive marker (or at a
    /// clean end of input). Unread data of the previous entry is skipped.
    pub fn next_entry(&mut self) -> io::Result<Option<Entry>> {
        if self.done {
            return Ok(None);
        }
        self.finish_entry()?;
        let mut pending = Pending::default();
        let mut block = [0_u8; BLOCK];
        loop {
            if !self.read_block(&mut block)? {
                self.done = true;
                return Ok(None);
            }
            if block.iter().all(|&b| b == 0) {
                // End of archive: one or two zero blocks (the second may be missing).
                self.done = true;
                return Ok(None);
            }
            if !checksum_ok(&block)? {
                return Err(bad("header checksum mismatch"));
            }
            let flag = block[156];
            let size = number(&block[124..136], "size")?;
            match flag {
                b'x' => {
                    let data = self.read_meta(size)?;
                    apply_pax(&data, &mut pending)?;
                    continue;
                }
                b'g' => {
                    self.read_meta(size)?; // global pax header: not applied
                    continue;
                }
                b'L' | b'K' => {
                    let mut data = self.read_meta(size)?;
                    while data.last() == Some(&0) {
                        data.pop();
                    }
                    if flag == b'L' {
                        pending.path = Some(data);
                    } else {
                        pending.link = Some(data);
                    }
                    continue;
                }
                b'S' => return Err(bad("sparse files are not supported")),
                _ => {}
            }
            let ustar = &block[257..263] == b"ustar\0";
            let mut path = match pending.path.take() {
                Some(path) => path,
                None => {
                    let name = field(&block[0..100]);
                    let prefix = if ustar { field(&block[345..500]) } else { &[][..] };
                    if prefix.is_empty() {
                        name.to_vec()
                    } else {
                        let mut joined = prefix.to_vec();
                        joined.push(b'/');
                        joined.extend_from_slice(name);
                        joined
                    }
                }
            };
            let link = pending.link.take().unwrap_or_else(|| field(&block[157..257]).to_vec());
            let size = pending.size.unwrap_or(size);
            let mtime = match pending.mtime {
                Some(t) => t,
                None => number(&block[136..148], "mtime")?.min(i64::MAX as u64) as i64,
            };
            let mode = (number(&block[100..108], "mode")? & 0o7777) as u32;
            let mut kind = match flag {
                b'0' | 0 | b'7' => Kind::File,
                b'1' => Kind::Hardlink,
                b'2' => Kind::Symlink,
                b'3' => Kind::CharDevice,
                b'4' => Kind::BlockDevice,
                b'5' => Kind::Dir,
                b'6' => Kind::Fifo,
                other => Kind::Other(other),
            };
            if kind == Kind::File && path.last() == Some(&b'/') {
                kind = Kind::Dir; // pre-POSIX directory entry
            }
            while path.len() > 1 && path.last() == Some(&b'/') {
                path.pop();
            }
            // Only regular files carry data, but every entry's stated size is
            // skipped so the stream stays aligned.
            self.begin_data(size);
            return Ok(Some(Entry { path, link, kind, mode, size, mtime }));
        }
    }

    /// Read the current entry's data.
    pub fn read_data(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(self.remaining) as usize;
        let n = self.inner.read(&mut buf[..want])?;
        if n == 0 {
            return Err(bad("truncated entry data"));
        }
        self.remaining -= n as u64;
        Ok(n)
    }
}

#[cfg(test)]
pub mod build {
    //! A minimal tar writer for tests, including deliberately hostile entries.
    pub fn header(path: &[u8], flag: u8, size: u64, mode: u32, link: &[u8]) -> Vec<u8> {
        let mut h = [0_u8; 512];
        h[..path.len()].copy_from_slice(path);
        h[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
        h[108..116].copy_from_slice(b"0000000\0");
        h[116..124].copy_from_slice(b"0000000\0");
        h[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
        h[136..148].copy_from_slice(format!("{:011o}\0", 1_700_000_000_u64).as_bytes());
        h[156] = flag;
        h[157..157 + link.len()].copy_from_slice(link);
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        h[148..156].copy_from_slice(b"        ");
        let sum: u32 = h.iter().map(|&b| b as u32).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        h.to_vec()
    }

    fn padded(data: &[u8]) -> Vec<u8> {
        let mut out = data.to_vec();
        out.resize(data.len().div_ceil(512) * 512, 0);
        out
    }

    pub struct Tar(pub Vec<u8>);

    impl Tar {
        pub fn new() -> Self {
            Self(Vec::new())
        }
        pub fn file(mut self, path: &str, data: &[u8], mode: u32) -> Self {
            self.0.extend(header(path.as_bytes(), b'0', data.len() as u64, mode, b""));
            self.0.extend(padded(data));
            self
        }
        pub fn dir(mut self, path: &str, mode: u32) -> Self {
            self.0.extend(header(path.as_bytes(), b'5', 0, mode, b""));
            self
        }
        pub fn link(mut self, flag: u8, path: &str, target: &str) -> Self {
            self.0.extend(header(path.as_bytes(), flag, 0, 0o777, target.as_bytes()));
            self
        }
        pub fn special(mut self, flag: u8, path: &str) -> Self {
            self.0.extend(header(path.as_bytes(), flag, 0, 0o644, b""));
            self
        }
        pub fn pax(mut self, records: &[(&str, &[u8])]) -> Self {
            let mut body = Vec::new();
            for (key, value) in records {
                let tail = format!(" {key}=").len() + value.len() + 1;
                let mut len = tail + 1;
                while len.to_string().len() + tail != len {
                    len = len.to_string().len() + tail;
                }
                body.extend(format!("{len} {key}=").as_bytes());
                body.extend_from_slice(value);
                body.push(b'\n');
            }
            self.0.extend(header(b"pax", b'x', body.len() as u64, 0o644, b""));
            self.0.extend(padded(&body));
            self
        }
        pub fn raw(mut self, bytes: &[u8]) -> Self {
            self.0.extend_from_slice(bytes);
            self
        }
        pub fn finish(mut self) -> Vec<u8> {
            self.0.extend([0_u8; 1024]);
            self.0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::*;

    fn entries(data: &[u8]) -> io::Result<Vec<(Entry, Vec<u8>)>> {
        let mut reader = TarReader::new(data);
        let mut out = Vec::new();
        while let Some(entry) = reader.next_entry()? {
            let mut body = vec![0; entry.size as usize];
            if entry.kind == Kind::File {
                reader.read_exact_data(&mut body)?;
            } else {
                body.clear();
            }
            out.push((entry, body));
        }
        Ok(out)
    }

    #[test]
    fn reads_ustar_pax_and_gnu_long_names() {
        let long = "d/".repeat(80) + "file";
        let mut long_name = header(b"././@LongLink", b'L', long.len() as u64 + 1, 0o644, b"");
        let mut payload = long.as_bytes().to_vec();
        payload.push(0);
        payload.resize(512, 0);
        long_name.extend(payload);
        let tar = Tar::new()
            .dir("etc/", 0o755)
            .file("etc/hostname", b"wisp\n", 0o644)
            .link(b'2', "bin/sh", "/bin/busybox")
            .link(b'1', "bin/ash", "bin/sh")
            .pax(&[("path", "π/ünïcode".as_bytes()), ("mtime", b"1700000001.5"), ("SCHILY.xattr.user.x", b"ignored")])
            .file("short", b"pax wins", 0o600)
            .raw(&long_name)
            .file("ignored-name", b"", 0o644)
            .special(b'3', "dev/null")
            .finish();
        let got = entries(&tar).unwrap();
        let names: Vec<_> = got.iter().map(|(e, _)| String::from_utf8_lossy(&e.path).into_owned()).collect();
        assert_eq!(names, ["etc", "etc/hostname", "bin/sh", "bin/ash", "π/ünïcode", long.as_str(), "dev/null"]);
        assert_eq!(got[0].0.kind, Kind::Dir);
        assert_eq!(got[1].1, b"wisp\n");
        assert_eq!((got[2].0.kind, got[2].0.link.as_slice()), (Kind::Symlink, &b"/bin/busybox"[..]));
        assert_eq!(got[3].0.kind, Kind::Hardlink);
        assert_eq!((got[4].1.as_slice(), got[4].0.mtime, got[4].0.mode), (&b"pax wins"[..], 1_700_000_001, 0o600));
        assert_eq!(got[6].0.kind, Kind::CharDevice);
    }

    #[test]
    fn rejects_corrupt_and_unsupported_archives() {
        let good = Tar::new().file("a", b"data", 0o644).finish();
        let mut corrupt = good.clone();
        corrupt[0] = b'b'; // name changed, checksum not updated
        assert!(entries(&corrupt).unwrap_err().to_string().contains("checksum"));
        assert!(entries(&good[..700]).is_err(), "truncated data");
        assert!(entries(&good[..100]).is_err(), "truncated header");
        let sparse = Tar::new().special(b'S', "s").finish();
        assert!(entries(&sparse).unwrap_err().to_string().contains("sparse"));
        let mut huge_pax = header(b"pax", b'x', MAX_META + 1, 0o644, b"");
        huge_pax.extend(vec![0; 1024]);
        assert!(entries(&huge_pax).unwrap_err().to_string().contains("too large"));
        let bad_pax = Tar::new().raw(&{
            let mut h = header(b"pax", b'x', 6, 0o644, b"");
            h.extend(b"9 x=1\n");
            h.resize(1024, 0);
            h
        }).finish();
        assert!(entries(&bad_pax).is_err());
        // A clean end of input without the end-of-archive marker is accepted.
        assert_eq!(entries(&good[..1024]).unwrap().len(), 1);
    }

    #[test]
    fn parses_numbers() {
        assert_eq!(number(b"0000644\0", "mode").unwrap(), 0o644);
        assert_eq!(number(b"  755 \0", "mode").unwrap(), 0o755);
        assert_eq!(number(b"\0\0\0\0", "size").unwrap(), 0);
        assert_eq!(number(&[0x80, 0, 0, 1, 0], "size").unwrap(), 256);
        assert!(number(&[0xff, 0xff], "size").is_err());
        assert!(number(b"12a", "size").is_err());
        assert!(number(b"77777777777777777777777", "size").is_err());
    }
}
