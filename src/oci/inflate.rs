//! A streaming gzip (RFC 1952) / DEFLATE (RFC 1951) decoder. Wisp adds no
//! crates, so image layers are decompressed here. The input is untrusted:
//! every length, distance and code table is checked, the CRC-32 and size in
//! each gzip trailer are verified, and decoding stops with an error (never a
//! panic) on malformed data. Concatenated gzip members are read in order.
use std::io::{self, Read};

const WINDOW: usize = 32 * 1024;
/// Decoded bytes produced per refill before handing data back to the caller.
const REFILL: usize = 64 * 1024;
/// Longest FNAME or FCOMMENT field accepted in a gzip header.
const MAX_HEADER_TEXT: usize = 64 * 1024;
const FAST_BITS: u32 = 10;

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
];
const CODE_LENGTH_ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

const CRC_TABLE: [u32; 256] = {
    let mut table = [0_u32; 256];
    let mut n = 0;
    while n < 256 {
        let mut c = n as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { 0xedb8_8320 ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        table[n] = c;
        n += 1;
    }
    table
};

pub(super) fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    crc = !crc;
    for &byte in data {
        crc = CRC_TABLE[((crc ^ byte as u32) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("gzip: {msg}"))
}

/// Least-significant-bit-first bit reader over a buffered byte source.
struct BitReader<R> {
    inner: R,
    buf: Box<[u8]>,
    pos: usize,
    len: usize,
    eof: bool,
    bits: u64,
    nbits: u32,
}

impl<R: Read> BitReader<R> {
    fn new(inner: R) -> Self {
        Self { inner, buf: vec![0; 64 * 1024].into_boxed_slice(), pos: 0, len: 0, eof: false, bits: 0, nbits: 0 }
    }

    /// Returns the next input byte, or `None` at the end of the input.
    fn next_byte(&mut self) -> io::Result<Option<u8>> {
        if self.pos == self.len {
            if self.eof {
                return Ok(None);
            }
            loop {
                match self.inner.read(&mut self.buf) {
                    Ok(0) => {
                        self.eof = true;
                        return Ok(None);
                    }
                    Ok(n) => {
                        self.pos = 0;
                        self.len = n;
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
        }
        let byte = self.buf[self.pos];
        self.pos += 1;
        Ok(Some(byte))
    }

    /// Load bits until at least `n` (at most 57) are buffered or input ends.
    fn fill(&mut self, n: u32) -> io::Result<()> {
        while self.nbits < n {
            match self.next_byte()? {
                Some(byte) => {
                    self.bits |= (byte as u64) << self.nbits;
                    self.nbits += 8;
                }
                None => return Ok(()),
            }
        }
        Ok(())
    }

    fn take(&mut self, n: u32) -> io::Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        self.fill(n)?;
        if self.nbits < n {
            return Err(bad("unexpected end of compressed data"));
        }
        let value = (self.bits & ((1_u64 << n) - 1)) as u32;
        self.bits >>= n;
        self.nbits -= n;
        Ok(value)
    }

    /// Up to `n` next bits, zero-padded past the end of the input. The
    /// caller must `consume` no more than `nbits` of them.
    fn peek(&mut self, n: u32) -> io::Result<u32> {
        self.fill(n)?;
        Ok((self.bits & ((1_u64 << n) - 1)) as u32)
    }

    fn consume(&mut self, n: u32) -> io::Result<()> {
        if n > self.nbits {
            return Err(bad("unexpected end of compressed data"));
        }
        self.bits >>= n;
        self.nbits -= n;
        Ok(())
    }

    fn align(&mut self) {
        let drop = self.nbits % 8;
        self.bits >>= drop;
        self.nbits -= drop;
    }

    /// Next whole byte after `align`, or `None` at the end of the input.
    fn aligned_byte(&mut self) -> io::Result<Option<u8>> {
        if self.nbits >= 8 {
            let byte = (self.bits & 0xff) as u8;
            self.bits >>= 8;
            self.nbits -= 8;
            return Ok(Some(byte));
        }
        self.next_byte()
    }

    fn need_byte(&mut self) -> io::Result<u8> {
        self.aligned_byte()?.ok_or_else(|| bad("unexpected end of data"))
    }

    fn u16_le(&mut self) -> io::Result<u16> {
        Ok(u16::from_le_bytes([self.need_byte()?, self.need_byte()?]))
    }

    fn u32_le(&mut self) -> io::Result<u32> {
        Ok(u32::from_le_bytes([self.need_byte()?, self.need_byte()?, self.need_byte()?, self.need_byte()?]))
    }
}

/// A canonical Huffman code: a fast lookup table for short codes and the
/// per-length counts and sorted symbols for the rest.
struct Huffman {
    /// Entry `(symbol << 4) | length`, or 0 when the code is longer than FAST_BITS.
    fast: Vec<u16>,
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> io::Result<Self> {
        let mut counts = [0_u16; 16];
        for &len in lengths {
            counts[len as usize] += 1;
        }
        counts[0] = 0;
        let mut left: i32 = 1;
        for &count in &counts[1..] {
            left = (left << 1) - count as i32;
            if left < 0 {
                return Err(bad("over-subscribed Huffman code"));
            }
        }
        let mut offsets = [0_u16; 16];
        for len in 1..15 {
            offsets[len + 1] = offsets[len] + counts[len];
        }
        let mut symbols = vec![0_u16; lengths.len()];
        for (symbol, &len) in lengths.iter().enumerate() {
            if len != 0 {
                symbols[offsets[len as usize] as usize] = symbol as u16;
                offsets[len as usize] += 1;
            }
        }
        // Assign canonical codes in order and fill the fast table with each
        // short code's bit-reversed form (the stream sends codes MSB first).
        let mut fast = vec![0_u16; 1 << FAST_BITS];
        let mut code: u32 = 0;
        let mut index = 0_usize;
        for len in 1..=15_u32 {
            for _ in 0..counts[len as usize] {
                if len <= FAST_BITS {
                    let reversed = code.reverse_bits() >> (32 - len);
                    let symbol = symbols[index];
                    let mut slot = reversed as usize;
                    while slot < fast.len() {
                        fast[slot] = (symbol << 4) | len as u16;
                        slot += 1 << len;
                    }
                }
                code += 1;
                index += 1;
            }
            code <<= 1;
        }
        Ok(Self { fast, counts, symbols })
    }

    fn decode<R: Read>(&self, bits: &mut BitReader<R>) -> io::Result<u16> {
        let peeked = bits.peek(15)?;
        let entry = self.fast[(peeked & ((1 << FAST_BITS) - 1)) as usize];
        if entry != 0 {
            bits.consume((entry & 0xf) as u32)?;
            return Ok(entry >> 4);
        }
        // Slow path: walk the canonical code one bit at a time.
        let (mut code, mut first, mut index) = (0_i32, 0_i32, 0_i32);
        for len in 1..=15_u32 {
            code |= ((peeked >> (len - 1)) & 1) as i32;
            let count = self.counts[len as usize] as i32;
            if code - first < count {
                bits.consume(len)?;
                return Ok(self.symbols[(index + code - first) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(bad("invalid Huffman code"))
    }
}

enum Block {
    /// Between blocks: the next thing in the stream is a block header.
    Header,
    Stored(usize),
    Huffman(Box<(Huffman, Huffman)>),
}

#[derive(PartialEq, Eq)]
enum Member {
    /// Expecting a gzip header (or the end of input after the first member).
    Start,
    Body,
    Done,
}

pub struct GzipReader<R> {
    bits: BitReader<R>,
    member: Member,
    members: u64,
    block: Block,
    last_block: bool,
    /// Decoded output: the last WINDOW bytes of history plus unread bytes.
    out: Vec<u8>,
    served: usize,
    /// `out[..accounted]` is already included in `crc` and `size`.
    accounted: usize,
    /// Where the current member's output starts in `out` (0 once its start
    /// has left the window): back-references never cross into an earlier member.
    member_base: usize,
    crc: u32,
    size: u32,
}

impl<R: Read> GzipReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            bits: BitReader::new(inner),
            member: Member::Start,
            members: 0,
            block: Block::Header,
            last_block: false,
            out: Vec::with_capacity(WINDOW + 2 * REFILL),
            served: 0,
            accounted: 0,
            member_base: 0,
            crc: 0,
            size: 0,
        }
    }

    /// The compressed input, read through the end of the last member.
    pub fn into_inner(self) -> R {
        self.bits.inner
    }

    fn read_header(&mut self) -> io::Result<bool> {
        let first = match self.bits.aligned_byte()? {
            None if self.members > 0 => return Ok(false),
            None => return Err(bad("empty input")),
            Some(byte) => byte,
        };
        if first != 0x1f || self.bits.need_byte()? != 0x8b {
            return Err(bad("not gzip data (bad magic number)"));
        }
        if self.bits.need_byte()? != 8 {
            return Err(bad("unsupported compression method"));
        }
        let flags = self.bits.need_byte()?;
        if flags & 0xe0 != 0 {
            return Err(bad("reserved header flags set"));
        }
        for _ in 0..6 {
            self.bits.need_byte()?; // MTIME, XFL, OS
        }
        if flags & 0x04 != 0 {
            let extra = self.bits.u16_le()?;
            for _ in 0..extra {
                self.bits.need_byte()?;
            }
        }
        for flag in [0x08, 0x10] {
            if flags & flag != 0 {
                let mut seen = 0;
                while self.bits.need_byte()? != 0 {
                    seen += 1;
                    if seen > MAX_HEADER_TEXT {
                        return Err(bad("header name or comment too long"));
                    }
                }
            }
        }
        if flags & 0x02 != 0 {
            self.bits.u16_le()?; // header CRC16 (not checked)
        }
        self.members += 1;
        self.member_base = self.out.len();
        self.crc = 0;
        self.size = 0;
        self.block = Block::Header;
        self.last_block = false;
        Ok(true)
    }

    fn read_trailer(&mut self) -> io::Result<()> {
        self.bits.align();
        let crc = self.bits.u32_le()?;
        let size = self.bits.u32_le()?;
        if crc != self.crc {
            return Err(bad("CRC-32 mismatch (corrupt data)"));
        }
        if size != self.size {
            return Err(bad("length mismatch (corrupt data)"));
        }
        Ok(())
    }

    fn block_header(&mut self) -> io::Result<()> {
        self.last_block = self.bits.take(1)? == 1;
        self.block = match self.bits.take(2)? {
            0 => {
                self.bits.align();
                let len = self.bits.u16_le()?;
                let nlen = self.bits.u16_le()?;
                if len != !nlen {
                    return Err(bad("stored block length check failed"));
                }
                Block::Stored(len as usize)
            }
            1 => {
                let mut lengths = [0_u8; 288 + 32];
                lengths[..144].fill(8);
                lengths[144..256].fill(9);
                lengths[256..280].fill(7);
                lengths[280..288].fill(8);
                lengths[288..].fill(5);
                Block::Huffman(Box::new((Huffman::new(&lengths[..288])?, Huffman::new(&lengths[288..])?)))
            }
            2 => Block::Huffman(Box::new(self.dynamic_tables()?)),
            _ => return Err(bad("invalid block type")),
        };
        Ok(())
    }

    fn dynamic_tables(&mut self) -> io::Result<(Huffman, Huffman)> {
        let nlit = self.bits.take(5)? as usize + 257;
        let ndist = self.bits.take(5)? as usize + 1;
        let ncode = self.bits.take(4)? as usize + 4;
        if nlit > 286 || ndist > 30 {
            return Err(bad("too many length or distance codes"));
        }
        let mut code_lengths = [0_u8; 19];
        for &slot in &CODE_LENGTH_ORDER[..ncode] {
            code_lengths[slot] = self.bits.take(3)? as u8;
        }
        let code_table = Huffman::new(&code_lengths)?;
        let mut lengths = vec![0_u8; nlit + ndist];
        let mut i = 0;
        while i < lengths.len() {
            let symbol = code_table.decode(&mut self.bits)?;
            let (value, repeat) = match symbol {
                0..=15 => (symbol as u8, 1),
                16 => {
                    if i == 0 {
                        return Err(bad("repeat with no previous length"));
                    }
                    (lengths[i - 1], 3 + self.bits.take(2)? as usize)
                }
                17 => (0, 3 + self.bits.take(3)? as usize),
                18 => (0, 11 + self.bits.take(7)? as usize),
                _ => return Err(bad("invalid code length code")),
            };
            if i + repeat > lengths.len() {
                return Err(bad("code lengths overflow the table"));
            }
            lengths[i..i + repeat].fill(value);
            i += repeat;
        }
        if lengths[256] == 0 {
            return Err(bad("missing end-of-block code"));
        }
        Ok((Huffman::new(&lengths[..nlit])?, Huffman::new(&lengths[nlit..])?))
    }

    /// Decode until about REFILL new bytes are ready or the input ends.
    fn refill(&mut self) -> io::Result<()> {
        // Keep WINDOW bytes of history behind the write position.
        if self.served > WINDOW + REFILL {
            let drop = self.served.min(self.out.len().saturating_sub(WINDOW));
            self.out.drain(..drop);
            self.served -= drop;
            self.accounted -= drop;
            self.member_base = self.member_base.saturating_sub(drop);
        }
        let start = self.out.len();
        while self.out.len() - start < REFILL && self.member != Member::Done {
            if self.member == Member::Start {
                if !self.read_header()? {
                    self.member = Member::Done;
                    break;
                }
                self.member = Member::Body;
            }
            match &mut self.block {
                Block::Header => self.block_header()?,
                Block::Stored(remaining) => {
                    if *remaining == 0 {
                        self.end_block()?;
                        continue;
                    }
                    let byte = self.bits.need_byte()?;
                    *remaining -= 1;
                    self.out.push(byte);
                }
                Block::Huffman(tables) => {
                    let (lit, dist) = &**tables;
                    let symbol = lit.decode(&mut self.bits)?;
                    match symbol {
                        0..=255 => self.out.push(symbol as u8),
                        256 => self.end_block()?,
                        257..=285 => {
                            let index = (symbol - 257) as usize;
                            let length = LEN_BASE[index] as usize + self.bits.take(LEN_EXTRA[index] as u32)? as usize;
                            let dsym = dist.decode(&mut self.bits)? as usize;
                            if dsym >= 30 {
                                return Err(bad("invalid distance code"));
                            }
                            let distance = DIST_BASE[dsym] as usize + self.bits.take(DIST_EXTRA[dsym] as u32)? as usize;
                            if distance > self.out.len() - self.member_base {
                                return Err(bad("distance reaches before the start of the output"));
                            }
                            let from = self.out.len() - distance;
                            for k in 0..length {
                                let byte = self.out[from + k];
                                self.out.push(byte);
                            }
                        }
                        _ => return Err(bad("invalid literal/length code")),
                    }
                }
            }
        }
        self.account();
        Ok(())
    }

    /// Add bytes decoded since the last call to the member CRC and size.
    fn account(&mut self) {
        let new = &self.out[self.accounted..];
        self.crc = crc32_update(self.crc, new);
        self.size = self.size.wrapping_add(new.len() as u32);
        self.accounted = self.out.len();
    }

    fn end_block(&mut self) -> io::Result<()> {
        self.block = Block::Header;
        if self.last_block {
            self.account();
            self.read_trailer()?;
            self.member = Member::Start;
        }
        Ok(())
    }
}

impl<R: Read> Read for GzipReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.served == self.out.len() {
            if self.member == Member::Done {
                return Ok(0);
            }
            self.refill()?;
            if self.served == self.out.len() {
                return Ok(0);
            }
        }
        let n = buf.len().min(self.out.len() - self.served);
        buf[..n].copy_from_slice(&self.out[self.served..self.served + n]);
        self.served += n;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    fn gunzip(data: &[u8]) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        // Small reads exercise refills that end mid-block and mid-member.
        let mut reader = GzipReader::new(data);
        let mut buf = [0_u8; 7];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                return Ok(out);
            }
            out.extend_from_slice(&buf[..n]);
        }
    }

    fn header() -> Vec<u8> {
        vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3]
    }

    fn trailer(out: &mut Vec<u8>, data: &[u8]) {
        out.extend_from_slice(&crc32_update(0, data).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    }

    fn stored_member(data: &[u8]) -> Vec<u8> {
        let mut out = header();
        out.push(1); // BFINAL=1, BTYPE=00
        out.extend_from_slice(&(data.len() as u16).to_le_bytes());
        out.extend_from_slice(&(!(data.len() as u16)).to_le_bytes());
        out.extend_from_slice(data);
        trailer(&mut out, data);
        out
    }

    /// Python `gzip.compress(b"hello hello hello hello\n", mtime=0)`: one
    /// fixed-Huffman block with a back-reference.
    const FIXED: [u8; 29] = [
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xff, 0xcb, 0x48, 0xcd, 0xc9, 0xc9,
        0x57, 0xc8, 0x40, 0x27, 0xb9, 0x00, 0x00, 0x88, 0x59, 0x0b, 0x18, 0x00, 0x00, 0x00,
    ];

    #[test]
    fn crc32_matches_check_value() {
        assert_eq!(crc32_update(0, b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn decodes_stored_fixed_and_concatenated_members() {
        assert_eq!(gunzip(&stored_member(b"stored bytes")).unwrap(), b"stored bytes");
        assert_eq!(gunzip(&stored_member(b"")).unwrap(), b"");
        let fixed = FIXED.to_vec();
        assert_eq!(gunzip(&fixed).unwrap(), b"hello hello hello hello\n");
        let mut both = stored_member(b"one,");
        both.extend_from_slice(&fixed);
        both.extend_from_slice(&stored_member(b",three"));
        assert_eq!(gunzip(&both).unwrap(), b"one,hello hello hello hello\n,three");
    }

    #[test]
    fn rejects_corrupt_truncated_and_hostile_input() {
        let good = stored_member(b"payload");
        let mut bad_crc = good.clone();
        let at = bad_crc.len() - 9;
        bad_crc[at] ^= 0xff; // flip a data byte: CRC mismatch
        assert!(gunzip(&bad_crc).unwrap_err().to_string().contains("CRC"));
        for cut in [1, 5, 10, 12, good.len() - 1] {
            assert!(gunzip(&good[..cut]).is_err(), "truncated at {cut}");
        }
        assert!(gunzip(b"").is_err());
        assert!(gunzip(b"not gzip at all").is_err());
        let mut trailing = good.clone();
        trailing.extend_from_slice(b"junk");
        assert!(gunzip(&trailing).is_err());
        // Reserved block type 3.
        let mut reserved = header();
        reserved.push(0b111);
        assert!(gunzip(&reserved).unwrap_err().to_string().contains("block type"));
        // A fixed block whose first symbol is a match (distance 1, no history).
        // BFINAL=1, BTYPE=01, then length code 257 (7 bits 0000001) and distance 0.
        let mut far = header();
        far.extend_from_slice(&[0x03, 0x02, 0, 0]);
        assert!(gunzip(&far).unwrap_err().to_string().contains("distance"));
        // A back-reference may not reach into the previous member.
        let mut cross = stored_member(b"abc");
        cross.extend_from_slice(&far);
        assert!(gunzip(&cross).unwrap_err().to_string().contains("distance"));
    }

    fn sample(len: usize, seed: u32) -> Vec<u8> {
        let words: [&[u8]; 8] = [b"layer ", b"tar ", b"usr/lib/", b"\x00\x00\x00\x00", b"wisp ", b"\n", b"0123456789", b"\xff\xfe"];
        let mut state = seed.wrapping_mul(2_654_435_761).wrapping_add(1);
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            if state % 5 == 0 {
                out.push((state >> 8) as u8); // incompressible noise
            } else {
                out.extend_from_slice(words[(state >> 3) as usize % words.len()]);
            }
        }
        out.truncate(len);
        out
    }

    /// Round-trips through the system `gzip` (present on Linux CI) at several
    /// levels and sizes, covering dynamic Huffman blocks and long matches.
    #[test]
    fn round_trips_system_gzip_output() {
        if Command::new("gzip").arg("--version").stdout(Stdio::null()).status().is_err() {
            eprintln!("gzip not installed; skipping round trip");
            return;
        }
        for (i, len) in [0_usize, 1, 300, 70_000, 1_500_000].into_iter().enumerate() {
            let data = sample(len, i as u32 + 1);
            for level in ["-1", "-6", "-9"] {
                let mut child = Command::new("gzip")
                    .args(["-c", "-n", level])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap();
                let mut stdin = child.stdin.take().unwrap();
                let input = data.clone();
                let writer = std::thread::spawn(move || {
                    use std::io::Write;
                    stdin.write_all(&input).unwrap();
                });
                let output = child.wait_with_output().unwrap();
                writer.join().unwrap();
                assert!(output.status.success());
                assert_eq!(gunzip(&output.stdout).unwrap(), data, "len {len} level {level}");
            }
        }
    }
}
