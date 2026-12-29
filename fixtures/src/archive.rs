//! Minimal, deterministic archive writers and readers used to build fixtures.
//!
//! Everything here is pure Rust and uses only the standard library plus
//! flate2 (pure-Rust miniz_oxide backend) for gzip/deflate. Writers never
//! touch the filesystem, so adversarial entry names such as
//! `../../etc/passwd` are only stored as bytes inside an archive.

use std::io::{Read, Write};

/// CRC-32 (ISO 3309 / ITU-T V.42), as used by gzip and zip.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

// ---------------------------------------------------------------- gzip ----

/// Fixed gzip header mtime used unless a fixture says otherwise.
pub const GZIP_MTIME: u32 = 1_700_000_000;

/// gzip OS byte for Unix.
pub const GZIP_OS_UNIX: u8 = 3;

/// Compresses `data` as a gzip stream with an explicit header mtime, OS byte,
/// and compression level, and no stored file name.
pub fn gzip(data: &[u8], level: u32, mtime: u32, os: u8) -> Vec<u8> {
    let mut enc = flate2::GzBuilder::new()
        .mtime(mtime)
        .operating_system(os)
        .write(Vec::new(), flate2::Compression::new(level));
    enc.write_all(data).expect("write to Vec cannot fail");
    enc.finish().expect("finish to Vec cannot fail")
}

/// Decompresses a gzip stream. Returns None if it is not valid gzip.
pub fn gunzip(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(data)
        .read_to_end(&mut out)
        .ok()?;
    Some(out)
}

/// Parsed fixed part of a gzip header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GzipHeader {
    pub mtime: u32,
    pub xfl: u8,
    pub os: u8,
}

/// Reads the fixed gzip header fields.
pub fn gzip_header(data: &[u8]) -> Option<GzipHeader> {
    if data.len() < 10 || data[0] != 0x1f || data[1] != 0x8b || data[2] != 8 {
        return None;
    }
    Some(GzipHeader {
        mtime: u32::from_le_bytes([data[4], data[5], data[6], data[7]]),
        xfl: data[8],
        os: data[9],
    })
}

// ----------------------------------------------------------------- tar ----

/// One tar member.
#[derive(Clone, Debug)]
pub struct TarEntry {
    pub name: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: u64,
    pub uname: String,
    pub gname: String,
    /// ustar typeflag: b'0' file, b'2' symlink, b'5' directory.
    pub typeflag: u8,
    pub linkname: String,
    pub data: Vec<u8>,
}

impl TarEntry {
    /// A regular file with normalized ownership.
    pub fn file(name: &str, data: &[u8]) -> Self {
        TarEntry {
            name: name.to_string(),
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: 1_700_000_000,
            uname: "root".to_string(),
            gname: "root".to_string(),
            typeflag: b'0',
            linkname: String::new(),
            data: data.to_vec(),
        }
    }

    /// A symbolic link.
    pub fn symlink(name: &str, target: &str) -> Self {
        TarEntry {
            typeflag: b'2',
            mode: 0o777,
            linkname: target.to_string(),
            ..TarEntry::file(name, b"")
        }
    }
}

fn put_octal(field: &mut [u8], value: u64) {
    let digits = field.len() - 1;
    let s = format!("{value:0digits$o}");
    assert!(s.len() == digits, "octal value {value} does not fit");
    field[..digits].copy_from_slice(s.as_bytes());
    field[digits] = 0;
}

fn put_str(field: &mut [u8], s: &str) {
    let b = s.as_bytes();
    assert!(b.len() <= field.len(), "{s:?} too long for tar field");
    field[..b.len()].copy_from_slice(b);
}

/// Writes a ustar archive.
pub fn tar(entries: &[TarEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for e in entries {
        let mut h = [0u8; 512];
        put_str(&mut h[0..100], &e.name);
        put_octal(&mut h[100..108], u64::from(e.mode));
        put_octal(&mut h[108..116], u64::from(e.uid));
        put_octal(&mut h[116..124], u64::from(e.gid));
        put_octal(&mut h[124..136], e.data.len() as u64);
        put_octal(&mut h[136..148], e.mtime);
        h[148..156].copy_from_slice(b"        ");
        h[156] = e.typeflag;
        put_str(&mut h[157..257], &e.linkname);
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        put_str(&mut h[265..297], &e.uname);
        put_str(&mut h[297..329], &e.gname);
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        let chk = format!("{sum:06o}\0 ");
        h[148..156].copy_from_slice(chk.as_bytes());
        out.extend_from_slice(&h);
        out.extend_from_slice(&e.data);
        let pad = (512 - e.data.len() % 512) % 512;
        out.extend(std::iter::repeat_n(0u8, pad));
    }
    out.extend(std::iter::repeat_n(0u8, 1024));
    out
}

/// A tar member as read back by [`read_tar`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TarInfo {
    pub name: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: u64,
    pub typeflag: u8,
    pub linkname: String,
    pub uname: String,
    pub gname: String,
    pub size: u64,
    pub checksum_ok: bool,
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

fn parse_octal(b: &[u8]) -> Option<u64> {
    let s = cstr(b);
    let s = s.trim();
    if s.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(s, 8).ok()
}

/// Reads tar members. Returns None if the archive is truncated or malformed.
/// Never follows links or touches the filesystem.
pub fn read_tar(data: &[u8]) -> Option<Vec<TarInfo>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        if pos == data.len() {
            // Missing end-of-archive blocks: truncated.
            return None;
        }
        let h = data.get(pos..pos + 512)?;
        if h.iter().all(|&b| b == 0) {
            return Some(out);
        }
        let stored = parse_octal(&h[148..156])?;
        let unsigned: u32 = h
            .iter()
            .enumerate()
            .map(|(i, &b)| {
                if (148..156).contains(&i) {
                    32
                } else {
                    u32::from(b)
                }
            })
            .sum();
        let size = parse_octal(&h[124..136])?;
        out.push(TarInfo {
            name: cstr(&h[0..100]),
            mode: parse_octal(&h[100..108])? as u32,
            uid: parse_octal(&h[108..116])? as u32,
            gid: parse_octal(&h[116..124])? as u32,
            size,
            mtime: parse_octal(&h[136..148])?,
            checksum_ok: stored == u64::from(unsigned),
            typeflag: h[156],
            linkname: cstr(&h[157..257]),
            uname: cstr(&h[265..297]),
            gname: cstr(&h[297..329]),
        });
        let blocks = usize::try_from(size.div_ceil(512)).ok()?;
        pos = pos
            .checked_add(512)?
            .checked_add(blocks.checked_mul(512)?)?;
        if pos > data.len() {
            return None;
        }
    }
}

// ----------------------------------------------------------------- zip ----

/// How a zip member is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZipMethod {
    Stored,
    Deflate,
}

/// One zip member.
#[derive(Clone, Debug)]
pub struct ZipEntry {
    pub name: String,
    pub data: Vec<u8>,
    pub method: ZipMethod,
    /// Unix mode stored in the external attributes (with file type bits).
    pub unix_mode: u32,
}

impl ZipEntry {
    pub fn file(name: &str, data: &[u8]) -> Self {
        ZipEntry {
            name: name.to_string(),
            data: data.to_vec(),
            method: ZipMethod::Deflate,
            unix_mode: 0o100644,
        }
    }

    pub fn symlink(name: &str, target: &str) -> Self {
        ZipEntry {
            name: name.to_string(),
            data: target.as_bytes().to_vec(),
            method: ZipMethod::Stored,
            unix_mode: 0o120777,
        }
    }
}

/// Raw deflate compression at `level`.
pub fn deflate(data: &[u8], level: u32) -> Vec<u8> {
    let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::new(level));
    enc.write_all(data).expect("write to Vec cannot fail");
    enc.finish().expect("finish to Vec cannot fail")
}

// 2024-01-01 00:00:00 in DOS format.
const DOS_DATE: u16 = ((2024 - 1980) << 9) | (1 << 5) | 1;
const DOS_TIME: u16 = 0;

fn le16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn le32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// A zip member whose compressed bytes and sizes are supplied directly.
/// Used for the zip bomb so the expanded payload is never materialized.
pub struct RawZipEntry {
    pub name: String,
    pub method: u16,
    pub crc: u32,
    pub compressed: Vec<u8>,
    pub uncompressed_size: u32,
    pub unix_mode: u32,
}

/// Writes a zip archive from raw members, in the given order.
pub fn zip_raw(entries: &[RawZipEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for e in entries {
        let offset = out.len() as u32;
        let name = e.name.as_bytes();
        let csize = e.compressed.len() as u32;
        le32(&mut out, 0x0403_4b50);
        le16(&mut out, 20);
        le16(&mut out, 0);
        le16(&mut out, e.method);
        le16(&mut out, DOS_TIME);
        le16(&mut out, DOS_DATE);
        le32(&mut out, e.crc);
        le32(&mut out, csize);
        le32(&mut out, e.uncompressed_size);
        le16(&mut out, name.len() as u16);
        le16(&mut out, 0);
        out.extend_from_slice(name);
        out.extend_from_slice(&e.compressed);

        le32(&mut central, 0x0201_4b50);
        le16(&mut central, (3 << 8) | 20); // made by Unix
        le16(&mut central, 20);
        le16(&mut central, 0);
        le16(&mut central, e.method);
        le16(&mut central, DOS_TIME);
        le16(&mut central, DOS_DATE);
        le32(&mut central, e.crc);
        le32(&mut central, csize);
        le32(&mut central, e.uncompressed_size);
        le16(&mut central, name.len() as u16);
        le16(&mut central, 0);
        le16(&mut central, 0);
        le16(&mut central, 0);
        le16(&mut central, 0);
        le32(&mut central, e.unix_mode << 16);
        le32(&mut central, offset);
        central.extend_from_slice(name);
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    le32(&mut out, 0x0605_4b50);
    le16(&mut out, 0);
    le16(&mut out, 0);
    le16(&mut out, entries.len() as u16);
    le16(&mut out, entries.len() as u16);
    le32(&mut out, cd_size);
    le32(&mut out, cd_offset);
    le16(&mut out, 0);
    out
}

/// Writes a zip archive, compressing deflated members at `level`.
pub fn zip(entries: &[ZipEntry], level: u32) -> Vec<u8> {
    let raw: Vec<RawZipEntry> = entries
        .iter()
        .map(|e| {
            let (method, compressed) = match e.method {
                ZipMethod::Stored => (0, e.data.clone()),
                ZipMethod::Deflate => (8, deflate(&e.data, level)),
            };
            RawZipEntry {
                name: e.name.clone(),
                method,
                crc: crc32(&e.data),
                compressed,
                uncompressed_size: e.data.len() as u32,
                unix_mode: e.unix_mode,
            }
        })
        .collect();
    zip_raw(&raw)
}

/// A zip member as read from the central directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZipInfo {
    pub name: String,
    pub method: u16,
    pub crc: u32,
    pub compressed_size: u32,
    pub uncompressed_size: u32,
    pub external_attrs: u32,
    pub local_offset: u32,
}

fn rd16(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(at..at + 2)?.try_into().ok()?))
}
fn rd32(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?))
}

/// Reads zip members from the central directory, in stored order.
/// Returns None if the end-of-central-directory record is missing or the
/// directory is malformed.
pub fn read_zip(data: &[u8]) -> Option<Vec<ZipInfo>> {
    if data.len() < 22 {
        return None;
    }
    let start = data.len().saturating_sub(22 + 0xffff);
    let eocd = (start..=data.len() - 22)
        .rev()
        .find(|&i| rd32(data, i) == Some(0x0605_4b50))?;
    let count = rd16(data, eocd + 10)? as usize;
    let cd_size = rd32(data, eocd + 12)? as usize;
    let cd_offset = rd32(data, eocd + 16)? as usize;
    let cd = data.get(cd_offset..cd_offset.checked_add(cd_size)?)?;
    let mut out = Vec::new();
    let mut p = 0usize;
    for _ in 0..count {
        if rd32(cd, p)? != 0x0201_4b50 {
            return None;
        }
        let method = rd16(cd, p + 10)?;
        let crc = rd32(cd, p + 16)?;
        let compressed_size = rd32(cd, p + 20)?;
        let uncompressed_size = rd32(cd, p + 24)?;
        let nlen = rd16(cd, p + 28)? as usize;
        let xlen = rd16(cd, p + 30)? as usize;
        let clen = rd16(cd, p + 32)? as usize;
        let external_attrs = rd32(cd, p + 38)?;
        let local_offset = rd32(cd, p + 42)?;
        let name = cd.get(p + 46..p + 46 + nlen)?;
        out.push(ZipInfo {
            name: String::from_utf8_lossy(name).into_owned(),
            method,
            crc,
            compressed_size,
            uncompressed_size,
            external_attrs,
            local_offset,
        });
        p = p.checked_add(46 + nlen + xlen + clen)?;
    }
    Some(out)
}

/// Returns the compressed payload bytes of a member, located through its
/// local header.
pub fn zip_member_compressed<'a>(data: &'a [u8], info: &ZipInfo) -> Option<&'a [u8]> {
    let off = info.local_offset as usize;
    if rd32(data, off)? != 0x0403_4b50 {
        return None;
    }
    let nlen = rd16(data, off + 26)? as usize;
    let xlen = rd16(data, off + 28)? as usize;
    let start = off.checked_add(30 + nlen + xlen)?;
    data.get(start..start.checked_add(info.compressed_size as usize)?)
}

// ------------------------------------------------------- deflate zeros ----

struct BitWriter {
    out: Vec<u8>,
    acc: u32,
    nbits: u32,
}

impl BitWriter {
    /// Writes `n` bits of `v`, least significant bit first (deflate order
    /// for headers and extra bits).
    fn bits(&mut self, v: u32, n: u32) {
        self.acc |= (v & ((1 << n) - 1)) << self.nbits;
        self.nbits += n;
        while self.nbits >= 8 {
            self.out.push((self.acc & 0xff) as u8);
            self.acc >>= 8;
            self.nbits -= 8;
        }
    }

    /// Writes a Huffman code, which deflate packs most significant bit first.
    fn huff(&mut self, code: u32, n: u32) {
        for i in (0..n).rev() {
            self.bits((code >> i) & 1, 1);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.nbits > 0 {
            self.out.push((self.acc & 0xff) as u8);
        }
        self.out
    }
}

/// Raw deflate stream of exactly `len` zero bytes. Deterministic and tiny.
///
/// Streams longer than 258 bytes use a dynamic Huffman block whose codes are
/// chosen for zero runs: length-258 code 285 and distance code 0 (distance 1)
/// each use 1 bit, and literal 0 and end-of-block use 2 bits. Each 258-byte
/// match costs 2 bits, a ratio of about 1032:1, above the default
/// `max_compression_ratio` of 1000. Shorter streams use fixed Huffman codes.
pub fn deflate_zeros(len: u64) -> Vec<u8> {
    if len <= 258 {
        return deflate_zeros_fixed(len);
    }
    let mut w = BitWriter {
        out: Vec::new(),
        acc: 0,
        nbits: 0,
    };
    w.bits(1, 1); // BFINAL
    w.bits(0b10, 2); // dynamic Huffman
    let hlit = 29u32; // literal/length codes 0..=285
    w.bits(hlit, 5);
    w.bits(1, 5); // HDIST: two distance codes
    let order = [
        16usize, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    // Code-length code lengths: symbol 0 -> 1 bit, symbols 1 and 2 -> 2 bits.
    let mut cl = [0u32; 19];
    cl[0] = 1;
    cl[1] = 2;
    cl[2] = 2;
    // Transmits order positions 0..=17, which includes symbols 0, 1, and 2.
    let hclen = 18u32;
    w.bits(hclen - 4, 4);
    for &sym in &order[..hclen as usize] {
        w.bits(cl[sym], 3);
    }
    // Code-length codes: 0 -> 0, 1 -> 10, 2 -> 11.
    let cl_code = |w: &mut BitWriter, v: u32| match v {
        0 => w.huff(0b0, 1),
        1 => w.huff(0b10, 2),
        2 => w.huff(0b11, 2),
        _ => unreachable!(),
    };
    // Literal/length code lengths: 0 -> 2, 256 -> 2, 285 -> 1, others 0.
    let n = (hlit + 257) as usize;
    let mut ll = vec![0u32; n];
    ll[0] = 2; // literal 0
    ll[256] = 2;
    ll[285] = 1;
    for v in ll {
        cl_code(&mut w, v);
    }
    // Distance code lengths: two codes of length 1, so the distance tree is
    // complete (a single 1-bit distance code is rejected by some inflaters).
    cl_code(&mut w, 1);
    cl_code(&mut w, 1);

    // Literal/length codes: 285 -> 0, 0 -> 10, 256 -> 11.
    w.huff(0b10, 2); // literal 0
    let mut remaining = len - 1;
    while remaining >= 258 {
        w.huff(0b0, 1); // length 258
        w.bits(0, 1); // distance code 0 = distance 1
        remaining -= 258;
    }
    // Tail of fewer than 258 bytes: literal zeros, 2 bits each.
    for _ in 0..remaining {
        w.huff(0b10, 2);
    }
    w.huff(0b11, 2); // end of block
    w.finish()
}

fn deflate_zeros_fixed(len: u64) -> Vec<u8> {
    let mut w = BitWriter {
        out: Vec::new(),
        acc: 0,
        nbits: 0,
    };
    w.bits(1, 1); // BFINAL
    w.bits(0b01, 2); // fixed Huffman
    if len == 0 {
        w.huff(0b000_0000, 7); // end of block
        return w.finish();
    }
    w.huff(0x30, 8); // literal 0
    let mut remaining = len - 1;
    while remaining >= 3 {
        let chunk = remaining.min(258);
        if chunk == 258 {
            w.huff(0xc5, 8); // length code 285 = 258
        } else if chunk <= 10 {
            // Codes 257..264 are 7 bits, 0000001..0001000, for lengths 3..10.
            w.huff(chunk as u32 - 2, 7);
        } else {
            // Lengths 11..257 use longer codes; emit length 10 and repeat.
            w.huff(10 - 2, 7); // length 10
            w.huff(0, 5); // distance 1
            remaining -= 10;
            continue;
        }
        w.huff(0, 5); // distance code 0 = distance 1
        remaining -= chunk;
    }
    for _ in 0..remaining {
        w.huff(0x30, 8);
    }
    w.huff(0b000_0000, 7);
    w.finish()
}

fn crc32_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

fn gf2_times(mat: &[u32; 32], mut vec: u32) -> u32 {
    let mut sum = 0u32;
    let mut i = 0;
    while vec != 0 {
        if vec & 1 != 0 {
            sum ^= mat[i];
        }
        vec >>= 1;
        i += 1;
    }
    sum
}

fn gf2_square(mat: &[u32; 32]) -> [u32; 32] {
    let mut out = [0u32; 32];
    for n in 0..32 {
        out[n] = gf2_times(mat, mat[n]);
    }
    out
}

/// CRC-32 of `len` zero bytes.
///
/// Feeding a zero byte is a linear transform of the CRC register, so the
/// result is computed by exponentiation by squaring in O(log len) matrix
/// multiplications instead of walking every byte.
pub fn crc32_zeros(len: u64) -> u32 {
    if len == 0 {
        return 0;
    }
    // Operator for one zero byte: crc -> table[crc & 0xff] ^ (crc >> 8).
    let table = crc32_table();
    let mut op = [0u32; 32];
    // Row for bit 0..7 comes from the table; higher bits shift down.
    for (i, slot) in op.iter_mut().enumerate() {
        *slot = if i < 8 { table[1 << i] } else { 1 << (i - 8) };
    }
    // Start from the CRC register after the initial 0xffffffff ... apply len times.
    let mut state = 0xffff_ffffu32;
    let mut n = len;
    let mut cur = op;
    loop {
        if n & 1 != 0 {
            state = gf2_times(&cur, state);
        }
        n >>= 1;
        if n == 0 {
            break;
        }
        cur = gf2_square(&cur);
    }
    !state
}

// ------------------------------------------------------------------ ar ----

/// One ar member.
#[derive(Clone, Debug)]
pub struct ArEntry {
    pub name: String,
    pub data: Vec<u8>,
}

fn put_ascii(field: &mut [u8], s: &str) {
    field.fill(b' ');
    field[..s.len()].copy_from_slice(s.as_bytes());
}

/// Writes a common-format ar archive with fixed metadata.
pub fn ar(entries: &[ArEntry]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    for e in entries {
        let mut h = [0u8; 60];
        let name = format!("{}/", e.name);
        assert!(name.len() <= 16);
        put_ascii(&mut h[0..16], &name);
        put_ascii(&mut h[16..28], "0");
        put_ascii(&mut h[28..34], "0");
        put_ascii(&mut h[34..40], "0");
        put_ascii(&mut h[40..48], "100644");
        put_ascii(&mut h[48..58], &e.data.len().to_string());
        h[58..60].copy_from_slice(b"`\n");
        out.extend_from_slice(&h);
        out.extend_from_slice(&e.data);
        if e.data.len() % 2 == 1 {
            out.push(b'\n');
        }
    }
    out
}

/// Reads ar member names and data.
pub fn read_ar(data: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    let mut pos = 8usize;
    if data.get(..8)? != b"!<arch>\n" {
        return None;
    }
    let mut out = Vec::new();
    while pos < data.len() {
        let h = data.get(pos..pos + 60)?;
        if &h[58..60] != b"`\n" {
            return None;
        }
        let name = cstr_space(&h[0..16]);
        let size: usize = cstr_space(&h[48..58]).parse().ok()?;
        let body = data.get(pos + 60..pos + 60 + size)?;
        out.push((name.trim_end_matches('/').to_string(), body.to_vec()));
        pos += 60 + size + (size % 2);
    }
    Some(out)
}

fn cstr_space(b: &[u8]) -> String {
    String::from_utf8_lossy(b).trim_end().to_string()
}

/// Builds a synthetic Debian binary package.
pub fn deb(control_tar_gz: Vec<u8>, data_tar_gz: Vec<u8>) -> Vec<u8> {
    ar(&[
        ArEntry {
            name: "debian-binary".into(),
            data: b"2.0\n".to_vec(),
        },
        ArEntry {
            name: "control.tar.gz".into(),
            data: control_tar_gz,
        },
        ArEntry {
            name: "data.tar.gz".into(),
            data: data_tar_gz,
        },
    ])
}
