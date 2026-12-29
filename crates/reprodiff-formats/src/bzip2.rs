//! Pure-Rust bzip2 decoder.
//!
//! No pure-Rust bzip2 crate is available in the local registry, so this module
//! implements the bzip2 stream format directly: Huffman decoding, inverse
//! move-to-front, inverse Burrows-Wheeler transform, RLE decoding, legacy
//! randomised blocks, and block/stream CRC verification. Output is written
//! through a caller-supplied sink so decompression stays bounded.

use std::io::Write;

/// Failure while decoding a bzip2 stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BzError {
    /// The stream is malformed or corrupt.
    Corrupt(&'static str),
    /// The output sink refused more data (resource limit) or failed.
    Sink(std::io::ErrorKind, String),
}

impl std::fmt::Display for BzError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BzError::Corrupt(m) => write!(f, "corrupt bzip2 stream: {m}"),
            BzError::Sink(_, m) => write!(f, "bzip2 output stopped: {m}"),
        }
    }
}

const RNUMS: [u32; 512] = [
    619, 720, 127, 481, 931, 816, 813, 233, 566, 247, 985, 724, 205, 454, 863, 491, 741, 242, 949,
    214, 733, 859, 335, 708, 621, 574, 73, 654, 730, 472, 419, 436, 278, 496, 867, 210, 399, 680,
    480, 51, 878, 465, 811, 169, 869, 675, 611, 697, 867, 561, 862, 687, 507, 283, 482, 129, 807,
    591, 733, 623, 150, 238, 59, 379, 684, 877, 625, 169, 643, 105, 170, 607, 520, 932, 727, 476,
    693, 425, 174, 647, 73, 122, 335, 530, 442, 853, 695, 249, 445, 515, 909, 545, 703, 919, 874,
    474, 882, 500, 594, 612, 641, 801, 220, 162, 819, 984, 589, 513, 495, 799, 161, 604, 958, 533,
    221, 400, 386, 867, 600, 782, 382, 596, 414, 171, 516, 375, 682, 485, 911, 276, 98, 553, 163,
    354, 666, 933, 424, 341, 533, 870, 227, 730, 475, 186, 263, 647, 537, 686, 600, 224, 469, 68,
    770, 919, 190, 373, 294, 822, 808, 206, 184, 943, 795, 384, 383, 461, 404, 758, 839, 887, 715,
    67, 618, 276, 204, 918, 873, 777, 604, 560, 951, 160, 578, 722, 79, 804, 96, 409, 713, 940,
    652, 934, 970, 447, 318, 353, 859, 672, 112, 785, 645, 863, 803, 350, 139, 93, 354, 99, 820,
    908, 609, 772, 154, 274, 580, 184, 79, 626, 630, 742, 653, 282, 762, 623, 680, 81, 927, 626,
    789, 125, 411, 521, 938, 300, 821, 78, 343, 175, 128, 250, 170, 774, 972, 275, 999, 639, 495,
    78, 352, 126, 857, 956, 358, 619, 580, 124, 737, 594, 701, 612, 669, 112, 134, 694, 363, 992,
    809, 743, 168, 974, 944, 375, 748, 52, 600, 747, 642, 182, 862, 81, 344, 805, 988, 739, 511,
    655, 814, 334, 249, 515, 897, 955, 664, 981, 649, 113, 974, 459, 893, 228, 433, 837, 553, 268,
    926, 240, 102, 654, 459, 51, 686, 754, 806, 760, 493, 403, 415, 394, 687, 700, 946, 670, 656,
    610, 738, 392, 760, 799, 887, 653, 978, 321, 576, 617, 626, 502, 894, 679, 243, 440, 680, 879,
    194, 572, 640, 724, 926, 56, 204, 700, 707, 151, 457, 449, 797, 195, 791, 558, 945, 679, 297,
    59, 87, 824, 713, 663, 412, 693, 342, 606, 134, 108, 571, 364, 631, 212, 174, 643, 304, 329,
    343, 97, 430, 751, 497, 314, 983, 374, 822, 928, 140, 206, 73, 263, 980, 736, 876, 478, 430,
    305, 170, 514, 364, 692, 829, 82, 855, 953, 676, 246, 369, 970, 294, 750, 807, 827, 150, 790,
    288, 923, 804, 378, 215, 828, 592, 281, 565, 555, 710, 82, 896, 831, 547, 261, 524, 462, 293,
    465, 502, 56, 661, 821, 976, 991, 658, 869, 905, 758, 745, 193, 768, 550, 608, 933, 378, 286,
    215, 979, 792, 961, 61, 688, 793, 644, 986, 403, 106, 366, 905, 644, 372, 567, 466, 434, 645,
    210, 389, 550, 919, 135, 780, 773, 635, 389, 707, 100, 626, 958, 165, 504, 920, 176, 193, 713,
    857, 265, 203, 50, 668, 108, 645, 990, 626, 197, 510, 357, 358, 850, 858, 364, 936, 638,
];

struct Crc32 {
    table: [u32; 256],
}

impl Crc32 {
    fn new() -> Self {
        let mut table = [0u32; 256];
        for (i, slot) in table.iter_mut().enumerate() {
            let mut c = (i as u32) << 24;
            for _ in 0..8 {
                c = if c & 0x8000_0000 != 0 {
                    (c << 1) ^ 0x04c1_1db7
                } else {
                    c << 1
                };
            }
            *slot = c;
        }
        Crc32 { table }
    }

    fn update(&self, crc: &mut u32, byte: u8) {
        *crc = (*crc << 8) ^ self.table[(((*crc >> 24) as u8) ^ byte) as usize];
    }
}

struct BitReader<'a> {
    data: &'a [u8],
    bit: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        BitReader { data, bit: 0 }
    }

    fn read_bits(&mut self, n: u32) -> Result<u32, BzError> {
        let mut v = 0u32;
        for _ in 0..n {
            let byte = self
                .data
                .get(self.bit / 8)
                .ok_or(BzError::Corrupt("unexpected end of stream"))?;
            let b = (byte >> (7 - (self.bit % 8))) & 1;
            v = (v << 1) | u32::from(b);
            self.bit += 1;
        }
        Ok(v)
    }

    fn read_bit(&mut self) -> Result<u32, BzError> {
        self.read_bits(1)
    }

    fn align_to_byte(&mut self) {
        self.bit = self.bit.div_ceil(8) * 8;
    }

    fn bytes_consumed(&self) -> usize {
        self.bit.div_ceil(8)
    }
}

/// Header fields of the first bzip2 stream in a buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BzHeader {
    /// Block size level, 1-9 (hundreds of KiB).
    pub level: u8,
}

/// True if the buffer starts with a bzip2 stream header.
pub fn is_bzip2(data: &[u8]) -> bool {
    data.len() >= 4 && &data[..3] == b"BZh" && (b'1'..=b'9').contains(&data[3])
}

/// Reads the first stream header.
pub fn header(data: &[u8]) -> Option<BzHeader> {
    if is_bzip2(data) {
        Some(BzHeader {
            level: data[3] - b'0',
        })
    } else {
        None
    }
}

/// Summary of decoded streams.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BzInfo {
    /// Block size level of each stream.
    pub levels: Vec<u8>,
    /// Number of compressed blocks.
    pub blocks: u32,
    /// Whether any block used the legacy randomised flag.
    pub randomised: bool,
    /// Bytes after the last complete stream.
    pub trailing: usize,
}

struct Sink<'a, W: Write> {
    inner: &'a mut W,
    crc: &'a Crc32,
    block_crc: u32,
    // RLE state
    last: i32,
    run: u32,
}

impl<W: Write> Sink<'_, W> {
    fn emit(&mut self, byte: u8) -> Result<(), BzError> {
        self.crc.update(&mut self.block_crc, byte);
        self.inner
            .write_all(&[byte])
            .map_err(|e| BzError::Sink(e.kind(), e.to_string()))
    }

    /// Feeds one byte of the inverse-BWT output through the RLE stage.
    fn push_rle(&mut self, byte: u8) -> Result<(), BzError> {
        if self.run == 4 {
            // This byte is a repeat count of extra copies.
            for _ in 0..byte {
                self.emit(self.last as u8)?;
            }
            self.run = 0;
            self.last = -1;
            return Ok(());
        }
        if i32::from(byte) == self.last {
            self.run += 1;
        } else {
            self.last = i32::from(byte);
            self.run = 1;
        }
        self.emit(byte)
    }
}

/// Decompresses one or more concatenated bzip2 streams.
pub fn decompress<W: Write>(data: &[u8], out: &mut W) -> Result<BzInfo, BzError> {
    let crc = Crc32::new();
    let mut info = BzInfo::default();
    let mut pos = 0usize;
    while pos < data.len() {
        if data[pos..].iter().all(|&b| b == 0) && !info.levels.is_empty() {
            // Zero padding after the last stream.
            break;
        }
        let rest = &data[pos..];
        if !is_bzip2(rest) {
            if info.levels.is_empty() {
                return Err(BzError::Corrupt("missing bzip2 magic"));
            }
            info.trailing = rest.len();
            break;
        }
        let level = rest[3] - b'0';
        info.levels.push(level);
        let mut br = BitReader::new(&rest[4..]);
        decode_stream(&mut br, u32::from(level), &crc, out, &mut info)?;
        br.align_to_byte();
        pos += 4 + br.bytes_consumed();
    }
    if info.levels.is_empty() {
        return Err(BzError::Corrupt("empty bzip2 input"));
    }
    Ok(info)
}

fn decode_stream<W: Write>(
    br: &mut BitReader<'_>,
    level: u32,
    crc: &Crc32,
    out: &mut W,
    info: &mut BzInfo,
) -> Result<(), BzError> {
    let mut combined: u32 = 0;
    loop {
        let magic = (u64::from(br.read_bits(24)?) << 24) | u64::from(br.read_bits(24)?);
        if magic == 0x1772_4538_5090 {
            let stored = br.read_bits(32)?;
            if stored != combined {
                return Err(BzError::Corrupt("stream CRC mismatch"));
            }
            return Ok(());
        }
        if magic != 0x3141_5926_5359 {
            return Err(BzError::Corrupt("bad block magic"));
        }
        let block_crc = decode_block(br, level, crc, out)?;
        info.blocks += 1;
        combined = combined.rotate_left(1) ^ block_crc;
    }
}

fn decode_block<W: Write>(
    br: &mut BitReader<'_>,
    level: u32,
    crc: &Crc32,
    out: &mut W,
) -> Result<u32, BzError> {
    let stored_crc = br.read_bits(32)?;
    let randomised = br.read_bit()? == 1;
    let orig_ptr = br.read_bits(24)? as usize;

    // Symbol map.
    let in_use16 = br.read_bits(16)?;
    let mut seq_to_unseq = Vec::with_capacity(256);
    for i in 0..16 {
        if in_use16 & (1 << (15 - i)) != 0 {
            let bits = br.read_bits(16)?;
            for j in 0..16 {
                if bits & (1 << (15 - j)) != 0 {
                    seq_to_unseq.push((i * 16 + j) as u8);
                }
            }
        }
    }
    if seq_to_unseq.is_empty() {
        return Err(BzError::Corrupt("empty symbol map"));
    }
    let n_in_use = seq_to_unseq.len();
    let alpha_size = n_in_use + 2;
    let eob = alpha_size - 1;

    let n_groups = br.read_bits(3)? as usize;
    if !(2..=6).contains(&n_groups) {
        return Err(BzError::Corrupt("invalid number of Huffman groups"));
    }
    let n_selectors = br.read_bits(15)? as usize;
    if n_selectors == 0 {
        return Err(BzError::Corrupt("no selectors"));
    }
    let mut selectors = Vec::with_capacity(n_selectors);
    let mut mtf_groups: Vec<usize> = (0..n_groups).collect();
    for _ in 0..n_selectors {
        let mut j = 0usize;
        while br.read_bit()? == 1 {
            j += 1;
            if j >= n_groups {
                return Err(BzError::Corrupt("selector out of range"));
            }
        }
        let v = mtf_groups.remove(j);
        mtf_groups.insert(0, v);
        selectors.push(v);
    }

    // Huffman tables.
    let mut tables = Vec::with_capacity(n_groups);
    for _ in 0..n_groups {
        let mut curr = br.read_bits(5)? as i32;
        let mut lens = Vec::with_capacity(alpha_size);
        for _ in 0..alpha_size {
            loop {
                if !(1..=20).contains(&curr) {
                    return Err(BzError::Corrupt("invalid Huffman code length"));
                }
                if br.read_bit()? == 0 {
                    break;
                }
                if br.read_bit()? == 0 {
                    curr += 1;
                } else {
                    curr -= 1;
                }
            }
            lens.push(curr as u8);
        }
        tables.push(HuffTable::new(&lens)?);
    }

    // Decode symbols into the BWT block (with inverse MTF).
    let max_block = (level as usize) * 100_000;
    let mut block: Vec<u8> = Vec::new();
    let mut mtf: Vec<u8> = seq_to_unseq.clone();
    let mut group_pos = 0usize;
    let mut selector_idx = 0usize;
    let mut current = selectors[0];
    let mut end = false;
    loop {
        if group_pos == 0 {
            if selector_idx >= selectors.len() {
                return Err(BzError::Corrupt("ran out of selectors"));
            }
            current = selectors[selector_idx];
            selector_idx += 1;
            group_pos = 50;
        }
        group_pos -= 1;
        let sym = tables[current].decode(br)?;
        if sym == eob {
            break;
        }
        if sym <= 1 {
            // RUNA/RUNB sequence.
            let mut run: usize = 0;
            let mut shift = 0u32;
            let mut s = sym;
            loop {
                let add = if s == 0 { 1usize } else { 2usize };
                run = run
                    .checked_add(add << shift)
                    .ok_or(BzError::Corrupt("run length overflow"))?;
                shift += 1;
                if shift > 40 {
                    return Err(BzError::Corrupt("run length overflow"));
                }
                if block.len() + run > max_block {
                    return Err(BzError::Corrupt("block exceeds declared size"));
                }
                if group_pos == 0 {
                    if selector_idx >= selectors.len() {
                        return Err(BzError::Corrupt("ran out of selectors"));
                    }
                    current = selectors[selector_idx];
                    selector_idx += 1;
                    group_pos = 50;
                }
                group_pos -= 1;
                s = tables[current].decode(br)?;
                if s > 1 {
                    // Put back by handling s below.
                    let b = mtf[0];
                    block.resize(block.len() + run, b);
                    // Now process s as a normal symbol.
                    if s == eob {
                        end = true;
                        break;
                    }
                    let idx = s - 1;
                    if idx >= mtf.len() {
                        return Err(BzError::Corrupt("MTF index out of range"));
                    }
                    let v = mtf.remove(idx);
                    mtf.insert(0, v);
                    if block.len() >= max_block {
                        return Err(BzError::Corrupt("block exceeds declared size"));
                    }
                    block.push(v);
                    break;
                }
            }
            if end {
                break;
            }
            continue;
        }
        let idx = sym - 1;
        if idx >= mtf.len() {
            return Err(BzError::Corrupt("MTF index out of range"));
        }
        let v = mtf.remove(idx);
        mtf.insert(0, v);
        if block.len() >= max_block {
            return Err(BzError::Corrupt("block exceeds declared size"));
        }
        block.push(v);
    }

    let n = block.len();
    if n == 0 {
        return Err(BzError::Corrupt("empty block"));
    }
    if orig_ptr >= n {
        return Err(BzError::Corrupt("invalid BWT origin pointer"));
    }

    // Inverse BWT: build the LF mapping.
    let mut counts = [0usize; 256];
    for &b in &block {
        counts[b as usize] += 1;
    }
    let mut cftab = [0usize; 257];
    for i in 0..256 {
        cftab[i + 1] = cftab[i] + counts[i];
    }
    // next[i] = position in block of the successor of block position i.
    let mut next = vec![0u32; n];
    let mut cursor = cftab;
    for (i, &b) in block.iter().enumerate() {
        let p = cursor[b as usize];
        cursor[b as usize] += 1;
        next[p] = i as u32;
    }
    // The successor chain: starting from origPtr.
    let mut tpos = next[orig_ptr] as usize;

    let mut sink = Sink {
        inner: out,
        crc,
        block_crc: 0xffff_ffff,
        last: -1,
        run: 0,
    };
    let mut rand_to_go: u32 = 0;
    let mut rand_pos = 0usize;
    for _ in 0..n {
        let byte = block[tpos];
        tpos = next[tpos] as usize;
        let mut k = byte;
        if randomised {
            if rand_to_go == 0 {
                rand_to_go = RNUMS[rand_pos];
                rand_pos = (rand_pos + 1) % 512;
            }
            rand_to_go -= 1;
            if rand_to_go == 1 {
                k ^= 1;
            }
        }
        sink.push_rle(k)?;
    }
    let computed = !sink.block_crc;
    if computed != stored_crc {
        return Err(BzError::Corrupt("block CRC mismatch"));
    }
    Ok(stored_crc)
}

struct HuffTable {
    /// For each code length, the smallest code and the index of its first symbol.
    min_code: [i32; 24],
    max_code: [i32; 24],
    base: [i32; 24],
    symbols: Vec<u16>,
    max_len: usize,
}

impl HuffTable {
    fn new(lens: &[u8]) -> Result<Self, BzError> {
        let mut count = [0i32; 24];
        for &l in lens {
            if l == 0 || l > 20 {
                return Err(BzError::Corrupt("invalid Huffman code length"));
            }
            count[l as usize] += 1;
        }
        let mut symbols = Vec::with_capacity(lens.len());
        for l in 1..=20usize {
            for (s, &sl) in lens.iter().enumerate() {
                if sl as usize == l {
                    symbols.push(s as u16);
                }
            }
        }
        let mut min_code = [0i32; 24];
        let mut max_code = [-1i32; 24];
        let mut base = [0i32; 24];
        let mut code = 0i32;
        let mut index = 0i32;
        let mut max_len = 0usize;
        for l in 1..=20usize {
            min_code[l] = code;
            base[l] = index - code;
            index += count[l];
            if count[l] > 0 {
                max_code[l] = code + count[l] - 1;
                max_len = l;
            }
            code = (code + count[l]) << 1;
        }
        // Reject over-subscribed tables.
        if code > (1 << 21) {
            return Err(BzError::Corrupt("over-subscribed Huffman table"));
        }
        Ok(HuffTable {
            min_code,
            max_code,
            base,
            symbols,
            max_len,
        })
    }

    fn decode(&self, br: &mut BitReader<'_>) -> Result<usize, BzError> {
        let mut code = 0i32;
        for l in 1..=self.max_len {
            code = (code << 1) | br.read_bit()? as i32;
            if self.max_code[l] >= 0 && code >= self.min_code[l] && code <= self.max_code[l] {
                let idx = (self.base[l] + code) as usize;
                return self
                    .symbols
                    .get(idx)
                    .map(|&s| s as usize)
                    .ok_or(BzError::Corrupt("bad Huffman code"));
            }
        }
        Err(BzError::Corrupt("bad Huffman code"))
    }
}
