//! Phase 0 dependency spike for reprodiff.
//! Exercises each candidate pure-Rust (or vendored-C) crate on deterministic
//! synthetic inputs and prints measured timings. Not production code.
use std::io::{Cursor, Read, Write};
use std::time::Instant;

const MIB: usize = 1024 * 1024;

/// Deterministic pseudo-random bytes (xorshift64*), mixed with runs of
/// repeated bytes so the data is partially compressible, like real artifacts.
fn synth(len: usize, seed: u64) -> Vec<u8> {
    let mut s = seed | 1;
    let mut out = Vec::with_capacity(len + 64);
    while out.len() < len {
        s ^= s >> 12;
        s ^= s << 25;
        s ^= s >> 27;
        let r = s.wrapping_mul(0x2545_F491_4F6C_DD1D);
        if r % 4 == 0 {
            let run = 16 + (r >> 8) as usize % 240;
            out.extend(std::iter::repeat_n((r >> 16) as u8, run));
        } else {
            out.extend_from_slice(&r.to_le_bytes());
        }
    }
    out.truncate(len);
    out
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn time_median<F: FnMut()>(reps: usize, mut f: F) -> f64 {
    let mut ts = Vec::new();
    for _ in 0..reps {
        let t = Instant::now();
        f();
        ts.push(t.elapsed().as_secs_f64());
    }
    median(ts)
}

fn row(name: &str, bytes: usize, secs: f64, reps: usize) {
    let mibs = bytes as f64 / MIB as f64 / secs;
    println!(
        "{:<44} {:>10.2} MiB  {:>10.3} ms  {:>10.1} MiB/s  (median of {})",
        name,
        bytes as f64 / MIB as f64,
        secs * 1e3,
        mibs,
        reps
    );
}

fn peak_rss_kib() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    s.lines()
        .find(|l| l.starts_with("VmHWM:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
}

fn build_tar(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for (i, (name, data)) in files.iter().enumerate() {
        let mut h = tar::Header::new_ustar();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_mtime(1_700_000_000 + i as u64);
        h.set_uid(1000);
        h.set_gid(1000);
        h.set_cksum();
        b.append_data(&mut h, name, data.as_slice()).unwrap();
    }
    b.into_inner().unwrap()
}

fn build_zip(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .last_modified_time(zip::DateTime::default());
    for (name, data) in files {
        w.start_file(name, opts).unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap().into_inner()
}

fn build_ar(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut b = ar::Builder::new(Vec::new());
    for (name, data) in files {
        let h = ar::Header::new(name.as_bytes().to_vec(), data.len() as u64);
        b.append(&h, data.as_slice()).unwrap();
    }
    b.into_inner().unwrap()
}

fn main() {
    let reps = 5;
    println!("reprodiff Phase 0 dependency spike");
    println!("reps = {} (median reported)", reps);

    // ---- blake3 ----
    let big = synth(64 * MIB, 42);
    let mut digest = blake3::Hash::from([0u8; 32]);
    let t = time_median(reps, || digest = blake3::hash(&big));
    row("blake3 hash 64 MiB (single thread)", big.len(), t, reps);
    println!("  digest[..8] = {}", &digest.to_hex()[..16]);

    // ---- rayon parallel hashing of many small blobs ----
    let blobs: Vec<Vec<u8>> = (0..4096).map(|i| synth(16 * 1024, i + 1)).collect();
    let total: usize = blobs.iter().map(|b| b.len()).sum();
    let t = time_median(reps, || {
        let _: Vec<_> = blobs.iter().map(|b| blake3::hash(b)).collect();
    });
    row("blake3 4096 x 16 KiB sequential", total, t, reps);
    let t = time_median(reps, || {
        use rayon::prelude::*;
        let _: Vec<_> = blobs.par_iter().map(|b| blake3::hash(b)).collect();
    });
    row(
        &format!(
            "blake3 4096 x 16 KiB rayon ({} threads)",
            rayon::current_num_threads()
        ),
        total,
        t,
        reps,
    );

    // ---- flate2 gzip ----
    let data = synth(32 * MIB, 7);
    let mut gz = Vec::new();
    let t = time_median(reps, || {
        gz.clear();
        let mut e = flate2::write::GzEncoder::new(&mut gz, flate2::Compression::default());
        e.write_all(&data).unwrap();
        e.finish().unwrap();
    });
    row(
        "flate2 gzip compress 32 MiB (level default)",
        data.len(),
        t,
        reps,
    );
    println!("  compressed size = {} bytes", gz.len());
    let mut out = Vec::new();
    let t = time_median(reps, || {
        out.clear();
        flate2::read::GzDecoder::new(gz.as_slice())
            .read_to_end(&mut out)
            .unwrap();
    });
    row("flate2 gzip decompress -> 32 MiB", data.len(), t, reps);
    assert_eq!(out, data);
    let hdr = flate2::GzBuilder::new()
        .mtime(1_700_000_000)
        .filename("artifact.bin")
        .write(Vec::new(), flate2::Compression::fast());
    let mut hdr = hdr;
    hdr.write_all(b"hello").unwrap();
    let hdr = hdr.finish().unwrap();
    let d = flate2::read::GzDecoder::new(hdr.as_slice());
    let h = d.header().unwrap();
    println!(
        "  gzip header readable: mtime={} filename={:?}",
        h.mtime(),
        h.filename()
            .map(|f| String::from_utf8_lossy(f).into_owned())
    );

    // ---- zstd (C libzstd via zstd-sys) ----
    let mut zs = Vec::new();
    let t = time_median(reps, || zs = zstd::encode_all(data.as_slice(), 3).unwrap());
    row("zstd compress 32 MiB (level 3)", data.len(), t, reps);
    println!("  compressed size = {} bytes", zs.len());
    let t = time_median(reps, || {
        out = zstd::decode_all(zs.as_slice()).unwrap();
    });
    row("zstd decompress -> 32 MiB", data.len(), t, reps);
    assert_eq!(out, data);

    // ---- xz2 (liblzma) vs lzma-rs, smaller input because xz is slow ----
    let small = &data[..8 * MIB];
    let mut xz = Vec::new();
    let t = time_median(3, || {
        xz.clear();
        let mut e = xz2::write::XzEncoder::new(&mut xz, 6);
        e.write_all(small).unwrap();
        e.finish().unwrap();
    });
    row("xz2 (liblzma) compress 8 MiB (preset 6)", small.len(), t, 3);
    println!("  compressed size = {} bytes", xz.len());
    let t = time_median(3, || {
        out.clear();
        xz2::read::XzDecoder::new(xz.as_slice())
            .read_to_end(&mut out)
            .unwrap();
    });
    row("xz2 (liblzma) decompress -> 8 MiB", small.len(), t, 3);
    assert_eq!(out, small);
    let t = time_median(3, || {
        out.clear();
        lzma_rs::xz_decompress(&mut Cursor::new(xz.as_slice()), &mut out).unwrap();
    });
    row(
        "lzma-rs (pure Rust) decompress same xz -> 8 MiB",
        small.len(),
        t,
        3,
    );
    assert_eq!(out, small);

    // ---- tar ----
    let files: Vec<(String, Vec<u8>)> = (0..1000)
        .map(|i| {
            (
                format!("pkg/dir{:02}/file{:04}.bin", i % 20, i),
                synth(32 * 1024, i + 100),
            )
        })
        .collect();
    let tar_bytes = build_tar(&files);
    let payload: usize = files.iter().map(|f| f.1.len()).sum();
    let mut entries = 0;
    let mut first_mtime = 0;
    let t = time_median(reps, || {
        entries = 0;
        let mut a = tar::Archive::new(tar_bytes.as_slice());
        for e in a.entries().unwrap() {
            let mut e = e.unwrap();
            if entries == 0 {
                first_mtime = e.header().mtime().unwrap();
            }
            let mut buf = Vec::new();
            e.read_to_end(&mut buf).unwrap();
            entries += 1;
        }
    });
    row("tar read 1000 entries x 32 KiB", payload, t, reps);
    println!(
        "  entries={} first mtime={} archive bytes={}",
        entries,
        first_mtime,
        tar_bytes.len()
    );

    // ---- nested tar.gz ----
    let mut tgz = Vec::new();
    {
        let mut e = flate2::write::GzEncoder::new(&mut tgz, flate2::Compression::default());
        e.write_all(&tar_bytes).unwrap();
        e.finish().unwrap();
    }
    let t = time_median(reps, || {
        let mut raw = Vec::new();
        flate2::read::GzDecoder::new(tgz.as_slice())
            .read_to_end(&mut raw)
            .unwrap();
        let mut a = tar::Archive::new(raw.as_slice());
        for e in a.entries().unwrap() {
            let mut e = e.unwrap();
            std::io::copy(&mut e, &mut std::io::sink()).unwrap();
        }
    });
    row("tar.gz gunzip + tar read (1000 entries)", payload, t, reps);

    // ---- zip ----
    let zip_bytes = build_zip(&files);
    let t = time_median(reps, || {
        let mut z = zip::ZipArchive::new(Cursor::new(zip_bytes.as_slice())).unwrap();
        entries = z.len();
        for i in 0..z.len() {
            let mut f = z.by_index(i).unwrap();
            std::io::copy(&mut f, &mut std::io::sink()).unwrap();
        }
    });
    row("zip read+inflate 1000 entries x 32 KiB", payload, t, reps);
    println!("  entries={} archive bytes={}", entries, zip_bytes.len());

    // ---- ar ----
    let ar_bytes = build_ar(&files);
    let mut checksum = 0u64;
    let t = time_median(reps, || {
        let mut a = ar::Archive::new(ar_bytes.as_slice());
        entries = 0;
        while let Some(e) = a.next_entry() {
            let mut e = e.unwrap();
            let mut buf = Vec::new();
            e.read_to_end(&mut buf).unwrap();
            checksum = checksum
                .wrapping_add(buf.len() as u64)
                .wrapping_add(buf.first().copied().unwrap_or(0) as u64);
            entries += 1;
        }
    });
    row("ar read 1000 entries x 32 KiB", payload, t, reps);
    println!("  entries={} payload checksum={}", entries, checksum);
    let mut raw_sum = 0u64;
    let t = time_median(reps, || {
        raw_sum = ar_bytes.iter().fold(0u64, |a, b| a.wrapping_add(*b as u64));
    });
    row(
        "baseline: byte sum over the same ar bytes",
        ar_bytes.len(),
        t,
        reps,
    );
    println!("  raw_sum={}", raw_sum);

    // ---- object: parse this benchmark's own ELF ----
    let exe = std::env::current_exe().unwrap();
    let elf = std::fs::read(&exe).unwrap();
    let mut sections = 0;
    let mut symbols = 0;
    let t = time_median(100, || {
        use object::Object;
        let f = object::File::parse(elf.as_slice()).unwrap();
        sections = f.sections().count();
        symbols = f.symbols().count();
        std::hint::black_box(f.architecture());
    });
    println!(
        "{:<44} {:>10.2} MiB  {:>10.3} ms  (median of 100) sections={} symbols={} format={:?}",
        "object parse own ELF",
        elf.len() as f64 / MIB as f64,
        t * 1e3,
        sections,
        symbols,
        object::File::parse(elf.as_slice()).unwrap().format()
    );

    // ---- wasmparser ----
    // Minimal module with a custom "name" section is not needed; build a module
    // with one exported function via raw bytes.
    let wasm: Vec<u8> = {
        let mut m = b"\0asm\x01\0\0\0".to_vec();
        // type section: () -> ()
        m.extend_from_slice(&[1, 4, 1, 0x60, 0, 0]);
        // function section: one function of type 0
        m.extend_from_slice(&[3, 2, 1, 0]);
        // export section: "run"
        m.extend_from_slice(&[7, 7, 1, 3, b'r', b'u', b'n', 0, 0]);
        // code section: empty body
        m.extend_from_slice(&[10, 4, 1, 2, 0, 0x0b]);
        // custom section "producer"
        let name = b"producer";
        m.push(0);
        m.push((1 + name.len() + 1) as u8);
        m.push(name.len() as u8);
        m.extend_from_slice(name);
        m.push(0);
        m
    };
    let mut kinds = Vec::new();
    let t = time_median(1000, || {
        kinds.clear();
        for p in wasmparser::Parser::new(0).parse_all(&wasm) {
            let p = p.unwrap();
            kinds.push(match &p {
                wasmparser::Payload::CustomSection(r) => format!("custom:{}", r.name()),
                wasmparser::Payload::ExportSection(_) => "export".to_string(),
                wasmparser::Payload::TypeSection(_) => "type".to_string(),
                wasmparser::Payload::FunctionSection(_) => "function".to_string(),
                wasmparser::Payload::CodeSectionStart { .. } => "code".to_string(),
                other => format!("{:?}", std::mem::discriminant(other)),
            });
        }
    });
    println!(
        "{:<44} {:>10} bytes {:>10.4} ms  (median of 1000) payloads={}",
        "wasmparser parse minimal module",
        wasm.len(),
        t * 1e3,
        kinds.len()
    );
    println!("  payloads: {}", kinds.join(", "));

    // ---- similar ----
    let mut left = String::new();
    for i in 0..50_000 {
        left.push_str(&format!("line {} value {}\n", i, i * 7));
    }
    let mut right = String::new();
    for i in 0..50_000 {
        if i % 100 == 0 {
            right.push_str(&format!("line {} value {}\n", i, i * 7 + 1));
        } else {
            right.push_str(&format!("line {} value {}\n", i, i * 7));
        }
    }
    let mut changes = 0;
    let t = time_median(reps, || {
        let d = similar::TextDiff::from_lines(left.as_str(), right.as_str());
        changes = d
            .iter_all_changes()
            .filter(|c| c.tag() != similar::ChangeTag::Equal)
            .count();
    });
    println!(
        "{:<44} {:>10} lines {:>9.3} ms  (median of {}) changed lines={}",
        "similar line diff 50k vs 50k lines",
        50_000,
        t * 1e3,
        reps,
        changes
    );

    if let Some(k) = peak_rss_kib() {
        println!("peak RSS (VmHWM): {} KiB", k);
    }
}
