//! Minimal executable fixtures built in Rust for integration tests.
#![allow(dead_code)]

fn w16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn w32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn w64(v: &mut Vec<u8>, x: u64) {
    v.extend_from_slice(&x.to_le_bytes());
}

pub struct ElfSection {
    pub name: &'static str,
    pub sh_type: u32,
    pub flags: u64,
    pub data: Vec<u8>,
    pub link: u32,
    pub entsize: u64,
}

/// Builds a minimal ELF64 little-endian executable with the given sections.
pub fn elf64(sections: Vec<ElfSection>, build_id: Option<&[u8]>) -> Vec<u8> {
    let mut sections = sections;
    if let Some(id) = build_id {
        let mut note = Vec::new();
        w32(&mut note, 4);
        w32(&mut note, id.len() as u32);
        w32(&mut note, 3);
        note.extend_from_slice(b"GNU\0");
        note.extend_from_slice(id);
        while note.len() % 4 != 0 {
            note.push(0);
        }
        sections.push(ElfSection {
            name: ".note.gnu.build-id",
            sh_type: 7,
            flags: 2,
            data: note,
            link: 0,
            entsize: 0,
        });
    }
    // Section 0 is null. Add shstrtab last.
    let mut shstr = vec![0u8];
    let mut name_offs = Vec::new();
    for s in &sections {
        name_offs.push(shstr.len() as u32);
        shstr.extend_from_slice(s.name.as_bytes());
        shstr.push(0);
    }
    let shstr_name = shstr.len() as u32;
    shstr.extend_from_slice(b".shstrtab\0");

    let shnum = sections.len() + 2;
    let mut out = vec![0u8; 64];
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2;
    out[5] = 1;
    out[6] = 1;
    let mut body = Vec::new();
    let mut offsets = Vec::new();
    for s in &sections {
        offsets.push(64 + body.len());
        body.extend_from_slice(&s.data);
    }
    let shstr_off = 64 + body.len();
    body.extend_from_slice(&shstr);
    while (64 + body.len()) % 8 != 0 {
        body.push(0);
    }
    let shoff = 64 + body.len();
    out.extend_from_slice(&body);

    // null section
    out.extend_from_slice(&[0u8; 64]);
    for (i, s) in sections.iter().enumerate() {
        let mut h = Vec::new();
        w32(&mut h, name_offs[i]);
        w32(&mut h, s.sh_type);
        w64(&mut h, s.flags);
        w64(&mut h, 0);
        w64(&mut h, offsets[i] as u64);
        w64(&mut h, s.data.len() as u64);
        w32(&mut h, s.link);
        w32(&mut h, 0);
        w64(&mut h, 1);
        w64(&mut h, s.entsize);
        out.extend_from_slice(&h);
    }
    let mut h = Vec::new();
    w32(&mut h, shstr_name);
    w32(&mut h, 3);
    w64(&mut h, 0);
    w64(&mut h, 0);
    w64(&mut h, shstr_off as u64);
    w64(&mut h, shstr.len() as u64);
    w32(&mut h, 0);
    w32(&mut h, 0);
    w64(&mut h, 1);
    w64(&mut h, 0);
    out.extend_from_slice(&h);

    // header fields
    out[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    out[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
    out[52..54].copy_from_slice(&64u16.to_le_bytes());
    out[58..60].copy_from_slice(&64u16.to_le_bytes());
    out[60..62].copy_from_slice(&(shnum as u16).to_le_bytes());
    out[62..64].copy_from_slice(&((shnum - 1) as u16).to_le_bytes());
    out
}

pub fn text_section(data: &[u8]) -> ElfSection {
    ElfSection {
        name: ".text",
        sh_type: 1,
        flags: 6,
        data: data.to_vec(),
        link: 0,
        entsize: 0,
    }
}

/// Symbol table plus string table. Each symbol: (name, size).
pub fn symbol_sections(symbols: &[(&str, u64)]) -> Vec<ElfSection> {
    let mut strtab = vec![0u8];
    let mut symtab = vec![0u8; 24];
    for (name, size) in symbols {
        let off = strtab.len() as u32;
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
        let mut s = Vec::new();
        w32(&mut s, off);
        s.push(0x12); // global func
        s.push(0);
        w16(&mut s, 1);
        w64(&mut s, 0x1000);
        w64(&mut s, *size);
        symtab.extend_from_slice(&s);
    }
    // link filled by caller index: sections are appended after existing ones.
    vec![
        ElfSection {
            name: ".symtab",
            sh_type: 2,
            flags: 0,
            data: symtab,
            link: 0, // patched below by index
            entsize: 24,
        },
        ElfSection {
            name: ".strtab",
            sh_type: 3,
            flags: 0,
            data: strtab,
            link: 0,
            entsize: 0,
        },
    ]
}

/// ELF with .text, symbols, and optional build-id. Patches symtab link.
pub fn elf_with(text: &[u8], symbols: &[(&str, u64)], build_id: Option<&[u8]>) -> Vec<u8> {
    let mut secs = vec![text_section(text)];
    let mut syms = symbol_sections(symbols);
    // section indices: 0 null, 1 .text, 2 .symtab, 3 .strtab
    syms[0].link = 3;
    secs.extend(syms);
    elf64(secs, build_id)
}

/// Minimal 64-bit little-endian Mach-O with an optional LC_UUID and a __text section.
pub fn macho64(uuid: Option<[u8; 16]>, text: &[u8], symbols: &[&str]) -> Vec<u8> {
    let mut cmds: Vec<Vec<u8>> = Vec::new();
    // LC_SEGMENT_64
    let mut seg = Vec::new();
    w32(&mut seg, 0x19);
    let seg_size = 72 + 80;
    w32(&mut seg, seg_size);
    let mut segname = [0u8; 16];
    segname[..6].copy_from_slice(b"__TEXT");
    seg.extend_from_slice(&segname);
    w64(&mut seg, 0); // vmaddr
    w64(&mut seg, 0x1000); // vmsize
    w64(&mut seg, 0); // fileoff patched later
    w64(&mut seg, 0); // filesize
    w32(&mut seg, 7);
    w32(&mut seg, 5);
    w32(&mut seg, 1); // nsects
    w32(&mut seg, 0);
    let mut sectname = [0u8; 16];
    sectname[..6].copy_from_slice(b"__text");
    seg.extend_from_slice(&sectname);
    seg.extend_from_slice(&segname);
    w64(&mut seg, 0);
    w64(&mut seg, text.len() as u64);
    w32(&mut seg, 0); // offset patched
    w32(&mut seg, 0);
    w32(&mut seg, 0);
    w32(&mut seg, 0);
    w32(&mut seg, 0x80000400);
    w32(&mut seg, 0);
    w32(&mut seg, 0);
    w32(&mut seg, 0);
    cmds.push(seg);
    if let Some(u) = uuid {
        let mut c = Vec::new();
        w32(&mut c, 0x1b);
        w32(&mut c, 24);
        c.extend_from_slice(&u);
        cmds.push(c);
    }
    // symtab command placeholder
    let mut sym = Vec::new();
    w32(&mut sym, 0x2);
    w32(&mut sym, 24);
    w32(&mut sym, 0);
    w32(&mut sym, symbols.len() as u32);
    w32(&mut sym, 0);
    w32(&mut sym, 0);
    cmds.push(sym);

    let sizeofcmds: usize = cmds.iter().map(|c| c.len()).sum();
    let header_len = 32 + sizeofcmds;
    let text_off = header_len;
    let mut strtab = vec![0u8];
    let mut symtab = Vec::new();
    for name in symbols {
        let off = strtab.len() as u32;
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
        w32(&mut symtab, off);
        symtab.push(0x0f); // N_SECT | N_EXT
        symtab.push(1);
        w16(&mut symtab, 0);
        w64(&mut symtab, 0);
    }
    let sym_off = text_off + text.len();
    let str_off = sym_off + symtab.len();

    let mut out = Vec::new();
    w32(&mut out, 0xfeedfacf);
    w32(&mut out, 0x01000007); // CPU_TYPE_X86_64
    w32(&mut out, 3);
    w32(&mut out, 2); // MH_EXECUTE
    w32(&mut out, cmds.len() as u32);
    w32(&mut out, sizeofcmds as u32);
    w32(&mut out, 0);
    w32(&mut out, 0);
    for mut c in cmds {
        let cmd = u32::from_le_bytes(c[0..4].try_into().unwrap());
        if cmd == 0x19 {
            c[40..48].copy_from_slice(&(text_off as u64).to_le_bytes());
            c[48..56].copy_from_slice(&(text.len() as u64).to_le_bytes());
            c[72 + 48..72 + 52].copy_from_slice(&(text_off as u32).to_le_bytes());
        } else if cmd == 0x2 {
            c[8..12].copy_from_slice(&(sym_off as u32).to_le_bytes());
            c[16..20].copy_from_slice(&(str_off as u32).to_le_bytes());
            c[20..24].copy_from_slice(&(strtab.len() as u32).to_le_bytes());
        }
        out.extend_from_slice(&c);
    }
    out.extend_from_slice(text);
    out.extend_from_slice(&symtab);
    out.extend_from_slice(&strtab);
    out
}

/// Big-endian universal binary containing the given slices.
pub fn fat(slices: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0xcafebabeu32.to_be_bytes());
    out.extend_from_slice(&(slices.len() as u32).to_be_bytes());
    let mut offset = 8 + 20 * slices.len();
    let mut payloads = Vec::new();
    for (cpu, data) in slices {
        offset = (offset + 7) & !7;
        out.extend_from_slice(&cpu.to_be_bytes());
        out.extend_from_slice(&3u32.to_be_bytes());
        out.extend_from_slice(&(offset as u32).to_be_bytes());
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(&3u32.to_be_bytes());
        payloads.push((offset, data.clone()));
        offset += data.len();
    }
    for (off, data) in payloads {
        while out.len() < off {
            out.push(0);
        }
        out.extend_from_slice(&data);
    }
    out
}

/// Minimal PE32+ with one .text section and a COFF timestamp.
pub fn pe64(text: &[u8], timestamp: u32) -> Vec<u8> {
    let mut out = vec![0u8; 0x40];
    out[0] = b'M';
    out[1] = b'Z';
    out[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    out.extend_from_slice(b"PE\0\0");
    // COFF header
    w16(&mut out, 0x8664);
    w16(&mut out, 1); // sections
    w32(&mut out, timestamp);
    w32(&mut out, 0);
    w32(&mut out, 0);
    w16(&mut out, 240); // optional header size
    w16(&mut out, 0x22);
    // PE32+ optional header
    let opt_start = out.len();
    w16(&mut out, 0x20b);
    out.resize(opt_start + 240, 0);
    // section header
    let mut name = [0u8; 8];
    name[..5].copy_from_slice(b".text");
    out.extend_from_slice(&name);
    let header_end_placeholder = out.len() + 32;
    let _ = header_end_placeholder;
    w32(&mut out, text.len() as u32); // virtual size
    w32(&mut out, 0x1000); // virtual address
    w32(&mut out, text.len() as u32); // raw size
    let raw_ptr_pos = out.len();
    w32(&mut out, 0); // raw ptr patched
    w32(&mut out, 0);
    w32(&mut out, 0);
    w16(&mut out, 0);
    w16(&mut out, 0);
    w32(&mut out, 0x60000020);
    let data_off = (out.len() + 0x1ff) & !0x1ff;
    out[raw_ptr_pos..raw_ptr_pos + 4].copy_from_slice(&(data_off as u32).to_le_bytes());
    out.resize(data_off, 0);
    out.extend_from_slice(text);
    out
}

fn leb(mut v: u32, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn section(id: u8, body: &[u8], out: &mut Vec<u8>) {
    out.push(id);
    leb(body.len() as u32, out);
    out.extend_from_slice(body);
}

fn name(s: &str, out: &mut Vec<u8>) {
    leb(s.len() as u32, out);
    out.extend_from_slice(s.as_bytes());
}

/// Minimal Wasm module with one exported function and optional custom section.
pub fn wasm(export: &str, body_extra: &[u8], custom: Option<(&str, &[u8])>) -> Vec<u8> {
    let mut out = b"\0asm\x01\0\0\0".to_vec();
    if let Some((n, data)) = custom {
        let mut c = Vec::new();
        name(n, &mut c);
        c.extend_from_slice(data);
        section(0, &c, &mut out);
    }
    // type: () -> ()
    section(1, &[1, 0x60, 0, 0], &mut out);
    // function: one function of type 0
    section(3, &[1, 0], &mut out);
    // export
    let mut e = vec![1];
    name(export, &mut e);
    e.push(0);
    e.push(0);
    section(7, &e, &mut out);
    // code
    let mut body = vec![0]; // locals
    body.extend_from_slice(body_extra);
    body.push(0x0b);
    let mut code = vec![1];
    leb(body.len() as u32, &mut code);
    code.extend_from_slice(&body);
    section(10, &code, &mut out);
    out
}
