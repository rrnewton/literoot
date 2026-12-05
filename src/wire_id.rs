//! The wire identity both builds carry (C5.4, C5d): one digest over the
//! config layout and the refusal schema, checked at the two production
//! barriers before anything is decoded.
//!
//! - The launcher reads the preload library's `.literoot_wire_id` ELF
//!   section before it spawns anything ([`check_preload`]).
//! - The preload checks the identity the launcher appends to the sealed
//!   bootstrap's tool selector before it arms ([`split_selector`]).
//!
//! [`LITEROOT_WIRE_DIGEST`] is the full SHA-256 over the four domains that
//! `initial_packet::literoot_config_wire_fingerprint` hashes (canonical
//! config wire, CONFIG_JSON, refusal revision, refusal wire); the mapped
//! route's fingerprint is its first 8 bytes. The constant is pasted from the
//! computed value, never typed, and `wire_digest_is_pinned` (initial_packet)
//! recomputes it.
//!
//! Reading a preload's record never needs the whole file: the record
//! lives in one section, so [`check_preload`] reads only the ELF
//! header fields, the section headers, the section-name bytes, and
//! the one 52-byte record. File size is never a refusal. A path that
//! is not a regular file refuses by name before any read: the
//! guest's loader can only map a regular file, so a non-regular
//! path can never be a working preload.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt as _;
use std::os::unix::fs::OpenOptionsExt as _;

/// Bumped with any change to `Refusal` or its nested kinds, as Detcore's
/// `GLOBAL_RPC_REVISION` is; the refusal-wire domain catches what a missed
/// bump would not.
pub const REFUSAL_RPC_REVISION: u32 = 4;

/// The full SHA-256 of this build's config layout and refusal schema.
/// PASTE the value `wire_digest_is_pinned` prints; never type it.
pub const LITEROOT_WIRE_DIGEST: [u8; 32] = [
    0x23, 0x62, 0x93, 0xf5, 0x55, 0x5f, 0xf9, 0xda,
    0x72, 0x91, 0x48, 0x09, 0xcb, 0xfd, 0x0a, 0x4e,
    0x37, 0x0a, 0x92, 0x78, 0xe7, 0xfd, 0x4e, 0x87,
    0x1d, 0x7f, 0x58, 0xb8, 0xd4, 0x53, 0x46, 0x50,
];

/// The `.literoot_wire_id` record's magic.
pub const WIRE_ID_MAGIC: &[u8; 16] = b"LITEROOT-WIREID1";
/// The record's length: magic, revision (u32 LE), digest.
pub const WIRE_ID_LEN: usize = 52;
/// The section that carries the record in the preload library.
pub const WIRE_ID_SECTION: &[u8] = b".literoot_wire_id";

/// This build's record.
#[allow(dead_code)] // The preload's `.literoot_wire_id` static is its user.
pub const WIRE_ID_RECORD: [u8; WIRE_ID_LEN] = {
    let mut out = [0u8; WIRE_ID_LEN];
    let mut i = 0;
    while i < 16 {
        out[i] = WIRE_ID_MAGIC[i];
        i += 1;
    }
    let rev = REFUSAL_RPC_REVISION.to_le_bytes();
    let mut i = 0;
    while i < 4 {
        out[16 + i] = rev[i];
        i += 1;
    }
    let mut i = 0;
    while i < 32 {
        out[20 + i] = LITEROOT_WIRE_DIGEST[i];
        i += 1;
    }
    out
};

/// The separator between the tool selector's name and its identity.
pub const SELECTOR_SEPARATOR: char = '\u{1f}';

/// Lowercase hex of `bytes`.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `<rev>/<first 8 hex digits>`, as the named messages print an identity.
fn short(revision: u32, digest: &[u8]) -> String {
    format!("{revision}/{}", hex(&digest[..4]))
}

/// The tool selector the launcher sends: the name, 0x1f, then
/// `wire=<rev>:<64 hex>`.
#[allow(dead_code)] // The launcher is its caller; the preload splits.
pub fn selector_with_identity(name: &str) -> String {
    format!(
        "{name}{SELECTOR_SEPARATOR}wire={REFUSAL_RPC_REVISION}:{}",
        hex(&LITEROOT_WIRE_DIGEST)
    )
}

/// The preload's check of the selector the launcher sent: the name part
/// when its identity equals this build's, else the named failure. A missing
/// identity is never a waiver.
#[allow(dead_code)] // The preload constructor is its caller.
pub fn split_selector(selector: &str) -> Result<&str, String> {
    split_selector_against(selector, REFUSAL_RPC_REVISION, &LITEROOT_WIRE_DIGEST)
}

/// The preload constructor's arming step after it took the bootstrap: the
/// tool data must be UTF-8 and carry this build's identity before
/// `connect_and_install` runs. That closure is the only holder of the
/// coordinator socket and the only path to the config decode
/// (`install_tool_with` / `install_tool_from_bootstrap`), so a refused
/// identity connects nothing and decodes nothing (C5d; the recording seam
/// in `initial_packet`'s `preload_rejects_config_only_mismatch` counts it).
#[allow(dead_code)] // The preload constructor and the launcher's unit are its callers.
pub fn arm_with(
    tool_data: Vec<u8>,
    connect_and_install: impl FnOnce(&str) -> Result<(), String>,
) -> Result<(), String> {
    let selected =
        String::from_utf8(tool_data).map_err(|_| "tool selector is not valid UTF-8".to_owned())?;
    connect_and_install(split_selector(&selected)?)
}

pub(crate) fn split_selector_against<'a>(
    selector: &'a str,
    revision: u32,
    digest: &[u8; 32],
) -> Result<&'a str, String> {
    let Some((name, identity)) = selector.split_once(SELECTOR_SEPARATOR) else {
        return Err(format!(
            "the launcher sent no wire identity; it predates wire revision {revision} \
             (use the literoot launcher built with this preload)"
        ));
    };
    let parsed = identity.strip_prefix("wire=").and_then(|rest| {
        let (rev, hexd) = rest.split_once(':')?;
        let canonical = rev == "0" || (!rev.is_empty() && !rev.starts_with('0'));
        if !canonical || !rev.bytes().all(|b| b.is_ascii_digit()) || hexd.len() != 64 {
            return None;
        }
        if !hexd.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return None;
        }
        let rev: u32 = rev.parse().ok()?;
        let mut d = [0u8; 32];
        for (i, out) in d.iter_mut().enumerate() {
            *out = u8::from_str_radix(&hexd[2 * i..2 * i + 2], 16).ok()?;
        }
        Some((rev, d))
    });
    match parsed {
        None => Err(format!("the launcher's wire identity is malformed: {identity:?}")),
        Some((rev, d)) if rev == revision && d == *digest => Ok(name),
        Some((rev, d)) => Err(format!(
            "launcher wire {} is not this preload's {}",
            short(rev, &d),
            short(revision, digest)
        )),
    }
}

/// Why a file's wire identity could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElfError {
    /// Not a little-endian ELF64 file this reader accepts, or a header
    /// field out of range.
    Malformed(&'static str),
    /// No `.literoot_wire_id` section.
    Absent,
    /// More than one.
    Duplicate,
    /// A section of the wrong size or type, or the wrong magic.
    BadRecord(&'static str),
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}
fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at.checked_add(8)?)?.try_into().ok()?))
}

/// Why reading a wire identity from a file failed.
#[derive(Debug)]
pub enum ReadWireIdError {
    /// The file could not be read, or is not a regular file whose
    /// region can be read. The caller refuses this as an unreadable
    /// preload, as it did when the whole file was read.
    Io(io::Error),
    /// The record region is missing or malformed, with the reason
    /// [`wire_id_of`] gives for the same bytes.
    Elf(ElfError),
}

fn malformed(why: &'static str) -> ReadWireIdError {
    ReadWireIdError::Elf(ElfError::Malformed(why))
}

/// The bytes a record read may touch: a file length, and bounded
/// reads at absolute offsets. A read past the end is `Ok(false)`,
/// not an error, so the parser names it exactly as it names a
/// truncated slice.
trait Source {
    fn file_len(&self) -> u64;
    fn read_at(&self, at: u64, buf: &mut [u8]) -> Result<bool, ReadWireIdError>;
}

#[cfg_attr(not(test), allow(dead_code))] // the slice twin's source; production reads through FileSource
struct SliceSource<'a>(&'a [u8]);

impl Source for SliceSource<'_> {
    fn file_len(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_at(&self, at: u64, buf: &mut [u8]) -> Result<bool, ReadWireIdError> {
        let Some(start) = usize::try_from(at).ok() else {
            return Ok(false);
        };
        let Some(end) = start.checked_add(buf.len()) else {
            return Ok(false);
        };
        match self.0.get(start..end) {
            Some(bytes) => {
                buf.copy_from_slice(bytes);
                Ok(true)
            }
            None => Ok(false),
        }
    }
}

struct FileSource<'a> {
    file: &'a File,
    len: u64,
}

impl Source for FileSource<'_> {
    fn file_len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, at: u64, buf: &mut [u8]) -> Result<bool, ReadWireIdError> {
        // Bounds first: an offset at or past 2^63 is not a valid
        // pread offset and would fail EINVAL, which the caller would
        // refuse as an unreadable file. A read that cannot lie
        // within the file is out of range, exactly as a slice read
        // past the end is, so both paths name it with the same
        // structural reason.
        let Some(end) = at.checked_add(buf.len() as u64) else {
            return Ok(false);
        };
        if end > self.len {
            return Ok(false);
        }
        match self.file.read_exact_at(buf, at) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
            Err(e) => Err(ReadWireIdError::Io(e)),
        }
    }
}

/// The `.literoot_wire_id` record of an ELF64 little-endian file's
/// bytes, read through its section headers with every offset
/// bounds-checked. For a caller that already holds the bytes.
#[cfg_attr(not(test), allow(dead_code))] // the slice twin of wire_id_of_file; production reads through the file path, tests hold the bytes
pub fn wire_id_of(file: &[u8]) -> Result<[u8; WIRE_ID_LEN], ElfError> {
    wire_id_source(&SliceSource(file)).map_err(|e| match e {
        ReadWireIdError::Elf(e) => e,
        // A slice read cannot fail with an I/O error.
        ReadWireIdError::Io(_) => ElfError::Malformed("section out of range"),
    })
}

/// The `.literoot_wire_id` record of a regular file, reading only
/// the record region: the ELF header fields that locate the section
/// headers, the section headers, the section-name bytes, and the
/// one 52-byte record. Everything else in the file is never read,
/// so no file size refuses here. A file that is not a regular file
/// has no such region and refuses as an I/O error before any read.
pub fn wire_id_of_file(file: &File) -> Result<[u8; WIRE_ID_LEN], ReadWireIdError> {
    let metadata = file.metadata().map_err(ReadWireIdError::Io)?;
    if !metadata.is_file() {
        return Err(ReadWireIdError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        )));
    }
    wire_id_source(&FileSource {
        file,
        len: metadata.len(),
    })
}

/// One 64-byte section header at `shoff + i * 64`, with the old
/// reader's two distinct out-of-range reasons: an offset that
/// cannot be computed, and a header that cannot be read whole.
fn header_at<S: Source>(
    src: &S,
    shoff: u64,
    i: u16,
) -> Result<[u8; 64], ReadWireIdError> {
    let at = shoff
        .checked_add(u64::from(i) * 64)
        .ok_or_else(|| malformed("section header offset out of range"))?;
    at.checked_add(64)
        .ok_or_else(|| malformed("section header offset out of range"))?;
    let mut header = [0u8; 64];
    if !src.read_at(at, &mut header)? {
        return Err(malformed("section header out of range"));
    }
    Ok(header)
}

/// A section's byte range from its header, validated against the
/// file length as the old whole-file `body` validated it.
fn section_range<S: Source>(
    src: &S,
    header: &[u8; 64],
) -> Result<(u64, u64), ReadWireIdError> {
    let off = u64_at(header, 0x18).unwrap();
    let size = u64_at(header, 0x20).unwrap();
    let end = off
        .checked_add(size)
        .ok_or_else(|| malformed("section end overflows"))?;
    if end > src.file_len() {
        return Err(malformed("section out of range"));
    }
    Ok((off, end))
}

/// Whether the section name at `name_at` in the name table
/// `names_off..names_end` is the wire-id section name. The name is
/// scanned in 64-byte chunks to its NUL — the old reader's
/// unterminated-name refusal keeps its precedence over a mismatch,
/// so a mismatching name is still scanned to its end — but no name
/// byte outside the table is read, and the name is never stored.
fn name_matches<S: Source>(
    src: &S,
    names_off: u64,
    names_end: u64,
    name_at: u32,
) -> Result<bool, ReadWireIdError> {
    let size = names_end - names_off;
    let start = u64::from(name_at);
    if start > size {
        return Err(malformed("section name out of range"));
    }
    let mut pos = start;
    let mut name_len: u64 = 0;
    let mut matched = true;
    let mut chunk = [0u8; 64];
    while pos < size {
        let want = ((size - pos).min(64)) as usize;
        if !src.read_at(names_off + pos, &mut chunk[..want])? {
            return Err(malformed("section out of range"));
        }
        for &byte in &chunk[..want] {
            if byte == 0 {
                return Ok(matched && name_len == WIRE_ID_SECTION.len() as u64);
            }
            if matched {
                if name_len < WIRE_ID_SECTION.len() as u64 {
                    if byte != WIRE_ID_SECTION[name_len as usize] {
                        matched = false;
                    }
                } else {
                    matched = false;
                }
            }
            name_len += 1;
        }
        pos += want as u64;
    }
    Err(malformed("unterminated section name"))
}

fn wire_id_source<S: Source>(src: &S) -> Result<[u8; WIRE_ID_LEN], ReadWireIdError> {
    use ElfError::*;
    const SHT_NOBITS: u32 = 8;
    const SHN_XINDEX: u16 = 0xffff;
    let mut magic = [0u8; 4];
    if !src.read_at(0, &mut magic)? || magic[..] != b"\x7fELF"[..] {
        return Err(malformed("not an ELF file"));
    }
    let mut byte = [0u8; 1];
    if !src.read_at(4, &mut byte)? || byte[0] != 2 {
        return Err(malformed("not ELFCLASS64"));
    }
    if !src.read_at(5, &mut byte)? || byte[0] != 1 {
        return Err(malformed("not little-endian"));
    }
    let mut word = [0u8; 8];
    if !src.read_at(0x28, &mut word)? {
        return Err(malformed("truncated header"));
    }
    let shoff = u64::from_le_bytes(word);
    let mut half = [0u8; 2];
    if !src.read_at(0x3a, &mut half)? {
        return Err(malformed("truncated header"));
    }
    let shentsize = u16::from_le_bytes(half);
    if !src.read_at(0x3c, &mut half)? {
        return Err(malformed("truncated header"));
    }
    let shnum = u16::from_le_bytes(half);
    if !src.read_at(0x3e, &mut half)? {
        return Err(malformed("truncated header"));
    }
    let shstrndx = u16::from_le_bytes(half);
    if shentsize != 64 {
        return Err(malformed("section header size is not 64"));
    }
    if shnum == 0 || shstrndx == SHN_XINDEX {
        return Err(malformed("extended section numbering is not supported"));
    }
    if shstrndx >= shnum {
        return Err(malformed("section name table index out of range"));
    }
    let names_header = header_at(src, shoff, shstrndx)?;
    let (names_off, names_end) = section_range(src, &names_header)?;
    let mut found = None;
    for i in 0..shnum {
        let header = header_at(src, shoff, i)?;
        let name_at = u32_at(&header, 0).unwrap();
        if !name_matches(src, names_off, names_end, name_at)? {
            continue;
        }
        if found.is_some() {
            return Err(ReadWireIdError::Elf(Duplicate));
        }
        if u32_at(&header, 4).unwrap() == SHT_NOBITS {
            return Err(ReadWireIdError::Elf(BadRecord(
                "the section holds no bytes (SHT_NOBITS)",
            )));
        }
        let (off, end) = section_range(src, &header)?;
        if end - off != WIRE_ID_LEN as u64 {
            return Err(ReadWireIdError::Elf(BadRecord("the section is not 52 bytes")));
        }
        let mut record = [0u8; WIRE_ID_LEN];
        if !src.read_at(off, &mut record)? {
            return Err(malformed("section out of range"));
        }
        if &record[..16] != WIRE_ID_MAGIC {
            return Err(ReadWireIdError::Elf(BadRecord("wrong magic")));
        }
        found = Some(record);
    }
    found.ok_or(ReadWireIdError::Elf(Absent))
}

/// The launcher's pre-spawn check of the preload library at `path`: its
/// record must equal this build's. The named refusal otherwise. The file is
/// read now and opened again by the guest's loader later: a file swapped in
/// between is not a build mismatch, and the preload's own selector check
/// stops an old library then (§4.9).
#[allow(dead_code)] // The launcher's run path is its caller.
pub fn check_preload(path: &std::path::Path) -> Result<(), String> {
    let shown = path.display();
    let metadata = std::fs::metadata(path)
        .map_err(|e| format!("cannot read the preload {shown}: {e}"))?;
    // The guest's loader can only map a regular file, so a
    // non-regular path can never be a working preload; refuse it
    // here by name, with one named answer on every filesystem.
    // The region reads themselves are already bounded by the
    // opened file's length and reached through the O_NONBLOCK
    // open below, so this check is about what can ever load, not
    // about bounding a read. A regular preload of any size is
    // admitted or refused by its record, never by its size.
    if !metadata.is_file() {
        return Err(format!("the preload {shown} is not a regular file"));
    }
    // O_NONBLOCK so a path swapped for a FIFO after the check above
    // cannot block the open; wire_id_of_file re-checks the opened
    // file before reading. It does not affect pread on a regular
    // file.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| format!("cannot read the preload {shown}: {e}"))?;
    let record = match wire_id_of_file(&file) {
        Ok(record) => Ok(record),
        Err(ReadWireIdError::Elf(e)) => Err(e),
        Err(ReadWireIdError::Io(e)) => {
            return Err(format!("cannot read the preload {shown}: {e}"));
        }
    };
    check_record(&shown.to_string(), record, REFUSAL_RPC_REVISION, &LITEROOT_WIRE_DIGEST)
}

pub(crate) fn check_record(
    shown: &str,
    record: Result<[u8; WIRE_ID_LEN], ElfError>,
    revision: u32,
    digest: &[u8; 32],
) -> Result<(), String> {
    match record {
        Ok(r) => {
            let rev = u32::from_le_bytes(r[16..20].try_into().unwrap());
            if rev == revision && r[20..] == digest[..] {
                Ok(())
            } else {
                Err(format!(
                    "the preload {shown} has wire {}, not this launcher's {}",
                    short(rev, &r[20..]),
                    short(revision, digest)
                ))
            }
        }
        Err(ElfError::Absent) => Err(format!(
            "the preload {shown} carries no wire identity; it predates wire revision {revision} \
             (use the libliteroot_preload.so built with this literoot)"
        )),
        Err(ElfError::Duplicate) => {
            Err(format!("the preload {shown} carries more than one wire identity"))
        }
        Err(ElfError::Malformed(why) | ElfError::BadRecord(why)) => {
            Err(format!("the preload {shown} has an unreadable wire identity: {why}"))
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A minimal ELF64 LE file: a null section, the name table, and the
    /// given (name, type, bytes) sections.
    pub(crate) fn elf(sections: &[(&[u8], u32, &[u8])]) -> Vec<u8> {
        let mut names = vec![0u8];
        let mut name_at = Vec::new();
        for (name, _, _) in sections {
            name_at.push(names.len() as u32);
            names.extend_from_slice(name);
            names.push(0);
        }
        let shstrtab_name = names.len() as u32;
        names.extend_from_slice(b".shstrtab\0");
        let mut file = vec![0u8; 64];
        file[..4].copy_from_slice(b"\x7fELF");
        file[4] = 2;
        file[5] = 1;
        let mut bodies = Vec::new();
        for (_, _, bytes) in sections {
            bodies.push((file.len() as u64, bytes.len() as u64));
            file.extend_from_slice(bytes);
        }
        let names_at = file.len() as u64;
        file.extend_from_slice(&names);
        let shoff = file.len() as u64;
        file.extend_from_slice(&[0u8; 64]);
        for (i, (_, ty, _)) in sections.iter().enumerate() {
            let mut h = [0u8; 64];
            h[..4].copy_from_slice(&name_at[i].to_le_bytes());
            h[4..8].copy_from_slice(&ty.to_le_bytes());
            h[0x18..0x20].copy_from_slice(&bodies[i].0.to_le_bytes());
            h[0x20..0x28].copy_from_slice(&bodies[i].1.to_le_bytes());
            file.extend_from_slice(&h);
        }
        let mut h = [0u8; 64];
        h[..4].copy_from_slice(&shstrtab_name.to_le_bytes());
        h[4..8].copy_from_slice(&3u32.to_le_bytes());
        h[0x18..0x20].copy_from_slice(&names_at.to_le_bytes());
        h[0x20..0x28].copy_from_slice(&(names.len() as u64).to_le_bytes());
        file.extend_from_slice(&h);
        let shnum = sections.len() as u16 + 2;
        file[0x28..0x30].copy_from_slice(&shoff.to_le_bytes());
        file[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes());
        file[0x3c..0x3e].copy_from_slice(&shnum.to_le_bytes());
        file[0x3e..0x40].copy_from_slice(&(shnum - 1).to_le_bytes());
        file
    }

    pub(crate) const PROGBITS: u32 = 1;

    #[test]
    fn wire_id_reader_finds_exactly_one_record() {
        let file = elf(&[(b".text", PROGBITS, b"code"), (WIRE_ID_SECTION, PROGBITS, &WIRE_ID_RECORD)]);
        assert_eq!(wire_id_of(&file), Ok(WIRE_ID_RECORD));
        assert!(check_record("p", wire_id_of(&file), REFUSAL_RPC_REVISION, &LITEROOT_WIRE_DIGEST).is_ok());
        let none = elf(&[(b".text", PROGBITS, b"code")]);
        assert_eq!(wire_id_of(&none), Err(ElfError::Absent));
        let msg = check_record("p", wire_id_of(&none), 2, &LITEROOT_WIRE_DIGEST).unwrap_err();
        assert_eq!(
            msg,
            "the preload p carries no wire identity; it predates wire revision 2 \
             (use the libliteroot_preload.so built with this literoot)"
        );
        let two = elf(&[(WIRE_ID_SECTION, PROGBITS, &WIRE_ID_RECORD), (WIRE_ID_SECTION, PROGBITS, &WIRE_ID_RECORD)]);
        assert_eq!(wire_id_of(&two), Err(ElfError::Duplicate));
    }

    #[test]
    fn wire_id_reader_rejects_bad_records_and_headers() {
        let short = elf(&[(WIRE_ID_SECTION, PROGBITS, &WIRE_ID_RECORD[..51])]);
        assert!(matches!(wire_id_of(&short), Err(ElfError::BadRecord(_))));
        let mut magic = WIRE_ID_RECORD;
        magic[0] ^= 1;
        assert!(matches!(wire_id_of(&elf(&[(WIRE_ID_SECTION, PROGBITS, &magic)])), Err(ElfError::BadRecord(_))));
        let nobits = elf(&[(WIRE_ID_SECTION, 8, &WIRE_ID_RECORD)]);
        assert!(matches!(wire_id_of(&nobits), Err(ElfError::BadRecord(_))));
        let good = elf(&[(WIRE_ID_SECTION, PROGBITS, &WIRE_ID_RECORD)]);
        for cut in [0, 3, 10, 0x3f, good.len() - 1] {
            assert!(wire_id_of(&good[..cut]).is_err(), "cut {cut}");
        }
        let edit = |at: usize, bytes: &[u8]| {
            let mut f = good.clone();
            f[at..at + bytes.len()].copy_from_slice(bytes);
            wire_id_of(&f)
        };
        assert!(matches!(edit(4, &[1]), Err(ElfError::Malformed(_))), "ELFCLASS32");
        assert!(matches!(edit(5, &[2]), Err(ElfError::Malformed(_))), "big-endian");
        assert!(matches!(edit(0x3a, &40u16.to_le_bytes()), Err(ElfError::Malformed(_))));
        assert!(matches!(edit(0x3e, &0xffffu16.to_le_bytes()), Err(ElfError::Malformed(_))));
        assert!(matches!(edit(0x3c, &0u16.to_le_bytes()), Err(ElfError::Malformed(_))));
        assert!(matches!(edit(0x3e, &9u16.to_le_bytes()), Err(ElfError::Malformed(_))));
        assert!(matches!(edit(0x28, &u64::MAX.to_le_bytes()), Err(ElfError::Malformed(_))));
        // A section whose offset plus size overflows.
        let shoff = u64::from_le_bytes(good[0x28..0x30].try_into().unwrap()) as usize;
        let mut f = good.clone();
        let h = shoff + 64;
        f[h + 0x18..h + 0x20].copy_from_slice(&u64::MAX.to_le_bytes());
        f[h + 0x20..h + 0x28].copy_from_slice(&2u64.to_le_bytes());
        assert!(matches!(wire_id_of(&f), Err(ElfError::Malformed(_))));
    }

    #[test]
    fn wire_id_reader_rejects_other_digest() {
        let mut other = WIRE_ID_RECORD;
        other[51] ^= 1;
        let file = elf(&[(WIRE_ID_SECTION, PROGBITS, &other)]);
        let msg = check_record("p", wire_id_of(&file), REFUSAL_RPC_REVISION, &LITEROOT_WIRE_DIGEST)
            .unwrap_err();
        assert!(msg.starts_with(&format!("the preload p has wire {REFUSAL_RPC_REVISION}/")), "{msg}");
        let mut rev = WIRE_ID_RECORD;
        rev[16] = 1;
        let file = elf(&[(WIRE_ID_SECTION, PROGBITS, &rev)]);
        assert!(check_record("p", wire_id_of(&file), REFUSAL_RPC_REVISION, &LITEROOT_WIRE_DIGEST).is_err());
    }

    /// C5a.5: the preload's wire identity comes only from the bootstrap's
    /// tool data: this build's identity arms, another or none is refused.
    /// The environment's part is the source check alone: the identity code
    /// (this file's non-test part) calls no environment reader. Setting
    /// variables that no code reads would show nothing, so the unit does not.
    #[test]
    fn wire_identity_comes_only_from_tool_data() {
        let good = selector_with_identity("literoot");
        let other = format!("literoot{}wire={}:{}", SELECTOR_SEPARATOR, REFUSAL_RPC_REVISION, "00".repeat(32));
        let mut seen = Vec::new();
        for data in [good, other, "literoot".to_owned()] {
            seen.push(arm_with(data.into_bytes(), |name| Err(format!("armed {name}"))));
        }
        assert_eq!(seen[0], Err("armed literoot".to_owned()), "this build's identity arms");
        assert!(seen[1].as_ref().is_err_and(|e| !e.starts_with("armed")), "another identity is refused");
        assert!(seen[2].as_ref().is_err_and(|e| !e.starts_with("armed")), "no identity is refused");
        let source = include_str!("wire_id.rs");
        let code = crate::test_source::without_test_items(source);
        assert!(code.contains("pub(crate) fn check_record("), "production kept");
        assert!(!code.contains("fn wire_identity_comes_only_from_tool_data("), "the test module dropped");
        for reader in ["env::var", "var_os", "getenv", "environ", "env::vars"] {
            assert!(!code.contains(reader), "the identity code reads the environment: {reader}");
        }
    }

    #[test]
    fn selector_identity_round_trips_and_refuses() {
        for name in ["literoot", "literoot-watched"] {
            assert_eq!(split_selector(&selector_with_identity(name)), Ok(name));
        }
        let old = split_selector("literoot").unwrap_err();
        assert!(old.starts_with("the launcher sent no wire identity"), "{old}");
        let mut other = LITEROOT_WIRE_DIGEST;
        other[0] ^= 1;
        let sel = selector_with_identity("literoot");
        let ours = REFUSAL_RPC_REVISION;
        assert!(split_selector_against(&sel, ours, &other).unwrap_err().starts_with(&format!("launcher wire {ours}/")));
        assert!(split_selector_against(&sel, ours + 1, &LITEROOT_WIRE_DIGEST).is_err());
        let identity = sel.split_once(SELECTOR_SEPARATOR).unwrap().1.to_owned();
        for bad in [
            String::from("literoot\u{1f}"),
            String::from("literoot\u{1f}wire="),
            format!("literoot\u{1f}{}", identity.replace("wire=", "wire=0")),
            format!("literoot\u{1f}{}", identity.to_uppercase()),
            format!("literoot\u{1f}{identity}0"),
            format!("literoot\u{1f}{}", &identity[..identity.len() - 1]),
            format!("literoot\u{1f}{}", identity.replacen(':', "", 1)),
        ] {
            assert!(split_selector(&bad).is_err(), "{bad:?}");
        }
    }

    use std::cell::Cell;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::FileExt as _;
    use std::path::Path;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU64;
    use std::sync::atomic::Ordering;

    /// The old whole-file cap: 512 MiB.
    const OLD_CAP: u64 = 512 << 20;

    /// A fresh directory under the temporary directory, removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(label: &str) -> Scratch {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "literoot-wire-{label}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Scratch(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Write `bytes` as a preload larger than the old 512 MiB cap:
    /// the ELF stub at the front, then a sparse tail. The format
    /// allows the hole — every section and header sits in the stub,
    /// so the trailing bytes are never part of the record region —
    /// and `set_len` leaves them unallocated where the filesystem
    /// can.
    fn sparse_preload(dir: &Path, bytes: &[u8]) -> PathBuf {
        let path = dir.join("preload.so");
        std::fs::write(&path, bytes).unwrap();
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(OLD_CAP + 4096).unwrap();
        assert!(
            std::fs::metadata(&path).unwrap().len() > OLD_CAP,
            "the fixture is over the old cap"
        );
        path
    }

    /// A preload larger than the old 512 MiB cap is admitted by its
    /// record: size alone never refuses. (The cap refused by size
    /// before the record was read; the debug preload is already
    /// 123 MB and grows.)
    #[test]
    fn check_preload_admits_preload_over_old_512mib_cap() {
        let scratch = Scratch::new("over-cap");
        let bytes = elf(&[(WIRE_ID_SECTION, PROGBITS, &WIRE_ID_RECORD)]);
        let path = sparse_preload(&scratch.0, &bytes);
        assert_eq!(check_preload(&path), Ok(()));
    }

    /// A preload over the old cap with a bad record still refuses
    /// by name: removing the size limit removed no record check.
    #[test]
    fn check_preload_refuses_bad_record_over_old_cap_by_name() {
        let scratch = Scratch::new("over-cap-bad-record");

        let mut other = WIRE_ID_RECORD;
        other[51] ^= 1;
        let path = sparse_preload(&scratch.0, &elf(&[(WIRE_ID_SECTION, PROGBITS, &other)]));
        let err = check_preload(&path).unwrap_err();
        assert!(err.contains(" has wire ") && err.contains("not this launcher's"), "{err}");
        assert!(!err.contains("larger than"), "refused for its record, not its size: {err}");

        let mut magic = WIRE_ID_RECORD;
        magic[0] ^= 1;
        let path = sparse_preload(&scratch.0, &elf(&[(WIRE_ID_SECTION, PROGBITS, &magic)]));
        let err = check_preload(&path).unwrap_err();
        assert!(err.contains("unreadable wire identity: wrong magic"), "{err}");

        let path = sparse_preload(&scratch.0, &elf(&[(b".text", PROGBITS, b"code")]));
        let err = check_preload(&path).unwrap_err();
        assert!(err.contains("carries no wire identity"), "{err}");
    }

    /// A character device, a FIFO and a directory each refuse by
    /// name before any read: none has the length and offsets the
    /// region read bounds-checks against. The FIFO case returning
    /// at all proves the refusal precedes the open that would
    /// block.
    #[test]
    fn check_preload_refuses_non_regular_paths_by_name() {
        let scratch = Scratch::new("non-regular");
        for path in [Path::new("/dev/null"), Path::new("/dev/zero"), scratch.0.as_path()] {
            assert_eq!(
                check_preload(path).unwrap_err(),
                format!("the preload {} is not a regular file", path.display()),
                "{path:?}"
            );
        }
        let fifo = scratch.0.join("preload.fifo");
        let cstr = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(cstr.as_ptr(), 0o600) }, 0, "mkfifo");
        assert_eq!(
            check_preload(&fifo).unwrap_err(),
            format!("the preload {} is not a regular file", fifo.display())
        );
    }

    /// A `Source` wrapper counting the bytes its successful reads
    /// transferred.
    struct Counting<S> {
        inner: S,
        read: Cell<usize>,
    }

    impl<S: Source> Source for Counting<S> {
        fn file_len(&self) -> u64 {
            self.inner.file_len()
        }

        fn read_at(&self, at: u64, buf: &mut [u8]) -> Result<bool, ReadWireIdError> {
            let ok = self.inner.read_at(at, buf)?;
            if ok {
                self.read.set(self.read.get() + buf.len());
            }
            Ok(ok)
        }
    }

    /// Only the record region is read: on a sparse preload larger
    /// than the old cap, with its section headers, name table and
    /// record past the cap rather than at the front, the parser
    /// transfers exactly the region's 395 bytes — 20 header fields,
    /// 64 name-table header, 192 section headers, 67 name bytes,
    /// 52 record — and nothing of the gap or the tail.
    #[test]
    fn wire_id_reads_only_the_record_region() {
        let scratch = Scratch::new("record-region");
        let path = scratch.0.join("preload.so");
        let shoff = OLD_CAP;
        let names_at = shoff + 192;
        let record_at = names_at + 29;
        let mut names = vec![0u8];
        names.extend_from_slice(WIRE_ID_SECTION);
        names.push(0);
        names.extend_from_slice(b".shstrtab\0");
        assert_eq!(names.len(), 29);
        let mut header = [0u8; 64];
        header[..4].copy_from_slice(b"\x7fELF");
        header[4] = 2;
        header[5] = 1;
        header[6] = 1;
        header[0x28..0x30].copy_from_slice(&shoff.to_le_bytes());
        header[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes());
        header[0x3c..0x3e].copy_from_slice(&3u16.to_le_bytes());
        header[0x3e..0x40].copy_from_slice(&2u16.to_le_bytes());
        let mut wire_header = [0u8; 64];
        wire_header[..4].copy_from_slice(&1u32.to_le_bytes());
        wire_header[4..8].copy_from_slice(&PROGBITS.to_le_bytes());
        wire_header[0x18..0x20].copy_from_slice(&record_at.to_le_bytes());
        wire_header[0x20..0x28].copy_from_slice(&(WIRE_ID_LEN as u64).to_le_bytes());
        let mut names_header = [0u8; 64];
        names_header[..4].copy_from_slice(&19u32.to_le_bytes());
        names_header[4..8].copy_from_slice(&3u32.to_le_bytes());
        names_header[0x18..0x20].copy_from_slice(&names_at.to_le_bytes());
        names_header[0x20..0x28].copy_from_slice(&(names.len() as u64).to_le_bytes());
        std::fs::write(&path, header).unwrap();
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(record_at + WIRE_ID_LEN as u64 + 4096).unwrap();
        file.write_all_at(&[0u8; 64], shoff).unwrap();
        file.write_all_at(&wire_header, shoff + 64).unwrap();
        file.write_all_at(&names_header, shoff + 128).unwrap();
        file.write_all_at(&names, names_at).unwrap();
        file.write_all_at(&WIRE_ID_RECORD, record_at).unwrap();
        drop(file);

        let file = File::open(&path).unwrap();
        let len = file.metadata().unwrap().len();
        assert!(len > OLD_CAP, "the fixture is over the old cap: {len}");
        let counting = Counting {
            inner: FileSource { file: &file, len },
            read: Cell::new(0),
        };
        let record = wire_id_source(&counting).unwrap();
        assert_eq!(record, WIRE_ID_RECORD);
        assert_eq!(counting.read.get(), 395, "only record-region bytes are read");
        assert!(counting.read.get() < 1024, "far under any whole-file read");
        assert_eq!(wire_id_of_file(&file).unwrap(), record, "the public path agrees");
    }

    fn file_outcome(path: &Path) -> Result<[u8; WIRE_ID_LEN], ElfError> {
        let file = File::open(path).unwrap();
        match wire_id_of_file(&file) {
            Ok(record) => Ok(record),
            Err(ReadWireIdError::Elf(e)) => Err(e),
            Err(ReadWireIdError::Io(e)) => panic!("io outcome for a regular fixture: {e}"),
        }
    }

    /// The slice reader and the file reader are one core: on valid
    /// and malformed fixtures alike they return identical outcomes,
    /// including a section-header offset at 2^63, which a pread
    /// would refuse with EINVAL if the file path reached it
    /// unchecked.
    #[test]
    fn wire_id_and_wire_id_of_file_agree() {
        let scratch = Scratch::new("differential");
        let good = elf(&[(WIRE_ID_SECTION, PROGBITS, &WIRE_ID_RECORD)]);
        let edit = |at: usize, bytes: &[u8]| {
            let mut f = good.clone();
            f[at..at + bytes.len()].copy_from_slice(bytes);
            f
        };
        let shoff = u64::from_le_bytes(good[0x28..0x30].try_into().unwrap()) as usize;
        let wire_header = shoff + 64;
        let mut magic = WIRE_ID_RECORD;
        magic[0] ^= 1;
        let fixtures: Vec<(&str, Vec<u8>, Result<[u8; WIRE_ID_LEN], ElfError>)> = vec![
            ("valid", good.clone(), Ok(WIRE_ID_RECORD)),
            (
                "absent",
                elf(&[(b".text", PROGBITS, b"code")]),
                Err(ElfError::Absent),
            ),
            (
                "duplicate",
                elf(&[
                    (WIRE_ID_SECTION, PROGBITS, &WIRE_ID_RECORD),
                    (WIRE_ID_SECTION, PROGBITS, &WIRE_ID_RECORD),
                ]),
                Err(ElfError::Duplicate),
            ),
            (
                "short record",
                elf(&[(WIRE_ID_SECTION, PROGBITS, &WIRE_ID_RECORD[..51])]),
                Err(ElfError::BadRecord("the section is not 52 bytes")),
            ),
            (
                "bad magic",
                elf(&[(WIRE_ID_SECTION, PROGBITS, &magic)]),
                Err(ElfError::BadRecord("wrong magic")),
            ),
            (
                "nobits",
                elf(&[(WIRE_ID_SECTION, 8, &WIRE_ID_RECORD)]),
                Err(ElfError::BadRecord("the section holds no bytes (SHT_NOBITS)")),
            ),
            ("cut at 3", good[..3].to_vec(), Err(ElfError::Malformed("not an ELF file"))),
            (
                "cut at 10",
                good[..10].to_vec(),
                Err(ElfError::Malformed("truncated header")),
            ),
            (
                "cut last byte",
                good[..good.len() - 1].to_vec(),
                Err(ElfError::Malformed("section header out of range")),
            ),
            (
                "ELFCLASS32",
                edit(4, &[1]),
                Err(ElfError::Malformed("not ELFCLASS64")),
            ),
            (
                "big-endian",
                edit(5, &[2]),
                Err(ElfError::Malformed("not little-endian")),
            ),
            (
                "section header size 40",
                edit(0x3a, &40u16.to_le_bytes()),
                Err(ElfError::Malformed("section header size is not 64")),
            ),
            (
                "extended numbering",
                edit(0x3c, &0u16.to_le_bytes()),
                Err(ElfError::Malformed("extended section numbering is not supported")),
            ),
            (
                "name table index out of range",
                edit(0x3e, &9u16.to_le_bytes()),
                Err(ElfError::Malformed("section name table index out of range")),
            ),
            (
                "section header offset overflows",
                edit(0x28, &u64::MAX.to_le_bytes()),
                Err(ElfError::Malformed("section header offset out of range")),
            ),
            (
                "section header offset at 2^63",
                edit(0x28, &(1u64 << 63).to_le_bytes()),
                Err(ElfError::Malformed("section header out of range")),
            ),
            (
                "section end overflows",
                edit(wire_header + 0x20, &u64::MAX.to_le_bytes()),
                Err(ElfError::Malformed("section end overflows")),
            ),
            (
                "section out of range",
                edit(wire_header + 0x20, &4096u64.to_le_bytes()),
                Err(ElfError::Malformed("section out of range")),
            ),
            (
                "section name out of range",
                edit(wire_header, &9999u32.to_le_bytes()),
                Err(ElfError::Malformed("section name out of range")),
            ),
            (
                "unterminated section name",
                edit(64 + WIRE_ID_LEN + 28, b"x"),
                Err(ElfError::Malformed("unterminated section name")),
            ),
            (
                "longer name with matching prefix",
                elf(&[(b".literoot_wire_idX", PROGBITS, &WIRE_ID_RECORD)]),
                Err(ElfError::Absent),
            ),
            (
                "shorter prefix name",
                elf(&[(b".literoot_wire_i", PROGBITS, &WIRE_ID_RECORD)]),
                Err(ElfError::Absent),
            ),
            (
                "name at table end",
                edit(wire_header, &29u32.to_le_bytes()),
                Err(ElfError::Malformed("unterminated section name")),
            ),
            (
                "name table out of range",
                edit(shoff + 128 + 0x20, &4096u64.to_le_bytes()),
                Err(ElfError::Malformed("section out of range")),
            ),
            (
                "name table end overflows",
                edit(shoff + 128 + 0x18, &u64::MAX.to_le_bytes()),
                Err(ElfError::Malformed("section end overflows")),
            ),
        ];
        // A name of 70 bytes crosses the matcher's 64-byte chunk
        // boundary; the name table holding it is over 128 bytes.
        let long_prefix = {
            let mut name = WIRE_ID_SECTION.to_vec();
            name.extend_from_slice(&[b'x'; 53]);
            name
        };
        let long_plain = [b'a'; 70];
        let filler = [b'b'; 60];
        let chunk_fixtures: Vec<(&str, Vec<u8>, Result<[u8; WIRE_ID_LEN], ElfError>)> = vec![
            (
                "long matching-prefix name crosses chunks",
                elf(&[(&long_prefix, PROGBITS, &WIRE_ID_RECORD)]),
                Err(ElfError::Absent),
            ),
            (
                "long names before the record section",
                elf(&[
                    (&long_plain, PROGBITS, b"x"),
                    (&filler, PROGBITS, b"y"),
                    (WIRE_ID_SECTION, PROGBITS, &WIRE_ID_RECORD),
                ]),
                Ok(WIRE_ID_RECORD),
            ),
        ];
        let fixtures = fixtures.into_iter().chain(chunk_fixtures).collect::<Vec<_>>();
        for (name, bytes, expected) in fixtures {
            let path = scratch.0.join("fixture.so");
            std::fs::write(&path, &bytes).unwrap();
            assert_eq!(wire_id_of(&bytes), expected.clone(), "{name}: slice outcome");
            assert_eq!(file_outcome(&path), expected, "{name}: file outcome");
        }
    }
}
