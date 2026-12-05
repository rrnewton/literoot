//! The in-guest preload's compatibility stamp: one allocated ELF note,
//! section `.note.literoot.preload`, note name `literoot`, type 0x4c4954,
//! found through PT_NOTE and never by section name.
//!
//! Three users share this file through `#[path]`: the preload's build
//! script, which emits the note; the root build script, which parses the
//! blob it embeds and fails the build when the note is missing or differs;
//! and the launcher, which admits a user-supplied preload
//! (`LITEROOT_PRELOAD`) only when its stamp equals the launcher's record for
//! the selected flavour.
//!
//! The stamp is compatibility, not integrity or authenticity: anyone can
//! copy a valid stamp. Sha256 identity applies only to literoot's own cache
//! (`preload_materialize`).
//!
//! Descriptor, all integers little-endian: magic `LITEROOT\0` (9 bytes),
//! `stamp_version` u32 = 1, `protocol_version` u32, `flavour` u32
//! (1 = liteinst, 2 = traphost). `protocol_version` is derived, so it cannot
//! be forgotten: the first four bytes of a SHA-256 over the fixed set of
//! files both sides compile, the pinned Reverie revisions in the root
//! Cargo.lock, and a layout constant. Any edit to one of those files,
//! comments included, changes it; a separately built preload must then be
//! rebuilt, or it refuses by name.
//!
//! Reading never needs the whole file: the stamp lives in a PT_NOTE
//! segment, so [`parse_file`] reads only the stamp region — the 64-byte
//! ELF header, the program-header fields that locate PT_NOTE segments,
//! each note's 12-byte header, and the one matching note's name and
//! descriptor. File size is never a refusal: a preload is admitted or
//! refused by its stamp, not by how large the rest of the file is. A
//! missing or malformed stamp region refuses by name, with the same
//! reasons [`parse`] gives for the same bytes.

// Each includer uses its own subset.
#![allow(dead_code)]

use std::fmt::Write as _;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt as _;
use std::path::Path;

use sha2::Digest;
use sha2::Sha256;

/// The note name, NUL included, as it appears in the note.
pub const NOTE_NAME: &[u8] = b"literoot\0";
/// The note type.
pub const NOTE_TYPE: u32 = 0x004c_4954;
/// The section the preload emits the note in. Never trusted when reading.
pub const SECTION: &str = ".note.literoot.preload";
/// The descriptor's magic.
pub const MAGIC: &[u8] = b"LITEROOT\0";
/// The only stamp version this code reads or writes.
pub const STAMP_VERSION: u32 = 1;
pub const FLAVOUR_LITEINST: u32 = 1;
pub const FLAVOUR_TRAPHOST: u32 = 2;
/// Descriptor length: magic plus three u32 fields.
pub const DESC_LEN: usize = 9 + 4 + 4 + 4;
/// Whole note: 12-byte header, name padded to 12, descriptor padded to 24.
pub const NOTE_LEN: usize = 12 + 12 + 24;
/// Bootstrap and tool-data layout version. Any layout change bumps it.
pub const LAYOUT: &[u8] = b"LAYOUT_V1";
/// The fixed file set, the same on both sides regardless of features,
/// relative to the package root.
pub const STAMP_FILES: [&str; 12] = [
    "src/arch.rs",
    "src/dead_base.rs",
    "src/exec_state.rs",
    "src/fake_creds.rs",
    "src/initial_packet.rs",
    "src/refusal_log.rs",
    "src/rootfs_tool.rs",
    "src/shared_record.rs",
    "src/test_source.rs",
    "src/translate.rs",
    "src/wire_id.rs",
    "preload/src/lib.rs",
];
/// The Reverie crates whose pinned revision enters the stamp.
pub const REVERIE_CRATES: [&str; 2] = ["reverie-inguest", "reverie-liteinst"];
/// Bytes only a reporter-off test fixture carries. The root build script
/// refuses to embed a blob that contains them.
pub const REPORTER_OFF_MARKER: &[u8] = b"literoot-preload:reporter-off-fixture:v1";

/// A parsed stamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stamp {
    pub stamp_version: u32,
    pub protocol_version: u32,
    pub flavour: u32,
}

/// The name of a flavour value, for messages and receipts.
pub fn flavour_name(flavour: u32) -> &'static str {
    match flavour {
        FLAVOUR_LITEINST => "liteinst",
        FLAVOUR_TRAPHOST => "traphost",
        _ => "unknown",
    }
}

/// The whole note, as the preload emits it.
pub fn note_bytes(protocol_version: u32, flavour: u32) -> [u8; NOTE_LEN] {
    let mut note = [0u8; NOTE_LEN];
    note[0..4].copy_from_slice(&(NOTE_NAME.len() as u32).to_le_bytes());
    note[4..8].copy_from_slice(&(DESC_LEN as u32).to_le_bytes());
    note[8..12].copy_from_slice(&NOTE_TYPE.to_le_bytes());
    note[12..12 + NOTE_NAME.len()].copy_from_slice(NOTE_NAME);
    let desc = 24;
    note[desc..desc + MAGIC.len()].copy_from_slice(MAGIC);
    note[desc + 9..desc + 13].copy_from_slice(&STAMP_VERSION.to_le_bytes());
    note[desc + 13..desc + 17].copy_from_slice(&protocol_version.to_le_bytes());
    note[desc + 17..desc + 21].copy_from_slice(&flavour.to_le_bytes());
    note
}

fn rd_u16(b: &[u8], at: usize) -> Option<u16> {
    let s = b.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes(s.try_into().ok()?))
}

fn rd_u32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(s.try_into().ok()?))
}

fn rd_u64(b: &[u8], at: usize) -> Option<u64> {
    let s = b.get(at..at.checked_add(8)?)?;
    Some(u64::from_le_bytes(s.try_into().ok()?))
}

fn align4(n: u64) -> Option<u64> {
    Some(n.checked_add(3)? & !3)
}

/// Why reading a stamp from a file failed.
#[derive(Debug)]
pub enum ReadStampError {
    /// The file could not be read: an I/O error getting its length or
    /// reading the stamp region. The caller refuses this as a missing
    /// or unreadable preload, as it did when the whole file was read.
    Io(io::Error),
    /// The stamp region is missing or malformed. The reason is the one
    /// [`parse`] gives for the same bytes: a concrete correctness
    /// failure (not an ELF file, no stamp note, a truncated or
    /// duplicate note, an unknown stamp version), never a size limit.
    Malformed(String),
}

fn malformed(why: impl Into<String>) -> ReadStampError {
    ReadStampError::Malformed(why.into())
}

/// The bytes a stamp parse may read: a file length, and bounded reads
/// at absolute offsets. A read past the end is `Ok(false)`, not an
/// error, so the parser names it exactly as it names a truncated
/// slice.
trait Source {
    fn file_len(&self) -> u64;
    fn read_at(&self, at: u64, buf: &mut [u8]) -> Result<bool, ReadStampError>;
}

struct SliceSource<'a>(&'a [u8]);

impl Source for SliceSource<'_> {
    fn file_len(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_at(&self, at: u64, buf: &mut [u8]) -> Result<bool, ReadStampError> {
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

    fn read_at(&self, at: u64, buf: &mut [u8]) -> Result<bool, ReadStampError> {
        // Bounds first: an offset at or past 2^63 is not a valid pread
        // offset and would fail EINVAL, which the caller would refuse
        // as an unreadable file. A read that cannot lie within the
        // file is out of range, exactly as a slice read past the end
        // is, so both paths name it with the same structural reason.
        let Some(end) = at.checked_add(buf.len() as u64) else {
            return Ok(false);
        };
        if end > self.len {
            return Ok(false);
        }
        match self.file.read_exact_at(buf, at) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
            Err(e) => Err(ReadStampError::Io(e)),
        }
    }
}

/// The first matching note found: its descriptor, when the descriptor
/// has the stamp's length, else that length. Later matches only
/// count, so a file full of stamp notes costs no more memory than a
/// file with one.
enum Found {
    Desc([u8; DESC_LEN]),
    WrongLen(u64),
}

/// Parse the stamp from a whole file's bytes, for a caller that
/// already holds them (the root build script, over the blob it
/// embeds). Every offset and length is checked with checked
/// arithmetic; any failure is an error, never a panic, and nothing is
/// loaded or executed.
pub fn parse(bytes: &[u8]) -> Result<Stamp, String> {
    parse_source(&SliceSource(bytes)).map_err(|e| match e {
        ReadStampError::Malformed(why) => why,
        ReadStampError::Io(e) => e.to_string(),
    })
}

/// Parse the stamp from a file, reading only the stamp region: the
/// 64-byte ELF header, then for each program header its type (and,
/// for a PT_NOTE header, its segment offset and size), then each
/// note's 12-byte header, then the matching note's name and 21-byte
/// descriptor. Everything else in the file — code, data, debug
/// info, padding, however many megabytes — is never read, so no file
/// size refuses here. The reads are bounded by the ELF structures
/// that locate the stamp, not by the file's size: 64 bytes, at most
/// 20 per program header (a u16 count, so at most 65535 of them),
/// and per note its 12-byte header plus, for a note carrying the
/// stamp's type and name length, its 9-byte name and, for the first
/// match, its descriptor; a note's other bytes are skipped by
/// arithmetic, never read. All offsets are checked against the
/// file's length with checked arithmetic, and a missing or malformed
/// region fails with the same named reason [`parse`] gives for the
/// same bytes. A directory refuses as an I/O error, as it did when
/// the whole file was read: its length is filesystem-dependent
/// (under 64 bytes for an empty directory on tmpfs or btrfs, 4096
/// on ext4), so it is probed with a real read and the operating
/// system's EISDIR stands, rather than a size test classifying it
/// by filesystem.
pub fn parse_file(file: &File) -> Result<Stamp, ReadStampError> {
    let metadata = file.metadata().map_err(ReadStampError::Io)?;
    if metadata.is_dir() {
        let mut byte = [0u8; 1];
        file.read_exact_at(&mut byte, 0)
            .map_err(ReadStampError::Io)?;
    }
    parse_source(&FileSource {
        file,
        len: metadata.len(),
    })
}

fn parse_source<S: Source>(src: &S) -> Result<Stamp, ReadStampError> {
    // No length precheck: the header read returning false covers a
    // file shorter than 64 bytes, on both paths, with the same
    // reason. (Directories never reach here as short files:
    // parse_file probes them first, so their refusal does not
    // depend on a filesystem's directory size.)
    let mut header = [0u8; 64];
    if !src.read_at(0, &mut header)? || header[0..4] != b"\x7fELF"[..] {
        return Err(malformed("not an ELF file"));
    }
    if header[4] != 2 || header[5] != 1 {
        return Err(malformed("not a 64-bit little-endian ELF file"));
    }
    let phoff = rd_u64(&header, 0x20)
        .ok_or_else(|| malformed("program header offset out of range"))?;
    let phentsize = u64::from(
        rd_u16(&header, 0x36).ok_or_else(|| malformed("truncated ELF header"))?,
    );
    let phnum = u64::from(
        rd_u16(&header, 0x38).ok_or_else(|| malformed("truncated ELF header"))?,
    );
    if phnum > 0 && phentsize < 56 {
        return Err(malformed("program header entries are too small"));
    }
    let mut found_count: u64 = 0;
    let mut first: Option<Found> = None;
    for i in 0..phnum {
        let off = i
            .checked_mul(phentsize)
            .and_then(|v| v.checked_add(phoff))
            .ok_or_else(|| malformed("program header offset overflows"))?;
        let mut word = [0u8; 4];
        if !src.read_at(off, &mut word)? {
            return Err(malformed("program header out of bounds"));
        }
        if u32::from_le_bytes(word) != 4 {
            continue;
        }
        let mut field = [0u8; 8];
        if !src.read_at(
            off.checked_add(8).ok_or_else(|| malformed("overflow"))?,
            &mut field,
        )? {
            return Err(malformed("note segment offset out of range"));
        }
        let p_offset = u64::from_le_bytes(field);
        if !src.read_at(
            off.checked_add(32).ok_or_else(|| malformed("overflow"))?,
            &mut field,
        )? {
            return Err(malformed("note segment size out of range"));
        }
        let p_filesz = u64::from_le_bytes(field);
        let end = p_offset
            .checked_add(p_filesz)
            .ok_or_else(|| malformed("note segment overflows"))?;
        if end > src.file_len() {
            return Err(malformed("note segment out of bounds"));
        }
        let mut pos = p_offset;
        while pos.checked_add(12).is_some_and(|header_end| header_end <= end) {
            let mut note_header = [0u8; 12];
            if !src.read_at(pos, &mut note_header)? {
                return Err(malformed("truncated note"));
            }
            let namesz = u64::from(
                rd_u32(&note_header, 0).ok_or_else(|| malformed("truncated note"))?,
            );
            let descsz = u64::from(
                rd_u32(&note_header, 4).ok_or_else(|| malformed("truncated note"))?,
            );
            let ntype =
                rd_u32(&note_header, 8).ok_or_else(|| malformed("truncated note"))?;
            let name_start = pos + 12;
            let name_end = name_start
                .checked_add(namesz)
                .ok_or_else(|| malformed("note overflows"))?;
            let desc_start = name_start
                .checked_add(align4(namesz).ok_or_else(|| malformed("note overflows"))?)
                .ok_or_else(|| malformed("note overflows"))?;
            let desc_end = desc_start
                .checked_add(descsz)
                .ok_or_else(|| malformed("note overflows"))?;
            if name_end > end || desc_end > end {
                return Err(malformed("truncated note"));
            }
            if ntype == NOTE_TYPE && namesz == NOTE_NAME.len() as u64 {
                let mut name = [0u8; 9];
                if !src.read_at(name_start, &mut name)? {
                    return Err(malformed("truncated note"));
                }
                if name[..] == NOTE_NAME[..] {
                    found_count += 1;
                    if first.is_none() {
                        first = Some(if descsz == DESC_LEN as u64 {
                            let mut desc = [0u8; DESC_LEN];
                            if !src.read_at(desc_start, &mut desc)? {
                                return Err(malformed("truncated note"));
                            }
                            Found::Desc(desc)
                        } else {
                            Found::WrongLen(descsz)
                        });
                    }
                }
            }
            pos = desc_start
                .checked_add(align4(descsz).ok_or_else(|| malformed("note overflows"))?)
                .ok_or_else(|| malformed("note overflows"))?;
        }
    }
    match (found_count, first) {
        (0, _) => Err(malformed("no literoot stamp note")),
        (1, Some(Found::Desc(desc))) => decode(&desc).map_err(malformed),
        (1, Some(Found::WrongLen(n))) => Err(malformed(format!(
            "stamp descriptor is {n} bytes, expected {DESC_LEN}"
        ))),
        (n, _) => Err(malformed(format!(
            "{n} literoot stamp notes (exactly one is allowed)"
        ))),
    }
}

fn decode(desc: &[u8]) -> Result<Stamp, String> {
    if desc.len() != DESC_LEN {
        return Err(format!(
            "stamp descriptor is {} bytes, expected {DESC_LEN}",
            desc.len()
        ));
    }
    if desc[..9] != MAGIC[..] {
        return Err("stamp magic differs".into());
    }
    let field = |at: usize| rd_u32(desc, at).ok_or("truncated stamp descriptor");
    let stamp_version = field(9)?;
    if stamp_version != STAMP_VERSION {
        return Err(format!(
            "stamp_version {stamp_version} is unknown (this launcher reads {STAMP_VERSION})"
        ));
    }
    Ok(Stamp {
        stamp_version,
        protocol_version: field(13)?,
        flavour: field(17)?,
    })
}

/// Equality with the launcher's record for the selected flavour. The
/// error names the field that differs.
pub fn check(stamp: &Stamp, protocol_version: u32, flavour: u32) -> Result<(), String> {
    if stamp.protocol_version != protocol_version {
        return Err(format!(
            "protocol_version differs: preload {:#010x}, this launcher {:#010x}",
            stamp.protocol_version, protocol_version
        ));
    }
    if stamp.flavour != flavour {
        return Err(format!(
            "flavour differs: preload {} ({}), this launch needs {} ({})",
            stamp.flavour,
            flavour_name(stamp.flavour),
            flavour,
            flavour_name(flavour)
        ));
    }
    Ok(())
}

/// Lowercase hex SHA-256.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for b in digest.iter() {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// The single git revision Cargo.lock pins for `krate`, if exactly one.
fn locked_revision(cargo_lock: &str, krate: &str) -> Option<String> {
    let want = format!("name = \"{krate}\"");
    let mut in_package = false;
    let mut revisions: Vec<String> = Vec::new();
    for line in cargo_lock.lines() {
        let line = line.trim();
        if line == "[[package]]" {
            in_package = false;
        } else if line == want {
            in_package = true;
        } else if in_package {
            if let Some(source) = line.strip_prefix("source = \"") {
                if let Some((_, rev)) = source.trim_end_matches('"').rsplit_once('#') {
                    revisions.push(rev.to_owned());
                }
                in_package = false;
            }
        }
    }
    revisions.sort();
    revisions.dedup();
    if revisions.len() == 1 {
        revisions.pop()
    } else {
        None
    }
}

/// The pinned Reverie revisions, one `crate=rev` line each.
pub fn reverie_revisions(cargo_lock: &str) -> Result<String, String> {
    let mut out = String::new();
    for krate in REVERIE_CRATES {
        let rev = locked_revision(cargo_lock, krate)
            .ok_or_else(|| format!("Cargo.lock pins no single git revision for {krate}"))?;
        let _ = writeln!(out, "{krate}={rev}");
    }
    Ok(out)
}

/// `protocol_version` over already-read inputs: each file framed as path
/// bytes, NUL, u64 LE length, content; then the Reverie revisions; then
/// the layout constant.
pub fn protocol_version_of(files: &[(&str, Vec<u8>)], cargo_lock: &str) -> Result<u32, String> {
    let mut hasher = Sha256::new();
    for (path, bytes) in files {
        hasher.update(path.as_bytes());
        hasher.update([0u8]);
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    }
    hasher.update(reverie_revisions(cargo_lock)?.as_bytes());
    hasher.update(LAYOUT);
    let digest = hasher.finalize();
    Ok(u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]))
}

/// `protocol_version` for the package rooted at `root`.
pub fn protocol_version(root: &Path) -> Result<u32, String> {
    let mut files = Vec::with_capacity(STAMP_FILES.len());
    for rel in STAMP_FILES {
        let bytes = std::fs::read(root.join(rel)).map_err(|e| format!("read {rel}: {e}"))?;
        files.push((rel, bytes));
    }
    let lock = std::fs::read_to_string(root.join("Cargo.lock"))
        .map_err(|e| format!("read Cargo.lock: {e}"))?;
    protocol_version_of(&files, &lock)
}

/// The root and preload lockfiles must pin the same Reverie revisions.
pub fn check_lock_agreement(root: &Path) -> Result<(), String> {
    let read = |rel: &str| {
        std::fs::read_to_string(root.join(rel)).map_err(|e| format!("read {rel}: {e}"))
    };
    let outer = reverie_revisions(&read("Cargo.lock")?)?;
    let inner = reverie_revisions(&read("preload/Cargo.lock")?)
        .map_err(|e| format!("preload/{e}"))?;
    if outer != inner {
        return Err(format!(
            "Cargo.lock and preload/Cargo.lock pin different Reverie revisions:\n{outer}versus\n{inner}"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::os::unix::fs::FileExt as _;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU64;
    use std::sync::atomic::Ordering;

    use super::*;

    /// A fresh directory under the temporary directory, removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(label: &str) -> Scratch {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "literoot-stamp-{label}-{}-{}",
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

    fn elf_header(phoff: u64, phentsize: u16, phnum: u16) -> [u8; 64] {
        let mut header = [0u8; 64];
        header[0..4].copy_from_slice(b"\x7fELF");
        header[4] = 2; // ELFCLASS64
        header[5] = 1; // ELFDATA2LSB
        header[6] = 1; // EV_CURRENT
        header[0x20..0x28].copy_from_slice(&phoff.to_le_bytes());
        header[0x36..0x38].copy_from_slice(&phentsize.to_le_bytes());
        header[0x38..0x3a].copy_from_slice(&phnum.to_le_bytes());
        header
    }

    fn note_phdr(p_offset: u64, p_filesz: u64) -> [u8; 56] {
        let mut phdr = [0u8; 56];
        phdr[0..4].copy_from_slice(&4u32.to_le_bytes()); // PT_NOTE
        phdr[8..16].copy_from_slice(&p_offset.to_le_bytes());
        phdr[32..40].copy_from_slice(&p_filesz.to_le_bytes());
        phdr
    }

    /// An ELF stub whose single PT_NOTE segment holds `segment` at
    /// `segment_at` (at least 120, past the header and program header).
    fn elf_with_segment(segment: &[u8], segment_at: usize) -> Vec<u8> {
        let mut elf = vec![0u8; segment_at + segment.len()];
        elf[..64].copy_from_slice(&elf_header(64, 56, 1));
        elf[64..120].copy_from_slice(&note_phdr(segment_at as u64, segment.len() as u64));
        elf[segment_at..].copy_from_slice(segment);
        elf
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

        fn read_at(&self, at: u64, buf: &mut [u8]) -> Result<bool, ReadStampError> {
            let ok = self.inner.read_at(at, buf)?;
            if ok {
                self.read.set(self.read.get() + buf.len());
            }
            Ok(ok)
        }
    }

    /// Only the stamp region is read: on a sparse preload larger than
    /// the old 64 MiB cap, with its note past the cap rather than at
    /// the front, the parser transfers exactly the region's 126
    /// bytes — 64 header, 4 type, 8 offset, 8 size, 12 note header,
    /// 9 name, 21 descriptor — and nothing of the gap or the tail.
    #[test]
    fn parse_file_reads_only_the_stamp_region() {
        const OLD_CAP: u64 = 64 * 1024 * 1024;
        let scratch = Scratch::new("stamp-region");
        let path = scratch.0.join("preload.so");
        let note = note_bytes(0x1122_3344, FLAVOUR_LITEINST);
        let note_at = OLD_CAP;
        let mut head = vec![0u8; 120];
        head[..64].copy_from_slice(&elf_header(64, 56, 1));
        head[64..120].copy_from_slice(&note_phdr(note_at, note.len() as u64));
        std::fs::write(&path, &head).unwrap();
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(note_at + note.len() as u64 + 4096).unwrap();
        file.write_all_at(&note, note_at).unwrap();
        drop(file);

        let file = File::open(&path).unwrap();
        let len = file.metadata().unwrap().len();
        assert!(len > OLD_CAP, "the fixture is over the old cap: {len}");
        let counting = Counting {
            inner: FileSource { file: &file, len },
            read: Cell::new(0),
        };
        let stamp = parse_source(&counting).unwrap();
        assert_eq!(
            stamp,
            Stamp {
                stamp_version: STAMP_VERSION,
                protocol_version: 0x1122_3344,
                flavour: FLAVOUR_LITEINST,
            }
        );
        assert_eq!(counting.read.get(), 126, "only stamp-region bytes are read");
        assert!(counting.read.get() < 512, "far under any whole-file read");
        assert_eq!(parse_file(&file).unwrap(), stamp, "the public path agrees");
    }

    fn file_outcome(path: &Path) -> Result<Stamp, String> {
        let file = File::open(path).unwrap();
        match parse_file(&file) {
            Ok(stamp) => Ok(stamp),
            Err(ReadStampError::Malformed(why)) => Err(why),
            Err(ReadStampError::Io(e)) => Err(format!("io: {e}")),
        }
    }

    /// The slice parser and the file parser are one core: on valid
    /// and malformed fixtures alike they return identical outcomes,
    /// including the program-header offset at 2^63, which a pread
    /// would refuse with EINVAL if the file path reached it
    /// unchecked.
    #[test]
    fn parse_and_parse_file_agree_on_malformed_fixtures() {
        let scratch = Scratch::new("differential");
        let valid_note = note_bytes(0x1122_3344, FLAVOUR_LITEINST);
        let valid = Stamp {
            stamp_version: STAMP_VERSION,
            protocol_version: 0x1122_3344,
            flavour: FLAVOUR_LITEINST,
        };
        let mut duplicate = valid_note.to_vec();
        duplicate.extend_from_slice(&valid_note);
        let mut wrong_len = valid_note;
        wrong_len[4..8].copy_from_slice(&20u32.to_le_bytes());
        let mut truncated = valid_note;
        truncated[4..8].copy_from_slice(&1000u32.to_le_bytes());
        let fixtures: Vec<(&str, Vec<u8>, Result<Stamp, String>)> = vec![
            ("valid", elf_with_segment(&valid_note, 120), Ok(valid)),
            (
                "duplicate note",
                elf_with_segment(&duplicate, 120),
                Err("2 literoot stamp notes (exactly one is allowed)".into()),
            ),
            (
                "wrong descriptor length",
                elf_with_segment(&wrong_len, 120),
                Err("stamp descriptor is 20 bytes, expected 21".into()),
            ),
            (
                "truncated note",
                elf_with_segment(&truncated, 120),
                Err("truncated note".into()),
            ),
            (
                "program header offset at 2^63",
                elf_header(1u64 << 63, 56, 1).to_vec(),
                Err("program header out of bounds".into()),
            ),
            (
                "program header offset past the file",
                elf_header(4096, 56, 1).to_vec(),
                Err("program header out of bounds".into()),
            ),
            (
                "short file",
                b"\x7fELF".to_vec(),
                Err("not an ELF file".into()),
            ),
        ];
        for (name, bytes, expected) in fixtures {
            let path = scratch.0.join("fixture.so");
            std::fs::write(&path, &bytes).unwrap();
            assert_eq!(parse(&bytes), expected.clone(), "{name}: slice outcome");
            assert_eq!(file_outcome(&path), expected, "{name}: file outcome");
        }
    }

    /// A directory refuses as an I/O error, whatever its
    /// filesystem's directory size: the refusal must not depend on
    /// whether the directory's length happens to reach 64 bytes.
    #[test]
    fn parse_file_refuses_a_directory_as_io() {
        let scratch = Scratch::new("directory");
        let file = File::open(&scratch.0).unwrap();
        match parse_file(&file) {
            Err(ReadStampError::Io(e)) => {
                assert_eq!(e.kind(), io::ErrorKind::IsADirectory, "{e}");
            }
            other => panic!("expected an I/O refusal for a directory, got {other:?}"),
        }
    }
}
