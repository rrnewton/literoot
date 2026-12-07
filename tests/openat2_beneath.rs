//! Native oracle for scoped openat2 lookups. No kernel-feature skip: missing
//! prerequisites, zero rows and an unrecognized result are collection failures.
//! Every command and result stays under target/openat2-beneath for inspection.
//! Run only inside the admitted process-tree/resource box; this test runs no
//! Hermit and applies no host-load-dependent timeout of its own.

#![cfg(feature = "run")]

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

const PROBE: &str = include_str!("fixtures/openat2_beneath.c");
const LEAF: &[u8] = b"anchor-payload\n";
const OTHER: &[u8] = b"reused-fd-payload\n";
const WRITTEN: &[u8] = b"parent-open payload\n";
const CASES: &[(&str, usize, &str)] = &[
    ("identity", 43, "native-equivalent"),
    ("same-mount", 43, "native-equivalent"),
    ("alias", 43, "native-equivalent"),
    ("at-bind", 43, "native-equivalent"),
    ("inside-bind", 43, "native-equivalent"),
    ("inherited", 2, "native-equivalent"),
    ("magic", 2, "native-equivalent"),
    ("renamed-anchor", 1, "native-equivalent"),
    ("real-mount-crossing", 1, "native-equivalent"),
    ("canonical-descendant", 1, "fallback-characterization"),
    ("raw-descendant", 1, "fallback-characterization"),
    ("virtual-anchor", 1, "fallback-characterization"),
];

fn save(path: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)
        .unwrap_or_else(|e| panic!("claim evidence {}: {e}", path.display()));
    file.write_all(bytes).unwrap_or_else(|e| panic!("write evidence {}: {e}", path.display()));
}

fn command(program: impl AsRef<OsStr>, run: &Path) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear().env("PATH", "/usr/bin:/bin").env("LC_ALL", "C")
        .env("TMPDIR", run.join("compiler-tmp")).current_dir("/");
    cmd
}

fn recorded(mut cmd: Command, run: &Path, name: &str) -> Output {
    save(&run.join(format!("{name}.command")), format!("{cmd:?}\n").as_bytes());
    let result = cmd.output().unwrap_or_else(|e| panic!("launch {name}: {e}"));
    save(&run.join(format!("{name}.stdout")), &result.stdout);
    save(&run.join(format!("{name}.stderr")), &result.stderr);
    save(&run.join(format!("{name}.status")),
         format!("{:?}\ncode={:?}\n", result.status, result.status.code()).as_bytes());
    result
}

fn fixture(anchor: &Path) {
    for directory in ["tree", "sub", "other"] {
        fs::create_dir_all(anchor.join(directory)).expect("SETUP anchor directory");
    }
    fs::write(anchor.join("leaf"), LEAF).expect("SETUP leaf");
    fs::write(anchor.join("tree/leaf"), b"tree-payload\n").expect("SETUP tree leaf");
    fs::write(anchor.join("other/leaf"), OTHER).expect("SETUP reused-fd leaf");
    fs::write(anchor.parent().unwrap().join("sibling"), b"outside-anchor\n")
        .expect("SETUP sibling");
    for (target, name) in [("leaf", "internal"), ("../sibling", "up"),
                            ("/leaf", "absolute"), ("tree", "tree-link"),
                            ("/tree", "absolute-tree")] {
        symlink(target, anchor.join(name)).expect("SETUP relative/absolute link");
    }
}

fn traced(run: &Path, root: &Path, probe: &Path, binds: &[String]) -> Command {
    let mut cmd = command(env!("CARGO_BIN_EXE_literoot"), run);
    cmd.args(["--backend", "ptrace", "-r"]).arg(root).args(["-w", "/"]);
    for bind in binds { cmd.arg("-b").arg(bind); }
    cmd.arg(probe);
    cmd
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Clone)]
enum Expect {
    Error(i32),
    Object(PathBuf, bool), // false means O_PATH: no read of its contents
    Cached(PathBuf),       // preserve native EAGAIN, never equate it to success
    Write,
}

fn object(path: &Path, read: bool) -> String {
    let metadata = fs::symlink_metadata(path).unwrap_or_else(|e|
        panic!("SETUP expected object {}: {e}", path.display()));
    let bytes = if read { fs::read(path).expect("SETUP expected payload") } else { Vec::new() };
    format!("ok dev={} ino={} type={:o} fdflags=1 data={}",
        metadata.dev(), metadata.ino(), metadata.mode() & 0o170000, hex(&bytes))
}

fn matrix(anchor: &Path) -> BTreeMap<String, Expect> {
    let mut rows = BTreeMap::new();
    for (id, file, read) in [
        ("parent_exact", "tree", false), ("resolve_zero", "tree", false),
        ("leaf", "leaf", true), ("dotdot_inside", "leaf", true),
        ("link_inside", "leaf", true), ("final_nofollow", "internal", false),
        ("slash_follows", "tree", false), ("directory_dot", "tree", false),
        ("no_xdev_same", "tree", false), ("in_root_absolute", "leaf", true),
        ("in_root_symlink", "leaf", true), ("in_root_clamp", "leaf", true),
        ("zero_extension", "leaf", true), ("cwd_leaf", "leaf", true),
        ("fd_reuse", "other/leaf", true),
    ] {
        assert!(rows.insert(id.to_owned(), Expect::Object(anchor.join(file), read)).is_none());
    }
    for (id, error) in [
        ("escape", 18), ("escape_return", 18), ("link_escape", 18),
        ("link_absolute", 18), ("slash_absolute", 18), ("empty", 2),
        ("missing_dotdot", 2), ("file_dotdot", 20), ("file_slash", 20),
        ("no_symlinks", 40), ("bad_flags", 22), ("bad_mode", 22),
        ("both_scopes", 22), ("unknown_resolve", 22), ("short_how", 22),
        ("nonzero_extension", 7), ("fault_how", 14), ("fault_path", 14),
        ("absolute_cycle", 18), ("absolute_long", 18),
        ("absolute_bad_flags", 22), ("absolute_bad_mode", 22),
        ("absolute_both", 22), ("absolute_short", 22),
        ("create_escape", 18), ("cwd_escape", 18),
    ] {
        assert!(rows.insert(id.to_owned(), Expect::Error(error)).is_none());
    }
    rows.insert("parent_write".into(), Expect::Write);
    rows.insert("cached".into(), Expect::Cached(anchor.join("leaf")));
    assert_eq!(rows.len(), 43, "fixture matrix census");
    rows
}

fn parse(out: &Output, label: &str, failures: &mut Vec<String>) -> BTreeMap<String, String> {
    if !out.status.success() || !out.stderr.is_empty() {
        failures.push(format!("{label}: process status {:?}, stderr {:?}", out.status,
                              String::from_utf8_lossy(&out.stderr)));
    }
    let mut rows = BTreeMap::new();
    let mut count = None;
    let text = match std::str::from_utf8(&out.stdout) {
        Ok(text) => text,
        Err(error) => { failures.push(format!("{label}: invalid UTF-8 {error}")); return rows; }
    };
    for line in text.lines() {
        if let Some(row) = line.strip_prefix("ROW ") {
            if let Some((id, value)) = row.split_once(' ') {
                if rows.insert(id.to_owned(), value.to_owned()).is_some() {
                    failures.push(format!("{label}: duplicate row {id}"));
                }
            } else { failures.push(format!("{label}: malformed row {line:?}")); }
        } else if let Some(value) = line.strip_prefix("COUNT ") {
            if count.is_some() { failures.push(format!("{label}: duplicate count")); }
            count = value.parse::<usize>().ok();
            if count.is_none() { failures.push(format!("{label}: malformed count {line:?}")); }
        } else if !line.starts_with("CALL ") && !line.starts_with("META ") {
            failures.push(format!("{label}: unknown record {line:?}"));
        }
    }
    if count != Some(rows.len()) || rows.is_empty() {
        failures.push(format!("{label}: count {count:?}, {} unique rows", rows.len()));
    }
    rows
}

fn check_native(rows: &BTreeMap<String, String>, expected: &BTreeMap<String, Expect>,
                label: &str, failures: &mut Vec<String>) {
    if rows.keys().collect::<Vec<_>>() != expected.keys().collect::<Vec<_>>() {
        failures.push(format!("{label}: row census expected {:?}, got {:?}",
            expected.keys().collect::<Vec<_>>(), rows.keys().collect::<Vec<_>>()));
    }
    for (id, expectation) in expected {
        let expected = match expectation {
            Expect::Error(error) => format!("err={error}"),
            Expect::Object(path, read) => object(path, *read),
            Expect::Cached(path) => {
                if rows.get(id).map(String::as_str) == Some("err=11") {
                    "err=11".to_owned()
                } else {
                    object(path, true)
                }
            }
            Expect::Write => format!("ok bytes={}", WRITTEN.len()),
        };
        if rows.get(id) != Some(&expected) {
            failures.push(format!("{label}/{id}: expected {expected}, got {:?}", rows.get(id)));
        }
    }
}

fn pair(native: Command, guest: Command, run: &Path, label: &str,
        expected: BTreeMap<String, Expect>, failures: &mut Vec<String>) {
    let native = recorded(native, run, &format!("{label}-native"));
    let guest = recorded(guest, run, &format!("{label}-literoot"));
    let native_rows = parse(&native, &format!("{label}-native"), failures);
    let guest_rows = parse(&guest, &format!("{label}-literoot"), failures);
    check_native(&native_rows, &expected, &format!("{label}-native"), failures);
    if guest_rows != native_rows {
        failures.push(format!("{label}: native/ptrace rows differ:\nnative {native_rows:#?}\nptrace {guest_rows:#?}"));
    }
    if label == "same-mount" {
        let mount_id = |which: &str| {
            let prefix = format!("META {which} ");
            let text = String::from_utf8_lossy(&guest.stdout);
            let records = text.lines().filter_map(|line| line.strip_prefix(prefix.as_str()))
                .filter_map(|line| line.split_whitespace().find_map(|field|
                    field.strip_prefix("mnt=").and_then(|id| id.parse::<u64>().ok())))
                .collect::<Vec<_>>();
            if records.len() == 1 { Some(records[0]) } else { None }
        };
        match (mount_id("anchor"), mount_id("guest-root")) {
            (Some(anchor), Some(root)) if anchor == root => {}
            actual => failures.push(format!("same-mount: missing or distinct anchor/root mount IDs {actual:?}")),
        }
    }
}

fn matrix_pair(run: &Path, host_probe: &Path, root: &Path, guest_probe: &Path,
               host_anchor: &Path, guest_anchor: &Path, binds: &[String],
               label: &str, failures: &mut Vec<String>) {
    let native_output = format!("created-{label}-native");
    let guest_output = format!("created-{label}-literoot");
    let mut native = command(host_probe, run);
    native.arg("matrix").arg(host_anchor).arg(&native_output);
    let mut guest = traced(run, root, guest_probe, binds);
    guest.arg("matrix").arg(guest_anchor).arg(&guest_output);
    pair(native, guest, run, label, matrix(host_anchor), failures);
    for (side, output) in [("native", native_output), ("literoot", guest_output)] {
        let path = host_anchor.join("tree").join(output);
        match fs::read(&path) {
            Ok(bytes) if bytes == WRITTEN => {}
            actual => failures.push(format!("{label}-{side}: parent-open payload {}: {actual:?}", path.display())),
        }
    }
    if host_anchor.parent().unwrap().join("forbidden-create").exists() {
        failures.push(format!("{label}: failed scoped O_CREAT left an artifact"));
    }
}

fn bind(host: &Path, guest: &str) -> String { format!("{}:{guest}", host.display()) }

fn fallback(run: &Path, probe: &Path, root: &Path, mapped: &Path,
            guest_anchor: &str, binds: &[String], label: &str,
            failures: &mut Vec<String>) {
    let mut native = command(probe, run);
    native.arg("one").arg(mapped).arg("unused").arg("leaf");
    let mut guest = traced(run, root, Path::new("/bin/probe"), binds);
    guest.arg("one").arg(guest_anchor).arg("unused").arg("sub/leaf");
    let native = recorded(native, run, &format!("{label}-native"));
    let guest = recorded(guest, run, &format!("{label}-literoot"));
    let native_rows = parse(&native, &format!("{label}-native"), failures);
    let guest_rows = parse(&guest, &format!("{label}-literoot"), failures);
    let expected = BTreeMap::from([("mapped_descendant".into(), Expect::Object(mapped.join("leaf"), true))]);
    check_native(&native_rows, &expected, &format!("{label}-native"), failures);
    if guest_rows != BTreeMap::from([("mapped_descendant".to_owned(), "err=18".to_owned())]) {
        failures.push(format!("{label}: fallback boundary changed: {guest_rows:#?}"));
    }
    save(&run.join(format!("{label}.classification")),
         b"FALLBACK_CHARACTERIZATION: native mapped object succeeds; traced BENEATH EXDEV remains a known divergence. This is not a native-equivalent pass.\n");
}

fn inventory(root: &Path) -> String {
    fn visit(root: &Path, at: &Path, output: &mut String) {
        let mut entries = fs::read_dir(at).expect("inventory read_dir")
            .map(|e| e.expect("inventory entry").path()).collect::<Vec<_>>();
        entries.sort();
        for path in entries {
            let metadata = fs::symlink_metadata(&path).expect("inventory metadata");
            output.push_str(&format!("{} dev={} ino={} mode={:o} size={}",
                path.strip_prefix(root).unwrap().display(), metadata.dev(), metadata.ino(),
                metadata.mode(), metadata.len()));
            if metadata.file_type().is_symlink() {
                output.push_str(&format!(" link={}", fs::read_link(&path).unwrap().display()));
            } else if metadata.is_file() && metadata.len() <= 128 {
                output.push_str(&format!(" bytes={}", hex(&fs::read(&path).unwrap())));
            }
            output.push('\n');
            if metadata.is_dir() { visit(root, &path, output); }
        }
    }
    let mut output = String::new();
    visit(root, root, &mut output);
    output
}

fn census(run: &Path, failures: &mut Vec<String>) {
    let mut report = String::new();
    let mut total = 0;
    for &(label, expected, class) in CASES {
        for side in ["native", "literoot"] {
            let path = run.join(format!("{label}-{side}.stdout"));
            let text = fs::read_to_string(&path).unwrap_or_else(|error| {
                failures.push(format!("CENSUS {}: {error}", path.display()));
                String::new()
            });
            let counts = text.lines().filter_map(|line| line.strip_prefix("COUNT "))
                .map(str::parse::<usize>).collect::<Vec<_>>();
            if counts.len() != 1 || counts[0].as_ref().ok() != Some(&expected) || expected == 0 {
                failures.push(format!("CENSUS {label}-{side}: expected {expected}, counts {counts:?}"));
            } else { total += expected; }
            report.push_str(&format!("{label}-{side} class={class} expected={expected} actual={counts:?}\n"));
        }
    }
    report.push_str(&format!("expected_invocations={} collected_rows={total}\n", CASES.len() * 2));
    save(&run.join("collection.txt"), report.as_bytes());
}

#[test]
fn scoped_openat2_preserves_the_original_anchor_and_how() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/openat2-beneath");
    fs::create_dir_all(&base).expect("SETUP evidence base");
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let run = base.join(format!("run-{}-{stamp}", std::process::id()));
    fs::create_dir(&run).expect("SETUP unique run; never overwrite evidence");
    let run = run.canonicalize().expect("SETUP canonical run");
    eprintln!("openat2 BENEATH evidence: {}", run.display());
    for directory in ["compiler-tmp", "root/bin", "common", "external", "mapped",
                      "renaming/original", "renaming/replacement"] {
        fs::create_dir_all(run.join(directory)).expect("SETUP run directories");
    }
    save(&run.join("mountinfo.txt"), &fs::read("/proc/self/mountinfo").expect("SETUP mount IDs"));
    let root = run.join("root");
    let identity_anchor = run.join("common/anchor");
    let same_mount_anchor = root.join("anchor");
    let bound_anchor = run.join("external/anchor");
    for anchor in [&identity_anchor, &same_mount_anchor, &bound_anchor] { fixture(anchor); }
    fs::write(root.join("leaf"), b"guest-root-decoy\n").expect("SETUP IN_ROOT decoy");
    symlink("anchor", root.join("alias")).expect("SETUP stable relative alias");
    fs::write(root.join("anchor/sub/leaf"), b"rootfs-descendant-decoy\n").expect("SETUP bind decoy");
    fs::write(run.join("mapped/leaf"), b"mapped-descendant-payload\n").expect("SETUP mapped payload");
    fs::write(run.join("renaming/original/leaf"), b"original-before-rename\n")
        .expect("SETUP original leaf");
    fs::write(run.join("renaming/replacement/leaf"), b"stale-name-decoy\n")
        .expect("SETUP replacement decoy");
    let root_device = fs::metadata("/").expect("SETUP root device").dev();
    // Record host placement without requiring /data or a separate device.
    // The original tar regression owns its cross-mount preconditions.
    let data_device = fs::metadata("/data").map(|md| md.dev());
    let fixture_device = fs::metadata(&run).expect("SETUP fixture device").dev();
    assert_eq!(fs::metadata(&root).unwrap().dev(), fs::metadata(&same_mount_anchor).unwrap().dev());
    save(&run.join("topology.txt"), format!("identity_root=/ dev={root_device}\ndata=/data dev={data_device:?}\nfixture={} dev={fixture_device}\nsame_mount_root={}\nsame_mount_anchor={}\n", run.display(), root.display(), same_mount_anchor.display()).as_bytes());

    let source = run.join("probe.c");
    save(&source, PROBE.as_bytes());
    let probe = run.join("probe");
    let mut cc = command("/usr/bin/cc", &run);
    cc.args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-static", "-o"])
        .arg(&probe).arg(&source);
    let built = recorded(cc, &run, "probe-build");
    assert!(built.status.success() && built.stdout.is_empty() && built.stderr.is_empty(),
            "SETUP static probe build: {built:?}");
    fs::copy(&probe, root.join("bin/probe")).expect("SETUP rootfs probe");
    let mut failures = Vec::new();
    matrix_pair(&run, &probe, Path::new("/"), &probe,
                &identity_anchor, &identity_anchor, &[], "identity", &mut failures);
    matrix_pair(&run, &probe, &root, Path::new("/bin/probe"),
                &same_mount_anchor, Path::new("/anchor"), &[], "same-mount", &mut failures);
    matrix_pair(&run, &probe, &root, Path::new("/bin/probe"),
                &same_mount_anchor, Path::new("/alias"), &[], "alias", &mut failures);
    matrix_pair(&run, &probe, &root, Path::new("/bin/probe"),
                &bound_anchor, Path::new("/bound"), &[bind(&bound_anchor, "/bound")],
                "at-bind", &mut failures);
    matrix_pair(&run, &probe, &root, Path::new("/bin/probe"),
                &bound_anchor, Path::new("/bound/anchor"), &[bind(&run.join("external"), "/bound")],
                "inside-bind", &mut failures);

    // No intercepted open initializes literoot's table for this descriptor.
    // Only the child clears CLOEXEC. The parent's owned File stays unchanged.
    let inherited: File = OpenOptions::new().read(true).custom_flags(libc::O_PATH | libc::O_DIRECTORY)
        .open(&identity_anchor).expect("SETUP pre-launch inherited O_PATH anchor");
    let fd = inherited.as_raw_fd();
    let inherit = |cmd: &mut Command| unsafe {
        cmd.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
        });
    };
    let mut native = command(&probe, &run);
    native.arg("inherited").arg("unused").arg(fd.to_string());
    inherit(&mut native);
    let mut guest = traced(&run, Path::new("/"), &probe, &[]);
    guest.arg("inherited").arg("unused").arg(fd.to_string());
    inherit(&mut guest);
    pair(native, guest, &run, "inherited", BTreeMap::from([
        ("inherited_parent".into(), Expect::Object(identity_anchor.join("tree"), false)),
        ("inherited_escape".into(), Expect::Error(18)),
    ]), &mut failures);

    let mut native = command(&probe, &run);
    native.arg("magic").arg(&identity_anchor).arg("unused");
    let mut guest = traced(&run, Path::new("/"), &probe, &[]);
    guest.arg("magic").arg(&identity_anchor).arg("unused");
    pair(native, guest, &run, "magic", BTreeMap::from([
        ("magic_forbidden".into(), Expect::Error(40)),
        ("magic_beneath".into(), Expect::Error(18)),
    ]), &mut failures);

    let renaming = run.join("renaming");
    let mut native = command(&probe, &run);
    native.arg("rename").arg(&renaming).arg("unused");
    let mut guest = traced(&run, Path::new("/"), &probe, &[]);
    guest.arg("rename").arg(&renaming).arg("unused");
    pair(native, guest, &run, "renamed-anchor", BTreeMap::from([
        ("renamed_anchor".into(), Expect::Object(renaming.join("original/leaf"), true)),
    ]), &mut failures);
    for (name, bytes) in [("original", b"original-before-rename\n".as_slice()),
                          ("replacement", b"stale-name-decoy\n".as_slice())] {
        let actual = fs::read(renaming.join(name).join("leaf"));
        if actual.as_deref().ok() != Some(bytes) {
            failures.push(format!("renamed-anchor: restore {name}: {actual:?}"));
        }
    }

    // The concrete read-only host fixture is admitted only if these mount IDs
    // differ. This uses no privileged mount and makes no st_dev inference.
    let mut native = command(&probe, &run);
    native.args(["crossing", "/dev", "unused"]);
    let mut guest = traced(&run, Path::new("/"), &probe, &[]);
    guest.args(["crossing", "/dev", "unused"]);
    pair(native, guest, &run, "real-mount-crossing", BTreeMap::from([
        ("no_xdev_crossing".into(), Expect::Error(18)),
    ]), &mut failures);

    // These remain explicitly known, non-native-equivalent fallback results.
    // A wrong pass-through would select the distinguishable rootfs decoy.
    let mapped = run.join("mapped");
    fallback(&run, &probe, &root, &mapped, "/alias", &[bind(&mapped, "/anchor/sub")],
             "canonical-descendant", &mut failures);
    fallback(&run, &probe, &root, &mapped, "/alias", &[bind(&mapped, "/alias/sub!")],
             "raw-descendant", &mut failures);
    fallback(&run, &probe, &root, &mapped, "/virtual", &[bind(&mapped, "/virtual/sub")],
             "virtual-anchor", &mut failures);

    census(&run, &mut failures);
    for fixture in ["common", "root", "external", "mapped", "renaming"] {
        save(&run.join(format!("{fixture}.inventory")), inventory(&run.join(fixture)).as_bytes());
    }
    save(&run.join("failures.txt"), failures.join("\n").as_bytes());
    assert!(failures.is_empty(), "scoped openat2 differential failed; evidence {}:\n{}",
            run.display(), failures.join("\n"));
}
