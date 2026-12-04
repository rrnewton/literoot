//! Expected-success reproducer for dh-l5dl00: archive extraction and the
//! underlying dirfd-relative creation calls must cross from / to /data.
//!
//! This test requires its checkout to reside on /data's filesystem, separate
//! from /. Missing prerequisites fail; they never skip. Run in the admitted
//! systemd box: the whole process tree is bounded there, without a short
//! wall-clock timeout inside the test. All fixture and diagnostic files stay
//! below this checkout's target/quest-tar-cross-mount directory for inspection.
//! No production fix is included, and an x86 pass does not close the ARM bug.

use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const PAYLOAD: &[u8] = b"tar-cross-mount payload\n";
const COMPANION_C: &str = include_str!("fixtures/tar_cross_mount.c");
const COMPANION_STDOUT: &[u8] = b"dirfd: cross-mount mkdirat openat write OK\n\
                                  cwd: cross-mount mkdirat openat write OK\n";

#[derive(Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Entry {
    path: PathBuf,
    kind: char,
    mode: u32,
    contents: Vec<u8>,
}

fn expected_tree(directories: &[&str]) -> Vec<Entry> {
    let mut entries = Vec::new();
    for directory in directories {
        entries.push(Entry {
            path: PathBuf::from(directory),
            kind: 'd',
            mode: 0o751,
            contents: Vec::new(),
        });
        entries.push(Entry {
            path: PathBuf::from(directory).join("leaf"),
            kind: 'f',
            mode: 0o640,
            contents: PAYLOAD.to_vec(),
        });
    }
    entries.sort();
    entries
}

fn inventory(root: &Path) -> Result<Vec<Entry>, String> {
    fn visit(root: &Path, relative: &Path, entries: &mut Vec<Entry>) -> Result<(), String> {
        let current = root.join(relative);
        for child in fs::read_dir(&current).map_err(|e| format!("{}: {e}", current.display()))? {
            let child = child.map_err(|e| format!("{}: {e}", current.display()))?;
            let path = relative.join(child.file_name());
            let absolute = root.join(&path);
            let metadata =
                fs::symlink_metadata(&absolute).map_err(|e| format!("{}: {e}", absolute.display()))?;
            let (kind, contents) = if metadata.is_dir() {
                ('d', Vec::new())
            } else if metadata.is_file() {
                (
                    'f',
                    fs::read(&absolute).map_err(|e| format!("{}: {e}", absolute.display()))?,
                )
            } else {
                return Err(format!(
                    "unexpected non-file/directory: {}",
                    absolute.display()
                ));
            };
            entries.push(Entry {
                path: path.clone(),
                kind,
                mode: metadata.permissions().mode() & 0o7777,
                contents,
            });
            if kind == 'd' {
                visit(root, &path, entries)?;
            }
        }
        Ok(())
    }
    let mut entries = Vec::new();
    visit(root, Path::new(""), &mut entries)?;
    entries.sort();
    Ok(entries)
}

fn write_new(path: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap_or_else(|e| panic!("create evidence {}: {e}", path.display()));
    file.write_all(bytes)
        .unwrap_or_else(|e| panic!("write evidence {}: {e}", path.display()));
}

fn command(program: impl AsRef<OsStr>, run: &Path) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .env("TMPDIR", run.join("compiler-tmp"))
        .current_dir("/")
        .stdin(Stdio::null());
    cmd
}

fn recorded(mut cmd: Command, run: &Path, name: &str) -> Output {
    // Log only the invocation, not a Command debug dump containing environment.
    let invocation = format!(
        "program={:?}\nargs={:?}\ncwd=/\n",
        cmd.get_program(),
        cmd.get_args().collect::<Vec<_>>()
    );
    write_new(&run.join(format!("{name}.command")), invocation.as_bytes());
    let out = cmd
        .output()
        .unwrap_or_else(|e| panic!("SETUP {name}: spawn: {e}"));
    write_new(&run.join(format!("{name}.stdout")), &out.stdout);
    write_new(&run.join(format!("{name}.stderr")), &out.stderr);
    write_new(
        &run.join(format!("{name}.status")),
        format!("{:?}\n", out.status).as_bytes(),
    );
    out
}

fn extract(run: &Path, archive: &Path, destination: &Path, traced: bool) -> Command {
    let mut cmd = if traced {
        let mut cmd = command(env!("CARGO_BIN_EXE_literoot"), run);
        cmd.args(["--backend", "ptrace", "-r", "/", "/usr/bin/tar"]);
        cmd
    } else {
        command("/usr/bin/tar", run)
    };
    cmd.args(["--extract", "--same-permissions", "--no-same-owner", "--file"])
        .arg(archive)
        .arg("--directory")
        .arg(destination);
    cmd
}

fn inspect_case(
    failures: &mut Vec<String>,
    name: &str,
    out: &Output,
    directory: &Path,
    expected_stdout: &[u8],
    expected: &[Entry],
    run: &Path,
) {
    if !out.status.success() || out.stdout != expected_stdout || !out.stderr.is_empty() {
        failures.push(format!(
            "{name}: status={:?}, stdout={:?}, stderr={:?}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let actual = inventory(directory);
    write_new(
        &run.join(format!("{name}.inventory")),
        format!("{actual:#?}\n").as_bytes(),
    );
    match actual {
        Ok(actual) if actual == expected => {}
        other => failures.push(format!("{name}: expected {expected:#?}, got {other:#?}")),
    }
}

#[test]
fn tar_extract_under_root_crosses_mount() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let base = manifest.join("target/quest-tar-cross-mount");
    fs::create_dir_all(&base).expect("SETUP create checkout-owned fixture base");
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock before epoch")
        .as_nanos();
    let run = base.join(format!("run-{}-{stamp}", std::process::id()));
    fs::create_dir(&run).expect("SETUP claim new fixture directory without overwriting evidence");
    let run = fs::canonicalize(run).expect("SETUP canonical fixture path");
    let root_dev = fs::metadata("/").expect("SETUP stat /").dev();
    let data_dev = fs::metadata("/data").expect("SETUP /data mount is required").dev();
    let run_dev = fs::metadata(&run).expect("SETUP stat fixture directory").dev();
    write_new(
        &run.join("mounts.txt"),
        format!(
            "origin=/ dev={root_dev}\ndata=/data dev={data_dev}\ndestination={} dev={run_dev}\n",
            run.display()
        )
        .as_bytes(),
    );
    eprintln!("cross-mount evidence: {}", run.display());
    assert_ne!(
        root_dev, data_dev,
        "SETUP / and /data must be different filesystems"
    );
    assert_eq!(
        run_dev, data_dev,
        "SETUP fixture must live on /data's filesystem"
    );

    for directory in [
        "source/tree",
        "tar-native",
        "tar-literoot",
        "companion-native",
        "companion-literoot",
        "compiler-tmp",
    ] {
        fs::create_dir_all(run.join(directory)).expect("SETUP create fixture directories");
    }
    fs::write(run.join("source/tree/leaf"), PAYLOAD).expect("SETUP write archive member");
    fs::set_permissions(run.join("source/tree"), fs::Permissions::from_mode(0o751))
        .expect("SETUP source directory mode");
    fs::set_permissions(run.join("source/tree/leaf"), fs::Permissions::from_mode(0o640))
        .expect("SETUP source file mode");
    let archive = run.join("tiny.tar");
    let mut pack = command("/usr/bin/tar", &run);
    pack.args(["--create", "--format=ustar", "--file"])
        .arg(&archive)
        .arg("--directory")
        .arg(run.join("source"))
        .args(["--", "tree"]);
    let packed = recorded(pack, &run, "archive-create");
    assert!(
        packed.status.success() && packed.stdout.is_empty() && packed.stderr.is_empty(),
        "SETUP create archive: {packed:?}"
    );

    let c_source = run.join("companion.c");
    write_new(&c_source, COMPANION_C.as_bytes());
    let companion = run.join("dirfd-companion");
    let mut cc = command("/usr/bin/cc", &run);
    cc.args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-o"])
        .arg(&companion)
        .arg(&c_source);
    let built = recorded(cc, &run, "companion-build");
    assert!(
        built.status.success() && built.stdout.is_empty() && built.stderr.is_empty(),
        "SETUP compile C companion: {built:?}"
    );

    // Collect all four cases before asserting: an EXDEV in tar must not hide
    // the companion's directory traversal/creation result, or vice versa.
    let tar_native_dir = run.join("tar-native");
    let tar_literoot_dir = run.join("tar-literoot");
    let tar_native = recorded(
        extract(&run, &archive, &tar_native_dir, false),
        &run,
        "tar-native",
    );
    let tar_literoot = recorded(
        extract(&run, &archive, &tar_literoot_dir, true),
        &run,
        "tar-literoot",
    );
    let companion_native_dir = run.join("companion-native");
    let companion_literoot_dir = run.join("companion-literoot");
    let mut native = command(&companion, &run);
    native.arg("/").arg(&companion_native_dir);
    let companion_native = recorded(native, &run, "companion-native");
    let mut traced = command(env!("CARGO_BIN_EXE_literoot"), &run);
    traced.args(["--backend", "ptrace", "-r", "/"])
        .arg(&companion)
        .arg("/")
        .arg(&companion_literoot_dir);
    let companion_literoot = recorded(traced, &run, "companion-literoot");

    let tar_expected = expected_tree(&["tree"]);
    let companion_expected = expected_tree(&["cwd", "dirfd"]);
    let mut failures = Vec::new();
    inspect_case(
        &mut failures,
        "tar-native",
        &tar_native,
        &tar_native_dir,
        b"",
        &tar_expected,
        &run,
    );
    inspect_case(
        &mut failures,
        "tar-literoot",
        &tar_literoot,
        &tar_literoot_dir,
        b"",
        &tar_expected,
        &run,
    );
    inspect_case(
        &mut failures,
        "companion-native",
        &companion_native,
        &companion_native_dir,
        COMPANION_STDOUT,
        &companion_expected,
        &run,
    );
    inspect_case(
        &mut failures,
        "companion-literoot",
        &companion_literoot,
        &companion_literoot_dir,
        COMPANION_STDOUT,
        &companion_expected,
        &run,
    );
    write_new(&run.join("failures.txt"), failures.join("\n").as_bytes());
    assert!(
        failures.is_empty(),
        "cross-mount differential failed; evidence {}:\n{}",
        run.display(),
        failures.join("\n")
    );
}
