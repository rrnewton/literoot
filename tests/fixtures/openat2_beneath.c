#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef SYS_openat2
#define SYS_openat2 437
#endif

struct how { uint64_t flags, mode, resolve; };
enum { BENEATH = 8, IN_ROOT = 16, NO_XDEV = 1,
       NO_MAGICLINKS = 2, NO_SYMLINKS = 4, CACHED = 32 };
static unsigned rows;
static int broken;

static void setup_error(const char *what) {
    fprintf(stderr, "SETUP %s errno=%d\n", what, errno);
    broken = 1;
}

static void close_fd(int fd) {
    if (close(fd) < 0) setup_error("close");
}

static uint64_t metadata(const char *what, int fd) {
    struct stat st;
    struct statx sx;
    if (fstat(fd, &st) < 0 ||
        syscall(SYS_statx, fd, "", AT_EMPTY_PATH, STATX_INO | STATX_MNT_ID, &sx) < 0) {
        setup_error("anchor-stat-and-mount-id");
        return UINT64_MAX;
    }
    if (!(sx.stx_mask & STATX_MNT_ID)) {
        errno = ENODATA;
        setup_error("missing-mount-id");
        return UINT64_MAX;
    }
    printf("META %s dev=%ju ino=%ju mnt=%" PRIu64 "\n", what,
           (uintmax_t)st.st_dev, (uintmax_t)st.st_ino, (uint64_t)sx.stx_mnt_id);
    return (uint64_t)sx.stx_mnt_id;
}

static void hex(const unsigned char *bytes, size_t length) {
    for (size_t i = 0; i < length; ++i) printf("%02x", bytes[i]);
}

/* A successful descriptor is checked against the independently prepared host
 * fixture by the Rust oracle, then against the traced result byte for byte.
 * Numeric fd allocations and process IDs are deliberately not verdict fields.
 */
static int observe(const char *id, int dirfd, const char *name,
                   const void *how, size_t size, uint64_t flags) {
    const struct how *print_how = how;
    if ((uintptr_t)how > 4096) {
        printf("CALL %s dirfd=%d path=%s flags=%" PRIx64
               " mode=%" PRIx64 " resolve=%" PRIx64 " size=%zu\n",
               id, dirfd, (uintptr_t)name > 4096 ? name : "<fault>",
               print_how->flags, print_how->mode, print_how->resolve, size);
    } else {
        printf("CALL %s dirfd=%d path=%s how=<fault> size=%zu\n", id,
               dirfd, name, size);
    }
    errno = 0;
    int fd = (int)syscall(SYS_openat2, dirfd, name, how, size);
    int error = errno;
    ++rows;
    if (fd < 0) {
        printf("ROW %s err=%d\n", id, error);
        return -1;
    }
    struct stat st;
    int fdflags = fcntl(fd, F_GETFD);
    if (fstat(fd, &st) < 0 || fdflags < 0) {
        setup_error("result-fstat-or-fcntl");
        close_fd(fd);
        return -1;
    }
    unsigned char bytes[128];
    ssize_t length = 0;
    if (S_ISREG(st.st_mode) && !(flags & O_PATH)) {
        do { length = read(fd, bytes, sizeof(bytes)); } while (length < 0 && errno == EINTR);
        if (length < 0 || length == (ssize_t)sizeof(bytes)) {
            if (length >= 0) errno = EOVERFLOW;
            setup_error("result-read");
            close_fd(fd);
            return -1;
        }
    }
    printf("ROW %s ok dev=%ju ino=%ju type=%o fdflags=%d data=", id,
           (uintmax_t)st.st_dev, (uintmax_t)st.st_ino,
           (unsigned)(st.st_mode & S_IFMT), fdflags);
    hex(bytes, (size_t)length);
    putchar('\n');
    return fd;
}

static void call(const char *id, int dirfd, const char *name,
                 uint64_t flags, uint64_t mode, uint64_t resolve) {
    struct how how = { flags, mode, resolve };
    int fd = observe(id, dirfd, name, &how, sizeof(how), flags);
    if (fd >= 0) close_fd(fd);
}

static void parent_write(int parent, const char *name) {
    static const char payload[] = "parent-open payload\n";
    ++rows;
    if (parent < 0) {
        printf("ROW parent_write blocked=parent_exact\n");
        return;
    }
    int fd = openat(parent, name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0640);
    if (fd < 0) {
        printf("ROW parent_write err=%d\n", errno);
        return;
    }
    size_t offset = 0;
    while (offset < sizeof(payload) - 1) {
        ssize_t result = write(fd, payload + offset, sizeof(payload) - 1 - offset);
        if (result < 0 && errno == EINTR) continue;
        if (result <= 0) {
            if (result == 0) errno = EIO;
            setup_error("parent-write");
            break;
        }
        offset += (size_t)result;
    }
    close_fd(fd);
    printf("ROW parent_write ok bytes=%zu\n", offset);
}

static void matrix(int anchor, const char *output) {
    const uint64_t path_dir = O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW;
    const uint64_t read_file = O_RDONLY | O_CLOEXEC;
    struct how parent_how = { path_dir, 0, BENEATH };
    int parent = observe("parent_exact", anchor, "tree/", &parent_how,
                         sizeof(parent_how), path_dir);
    parent_write(parent, output);
    if (parent >= 0) close_fd(parent);
    call("resolve_zero", anchor, "tree/", path_dir, 0, 0);
    call("leaf", anchor, "leaf", read_file, 0, BENEATH);
    call("dotdot_inside", anchor, "sub/../leaf", read_file, 0, BENEATH);
    call("escape", anchor, "../sibling", read_file, 0, BENEATH);
    call("escape_return", anchor, "../anchor/leaf", read_file, 0, BENEATH);
    call("link_inside", anchor, "internal", read_file, 0, BENEATH);
    call("link_escape", anchor, "up", read_file, 0, BENEATH);
    call("link_absolute", anchor, "absolute", read_file, 0, BENEATH);
    call("final_nofollow", anchor, "internal", O_PATH | O_NOFOLLOW | O_CLOEXEC, 0, BENEATH);
    call("slash_follows", anchor, "tree-link/", path_dir, 0, BENEATH);
    call("slash_absolute", anchor, "absolute-tree/", path_dir, 0, BENEATH);
    call("empty", anchor, "", read_file, 0, BENEATH);
    call("missing_dotdot", anchor, "missing/../leaf", read_file, 0, BENEATH);
    call("file_dotdot", anchor, "leaf/../leaf", read_file, 0, BENEATH);
    call("directory_dot", anchor, "tree/.", path_dir, 0, BENEATH);
    call("file_slash", anchor, "leaf/", read_file, 0, BENEATH);
    call("no_symlinks", anchor, "internal", read_file, 0, BENEATH | NO_SYMLINKS);
    call("no_xdev_same", anchor, "tree/", path_dir, 0, BENEATH | NO_XDEV);
    /* Warm this exact host dentry in each invocation. Native EAGAIN stays
     * an actual errno; the traced row must match it exactly, never as success.
     */
    int warm = openat(anchor, "leaf", O_RDONLY | O_CLOEXEC);
    if (warm < 0) setup_error("cached-warm"); else close_fd(warm);
    call("cached", anchor, "leaf", read_file, 0, BENEATH | CACHED);
    call("in_root_absolute", anchor, "/leaf", read_file, 0, IN_ROOT);
    call("in_root_symlink", anchor, "absolute", read_file, 0, IN_ROOT);
    call("in_root_clamp", anchor, "../leaf", read_file, 0, IN_ROOT);
    call("bad_flags", anchor, "missing", UINT64_MAX, 0, BENEATH);
    call("bad_mode", anchor, "missing", read_file, 0644, BENEATH);
    call("both_scopes", anchor, "missing", read_file, 0, BENEATH | IN_ROOT);
    call("unknown_resolve", anchor, "missing", read_file, 0, BENEATH | (UINT64_C(1) << 63));
    struct how short_how = { read_file, 0, BENEATH };
    int fd = observe("short_how", anchor, "missing", &short_how, 16, read_file);
    if (fd >= 0) close_fd(fd);
    struct { struct how how; uint64_t extra; } extended = { { read_file, 0, BENEATH }, 1 };
    fd = observe("nonzero_extension", anchor, "missing", &extended, sizeof(extended), read_file);
    if (fd >= 0) close_fd(fd);
    extended.extra = 0;
    fd = observe("zero_extension", anchor, "leaf", &extended, sizeof(extended), read_file);
    if (fd >= 0) close_fd(fd);
    fd = observe("fault_how", anchor, "missing", (const void *)(uintptr_t)1, 24, read_file);
    if (fd >= 0) close_fd(fd);
    fd = observe("fault_path", anchor, (const char *)(uintptr_t)1, &short_how, 24, read_file);
    if (fd >= 0) close_fd(fd);
    /* Absolute BENEATH is independent of anchor eligibility and fd validity. */
    call("absolute_cycle", -1, "/c0", read_file, 0, BENEATH);
    call("absolute_long", -1, "/long", read_file, 0, BENEATH);
    call("absolute_bad_flags", -1, "/c0", UINT64_MAX, 0, BENEATH);
    call("absolute_bad_mode", -1, "/c0", read_file, 0644, BENEATH);
    call("absolute_both", -1, "/c0", read_file, 0, BENEATH | IN_ROOT);
    fd = observe("absolute_short", -1, "/c0", &short_how, 16, read_file);
    if (fd >= 0) close_fd(fd);
    call("create_escape", anchor, "../forbidden-create", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
         0640, BENEATH);
    int cwd = open(".", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (cwd < 0 || fchdir(anchor) < 0) {
        setup_error("cwd-save-or-fchdir");
    } else {
        call("cwd_leaf", AT_FDCWD, "leaf", read_file, 0, BENEATH);
        call("cwd_escape", AT_FDCWD, "../sibling", read_file, 0, BENEATH);
        if (fchdir(cwd) < 0) setup_error("cwd-restore");
    }
    if (cwd >= 0) close_fd(cwd);

    /* Reuse an actual descriptor number for a different live directory. */
    int reused = openat(anchor, "sub", O_PATH | O_DIRECTORY | O_CLOEXEC);
    int replacement = openat(anchor, "other", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (reused < 0 || replacement < 0 || dup2(replacement, reused) < 0) {
        setup_error("fd-reuse");
    } else {
        call("fd_reuse", reused, "leaf", read_file, 0, BENEATH);
    }
    if (reused >= 0) close_fd(reused);
    if (replacement >= 0) close_fd(replacement);
}

static void magic(int anchor) {
    int referent = openat(anchor, "leaf", O_RDONLY | O_CLOEXEC);
    char directory[96], name[32];
    snprintf(directory, sizeof(directory), "/proc/%jd/fd", (intmax_t)getpid());
    snprintf(name, sizeof(name), "%d", referent);
    int procfd = open(directory, O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (referent < 0 || procfd < 0) {
        setup_error("numeric-proc-fd-anchor");
    } else {
        metadata("proc-fd-anchor", procfd);
        call("magic_forbidden", procfd, name, O_RDONLY | O_CLOEXEC, 0, BENEATH | NO_MAGICLINKS);
        call("magic_beneath", procfd, name, O_RDONLY | O_CLOEXEC, 0, BENEATH);
    }
    if (procfd >= 0) close_fd(procfd);
    if (referent >= 0) close_fd(referent);
}

/* Both invocations use the same objects. Restore names even on lookup failure,
 * so the native and traced observations concern the same original leaf.
 */
static void renamed(int anchor) {
    int original = openat(anchor, "original", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (original < 0) { setup_error("rename-open-original"); return; }
    if (renameat(anchor, "original", anchor, "moved") < 0) {
        setup_error("rename-original-to-moved");
        close_fd(original);
        return;
    }
    if (renameat(anchor, "replacement", anchor, "original") < 0) {
        setup_error("rename-replacement-to-original");
        if (renameat(anchor, "moved", anchor, "original") < 0)
            setup_error("rename-restore-after-setup-failure");
        close_fd(original);
        return;
    }
    metadata("renamed-anchor", original);
    call("renamed_anchor", original, "leaf", O_RDONLY | O_CLOEXEC, 0, BENEATH);
    if (renameat(anchor, "original", anchor, "replacement") < 0)
        setup_error("rename-restore-replacement");
    if (renameat(anchor, "moved", anchor, "original") < 0)
        setup_error("rename-restore-original");
    close_fd(original);
}

static void crossing(int anchor, uint64_t anchor_mount) {
    int child = openat(anchor, "shm", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (child < 0) { setup_error("read-only-crossing-target"); return; }
    uint64_t target_mount = metadata("crossing-target", child);
    if (target_mount == UINT64_MAX || target_mount == anchor_mount) {
        errno = EXDEV;
        setup_error("prerequisite-distinct-mount-ids");
    } else {
        call("no_xdev_crossing", anchor, "shm", O_PATH | O_DIRECTORY | O_CLOEXEC,
             0, BENEATH | NO_XDEV);
    }
    close_fd(child);
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: probe MODE ANCHOR OUTPUT_OR_FD [NAME]\n");
        return 2;
    }
    int anchor;
    if (strcmp(argv[1], "inherited") == 0) {
        char *end = NULL;
        long value = strtol(argv[3], &end, 10);
        if (!end || *end || value < 0 || value > 1048576) return 2;
        anchor = (int)value;
    } else {
        anchor = open(argv[2], O_PATH | O_DIRECTORY | O_CLOEXEC);
    }
    if (anchor < 0) {
        setup_error("open-anchor");
        return 2;
    }
    uint64_t anchor_mount = metadata("anchor", anchor);
    int root = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (root < 0) setup_error("open-guest-root");
    else {
        metadata("guest-root", root);
        close_fd(root);
    }
    if (strcmp(argv[1], "matrix") == 0) matrix(anchor, argv[3]);
    else if (strcmp(argv[1], "inherited") == 0) {
        call("inherited_parent", anchor, "tree/", O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW, 0, BENEATH);
        call("inherited_escape", anchor, "../sibling", O_RDONLY | O_CLOEXEC, 0, BENEATH);
    } else if (strcmp(argv[1], "magic") == 0) magic(anchor);
    else if (strcmp(argv[1], "rename") == 0) renamed(anchor);
    else if (strcmp(argv[1], "crossing") == 0) crossing(anchor, anchor_mount);
    else if (strcmp(argv[1], "one") == 0 && argc == 5)
        call("mapped_descendant", anchor, argv[4], O_RDONLY | O_CLOEXEC, 0, BENEATH);
    else {
        fprintf(stderr, "SETUP unknown probe mode\n");
        broken = 1;
    }
    close_fd(anchor);
    printf("COUNT %u\n", rows);
    if (fflush(stdout) < 0) setup_error("stdout-flush");
    return broken ? 2 : 0;
}
