#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Both arguments are normalized absolute directory paths. The destination
 * must be strictly beneath the origin's spelling, on a different mount.
 * The harness uses origin / and a destination inside its /data fixture.
 * Files stay in the fixture for the harness to inspect; nothing is removed.
 */
static int fail(const char *variant, const char *operation, int error) {
    fprintf(stderr, "FAIL %s %s errno=%d\n", variant, operation, error);
    return -1;
}

static int normalized_absolute(const char *path) {
    if (path[0] != '/') return 0;
    const char *component = path + 1;
    while (*component != '\0') {
        const char *end = strchr(component, '/');
        size_t length = end != NULL ? (size_t)(end - component) : strlen(component);
        if (length == 0 || (length == 1 && component[0] == '.') ||
            (length == 2 && component[0] == '.' && component[1] == '.'))
            return 0;
        if (end == NULL) return 1;
        component = end + 1;
        if (*component == '\0') return 0;
    }
    return 1;
}

static int relative_destination(const char *origin, const char *destination,
                                const char **relative) {
    if (!normalized_absolute(origin) || !normalized_absolute(destination))
        return fail("arguments", "normalized-absolute-directories", EINVAL);
    size_t length = strlen(origin);
    if (length == 1) {
        *relative = destination + 1;
    } else {
        if (strncmp(origin, destination, length) != 0 || destination[length] != '/')
            return fail("arguments", "destination-beneath-origin", EINVAL);
        *relative = destination + length + 1;
    }
    if (**relative == '\0')
        return fail("arguments", "destination-strictly-beneath-origin", EINVAL);
    return 0;
}

/* On Linux, do not retry close after EINTR: the fd has already been released
 * and retrying could close an unrelated fd. Still report every close error.
 */
static int close_owned(int *fd, const char *variant, const char *operation) {
    if (*fd < 0) return 0;
    int owned = *fd;
    *fd = -1;
    if (close(owned) < 0) {
        int error = errno;
        return fail(variant, operation, error);
    }
    return 0;
}

static int write_payload(int fd, const char *variant) {
    static const char payload[] = "tar-cross-mount payload\n";
    size_t offset = 0;
    while (offset < sizeof(payload) - 1) {
        ssize_t written = write(fd, payload + offset, sizeof(payload) - 1 - offset);
        if (written < 0) {
            int error = errno;
            if (error == EINTR) continue;
            return fail(variant, "write", error);
        }
        if (written == 0) return fail(variant, "write-zero", EIO);
        offset += (size_t)written;
    }
    return 0;
}

static int create_leaf(int dirfd, const char *directory, const char *leaf,
                       const char *variant) {
    if (mkdirat(dirfd, directory, 0751) < 0) {
        int error = errno;
        return fail(variant, "mkdirat", error);
    }
    int fd = openat(dirfd, leaf, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0640);
    if (fd < 0) {
        int error = errno;
        return fail(variant, "openat-create", error);
    }
    int result = write_payload(fd, variant);
    if (close_owned(&fd, variant, "leaf-close") != 0) result = -1;
    return result;
}

static int destination_stat(int fd, const struct stat *origin,
                            struct stat *destination, const char *variant) {
    if (fstat(fd, destination) < 0) {
        int error = errno;
        return fail(variant, "destination-fstat", error);
    }
    if (destination->st_dev == origin->st_dev)
        return fail(variant, "prerequisite-distinct-mounts", EINVAL);
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: tar_cross_mount ORIGIN_DIRECTORY DESTINATION_DIRECTORY\n");
        return 2;
    }
    const char *relative = NULL;
    if (relative_destination(argv[1], argv[2], &relative) != 0) return 2;

    int origin_fd = -1;
    int data_fd = -1;
    int cwd_fd = -1;
    int result = 1;
    struct stat root_stat, origin_stat, data_stat, cwd_stat;
    umask(0);

    origin_fd = open(argv[1], O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (origin_fd < 0) {
        int error = errno;
        fail("origin", "open-directory", error);
        goto out;
    }
    if (fstat(origin_fd, &origin_stat) < 0) {
        int error = errno;
        fail("origin", "fstat", error);
        goto out;
    }
    if (stat("/", &root_stat) < 0) {
        int error = errno;
        fail("origin", "stat-root-mount", error);
        goto out;
    }
    if (origin_stat.st_dev != root_stat.st_dev) {
        fail("origin", "prerequisite-root-mount", EINVAL);
        goto out;
    }

    data_fd = openat(origin_fd, relative, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (data_fd < 0) {
        int error = errno;
        fail("dirfd", "openat-cross-mount", error);
        goto out;
    }
    if (destination_stat(data_fd, &origin_stat, &data_stat, "dirfd") != 0)
        goto out;
    if (create_leaf(data_fd, "dirfd", "dirfd/leaf", "dirfd") != 0) goto out;

    if (fchdir(origin_fd) < 0) {
        int error = errno;
        fail("cwd", "fchdir-origin", error);
        goto out;
    }
    cwd_fd = openat(AT_FDCWD, relative, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (cwd_fd < 0) {
        int error = errno;
        fail("cwd", "openat-cross-mount", error);
        goto out;
    }
    if (destination_stat(cwd_fd, &origin_stat, &cwd_stat, "cwd") != 0) goto out;
    if (cwd_stat.st_dev != data_stat.st_dev || cwd_stat.st_ino != data_stat.st_ino) {
        fail("cwd", "destination-identity", EIO);
        goto out;
    }
    if (fchdir(cwd_fd) < 0) {
        int error = errno;
        fail("cwd", "fchdir-destination", error);
        goto out;
    }
    if (create_leaf(AT_FDCWD, "cwd", "cwd/leaf", "cwd") != 0) goto out;
    result = 0;

out:
    if (close_owned(&cwd_fd, "cwd", "directory-close") != 0) result = 1;
    if (close_owned(&data_fd, "dirfd", "directory-close") != 0) result = 1;
    if (close_owned(&origin_fd, "origin", "directory-close") != 0) result = 1;
    if (result != 0) return result;
    if (fputs("dirfd: cross-mount mkdirat openat write OK\n"
              "cwd: cross-mount mkdirat openat write OK\n", stdout) == EOF) {
        int error = errno;
        fail("output", "success-write", error);
        return 1;
    }
    if (fflush(stdout) == EOF) {
        int error = errno;
        fail("output", "success-flush", error);
        return 1;
    }
    return 0;
}
