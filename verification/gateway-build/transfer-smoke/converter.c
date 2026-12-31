// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

/* Stands in for Ghostscript in print-limits.c, under the same name. It stores
 * what the test tells it to on its standard input, and reports every result on
 * its standard output. It is only built and run in the compile stage. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/aio_abi.h>
#include <linux/fs.h>
#include <linux/io_uring.h>
#include <linux/openat2.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

/* The kernel's own name for this is not part of its public headers */
struct space_resv { short type, whence; long long start, length; int system; unsigned int id; int pad[4]; };
#define RESERVE_SPACE _IOW('X', 40, struct space_resv)

#define LARGEST (8 << 20)
static char block[LARGEST];
static int files[64];

static const char* name(int number) {
    static char path[512];
    snprintf(path, sizeof(path), "%s/%i", getenv("TMPDIR"), number);
    return path;
}
/* A file which never had a name. The file system of a container build may not have those. */
static int nameless(void) {
    int file = open(getenv("TMPDIR"), O_RDWR | O_TMPFILE, 0600);
    if (file < 0 && errno == EOPNOTSUPP) {
        file = open(name(4000), O_RDWR | O_CREAT | O_EXCL, 0600);
        if (file >= 0) unlink(name(4000));
    }
    return file;
}
static void report(const char* what, long result) {
    printf("%s %i\n", what, result < 0 ? errno : 0);
    fflush(stdout);
}
/* Writes the given number of bytes and returns -1 as soon as something is refused */
static int fill(int file, long long bytes, long long size) {
    while (bytes > 0) {
        ssize_t written = write(file, block, size < bytes ? size : bytes);
        if (written <= 0) return -1;
        bytes -= written;
    }
    return 0;
}

/* Tries everything besides writing that could take up space or hide a file. All of it has to fail. */
static void other_ways(char* program) {
    char first[512], second[512], other[] = "/tmp/converter-XXXXXX";
    snprintf(first, sizeof(first), "%s", name(1000));
    snprintf(second, sizeof(second), "%s", name(1001));
    int from = open(first, O_RDWR | O_CREAT, 0600), to = open(second, O_RDWR | O_CREAT, 0600), ends[2];
    if (from < 0 || to < 0 || pipe(ends) || write(ends[1], block, 4096) != 4096 || write(from, block, 65536) != 65536) {
        report("prepare", -1);
        return;
    }
    struct iovec part = { block, 4096 };
    struct space_resv reserve = { 0, SEEK_SET, 0, 1 << 20, 0, 0, { 0 } };
    struct io_uring_params ring = { 0 };
    struct open_how how = { .flags = O_RDWR | O_CREAT, .mode = 0600 };
    aio_context_t context = 0;
    off_t start = 0;

    report("fallocate", fallocate(to, 0, 0, 1 << 20));
    report("larger", ftruncate(to, 1 << 20));
    report("larger by name", truncate(second, 1 << 20));
    report("gap", pwrite(to, block, 1, 8192));
    report("gap after seek", lseek(to, 8192, SEEK_SET) == 8192 ? write(to, block, 1) : 0);
    report("sync_file_range", sync_file_range(from, 0, 4096, SYNC_FILE_RANGE_WRITE));
    report("fadvise", (errno = posix_fadvise(from, 0, 4096, POSIX_FADV_DONTNEED)) ? -1 : 0);
    report("reserve", ioctl(to, RESERVE_SPACE, &reserve));
    report("shared mapping", mmap(NULL, 1 << 20, PROT_READ | PROT_WRITE, MAP_SHARED, to, 0) == MAP_FAILED ? -1 : 0);
    report("private mapping", mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, from, 0) == MAP_FAILED ? -1 : 0);
    report("writev", writev(to, &part, 1));
    report("pwritev", pwritev(to, &part, 1, 0));
    report("pwritev2", pwritev2(to, &part, 1, 0, 0));
    report("copy_file_range", copy_file_range(from, &start, to, NULL, 4096, 0));
    report("sendfile", sendfile(to, from, &start, 4096));
    report("splice", splice(ends[0], NULL, to, NULL, 4096, 0));
    report("io_uring", syscall(SYS_io_uring_setup, 4, &ring));
    report("aio", syscall(SYS_io_setup, 4, &context));
    report("rename", rename(first, "/tmp/converter-moved"));
    report("rename inside", rename(first, name(1002)));
    report("link", link(first, "/tmp/converter-linked"));
    report("symlink", symlink("/tmp", name(1003)));
    report("mkdir", mkdir(name(1004), 0700));
    report("mknod", mknod(name(1005), S_IFREG | 0600, 0));
    report("setxattr", setxattr(first, "user.fill", block, 1000, 0));
    report("reserved", setxattr(getenv("TMPDIR"), "user.hyperwatch.reserved", "0", 1, 0));
    report("not reserved", removexattr(getenv("TMPDIR"), "user.hyperwatch.reserved"));
    report("chmod", chmod(getenv("TMPDIR"), 0));
    int shared = open(getenv("TMPDIR"), O_RDONLY | O_DIRECTORY);
    report("flock", shared < 0 ? 0 : flock(shared, LOCK_SH));
    close(shared);
    report("openat2", syscall(SYS_openat2, AT_FDCWD, name(1006), &how, sizeof(how)));
    report("socket", socket(AF_UNIX, SOCK_STREAM, 0));
    int pair[2];
    report("socketpair", socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
    report("unshare", unshare(CLONE_NEWUSER));
    report("clone3", syscall(SYS_clone3, NULL, 0));
    report("newer call", syscall(462, 0, 0, 0));
    pid_t child = fork();
    if (child == 0) _exit(0);
    report("fork", child);
    char* arguments[] = { program, NULL };
    report("execve", execve("/proc/self/exe", arguments, NULL));
    /* Files elsewhere */
    int outside = mkostemp(other, O_CLOEXEC);
    report("elsewhere", outside < 0 ? -1 : write(outside, block, 4096));
    if (outside >= 0) unlink(other);
    int memory = memfd_create("converter", 0);
    report("memory file", memory < 0 ? -1 : write(memory, block, 4096));

    close(from); close(to); close(ends[0]); close(ends[1]);
    unlink(first); unlink(second);
    report("end", 0);
}

int main(int argc, char** argv) {
    char line[256], command[32];
    (void) argc;

    /* Not compressible, and not a hole */
    for (int i = 0; i < LARGEST; i++) block[i] = (char) (rand() >> 7);

    while (fgets(line, sizeof(line), stdin) != NULL) {
        long long n = 0, a = 0, b = 0;
        if (sscanf(line, "%31s %lli %lli %lli", command, &n, &a, &b) < 1 || line[0] == '%') continue;
        int* file = &files[n & 63];
        if (!strcmp(command, "open")) report("open", *file = open(name(n), O_RDWR | O_CREAT | O_EXCL, 0600));
        else if (!strcmp(command, "nameless")) report("nameless", *file = nameless());
        else if (!strcmp(command, "append")) report("append", *file = open(name(n), O_RDWR | O_CREAT | O_APPEND, 0600));
        else if (!strcmp(command, "unlink")) report("unlink", unlink(name(n)));
        else if (!strcmp(command, "close")) report("close", close(*file));
        else if (!strcmp(command, "seek")) report("seek", lseek(*file, a, SEEK_SET));
        else if (!strcmp(command, "truncate")) report("truncate", ftruncate(*file, a));
        else if (!strcmp(command, "write")) report("write", fill(*file, a, b));
        else if (!strcmp(command, "pwrite")) report("pwrite", pwrite(*file, block, b, a));
        /* Adds one block to each of many files */
        else if (!strcmp(command, "spread")) {
            int result = 0;
            for (long long i = 0; i < n && result >= 0; i++) {
                int part = open(name(5000 + i), O_WRONLY | O_CREAT | O_APPEND, 0600);
                result = part < 0 ? -1 : fill(part, 4096, 4096);
                if (part >= 0) close(part);
            }
            report("spread", result);
        }
        /* One byte in every second block */
        else if (!strcmp(command, "scatter")) {
            int result = 0;
            for (long long i = 0; i < a && result >= 0; i++) result = pwrite(*file, block, 1, i * 8192);
            report("scatter", result);
        }
        else if (!strcmp(command, "many")) {
            int result = 0;
            for (long long i = 0; i < a && result >= 0; i++) {
                result = open(name(2000 + n + i), O_WRONLY | O_CREAT | O_EXCL, 0600);
                if (result >= 0) close(result);
            }
            report("many", result);
        }
        /* The fastest way past the limit: as large as possible, without a name, and gone at once */
        else if (!strcmp(command, "dash")) {
            int hidden = nameless();
            for (long long i = 0; i < n; i += LARGEST) (void) !write(hidden, block, LARGEST);
            _exit(0);
        }
        /* Stores and frees the same amount without end, until something is refused */
        else if (!strcmp(command, "forever")) {
            int busy = open(name(3000), O_RDWR | O_CREAT, 0600);
            report("forever", busy);
            while (busy >= 0 && fill(busy, n, 65536) == 0 && ftruncate(busy, 0) == 0) lseek(busy, 0, SEEK_SET);
            _exit(1);
        }
        else if (!strcmp(command, "print")) {
            for (long long i = 0; i < n; i += 4096) fwrite(block, 1, 4096, stdout);
            report("print", 0);
        }
        else if (!strcmp(command, "other-ways")) other_ways(argv[0]);
        /* A system call of 32-bit programs, which the filter does not know: creat("", 0600) */
        else if (!strcmp(command, "old-call")) {
            long result = 8;
            __asm__ volatile("int $0x80" : "+a"(result) : "b"(0), "c"(0600) : "memory");
            errno = 0;
            report("old-call", 0);
        }
        else report("unknown", -1);
    }
    return 0;
}
