// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

/* Prints with the patched guacd sources, and measures from outside what the
 * conversion really allocates. run.sh builds it with small limits and with
 * those of the gateway. It never enters the gateway. */
#include "config.h"

#include "fs.h"
#include "print-job.h"
#include "rdp.h"

#include <guacamole/client.h>
#include <guacamole/protocol.h>
#include <guacamole/socket.h>
#include <guacamole/stream.h>
#include <guacamole/user.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#define KIB (UINT64_C(1) << 10)
#define MIB (UINT64_C(1) << 20)
#define LIMIT GUAC_RDP_STORAGE_PRINT_JOB
/*
 * LIMIT is for the content of the files. The file system keeps track of the
 * blocks in further blocks, some of which only appear when it writes the content
 * to the disk. Together, they must not be more than what the job has reserved.
 */
#define CHECK(value) do { if (!(value)) { \
    fprintf(stderr, "print-limits.c:%i: %s (%s)\n", __LINE__, #value, step); exit(1); } } while (0)

static guac_client* client;
static guac_user* user;
static guac_rdp_client* rdp;
static const char* step = "start";
static int small;

/*
 * The browser. A thread of its own acknowledges what it gets, as the thread
 * does which receives from the user.
 */
struct print {
    guac_rdp_print_job* job;
    char path[1024];
    pid_t pid;
    pthread_t browser;
    atomic_int acknowledging, delay, status;
};
static struct print* current;
static int output;
static off_t position;
static char heard[1 << 20], notices[4096];
static size_t heard_length, pdf_bytes;
static int ends;

static void* acknowledge(void* data) {
    struct print* print = data;
    guac_stream stream = { .data = print->job };
    while (atomic_load(&print->acknowledging)) {
        print->job->stream->ack_handler(user, &stream, "", atomic_load(&print->status));
        usleep(atomic_load(&print->delay));
    }
    return NULL;
}
/* Reads what guacd has sent since the last call */
static void receive(void) {
    static char wire[1 << 20];
    static size_t kept;
    guac_socket_flush(user->socket);
    for (;;) {
        ssize_t length = pread(output, wire + kept, sizeof(wire) - kept - 1, position);
        CHECK(length >= 0);
        if (length == 0) return;
        position += length;
        kept += length;
        wire[kept] = '\0';
        char* start = wire;
        char* end;
        /* Neither a value nor base64 contains a semicolon here */
        while ((end = strchr(start, ';')) != NULL) {
            char* value = strrchr(start, '.') + 1;
            *end = '\0';
            value = strrchr(start, ',') == NULL ? start : strchr(strrchr(start, ','), '.') + 1;
            if (!strncmp(start, "4.blob,", 7)) {
                int bytes = guac_protocol_decode_base64(value);
                pdf_bytes += bytes;
                if (heard_length + bytes < sizeof(heard)) {
                    memcpy(heard + heard_length, value, bytes);
                    heard_length += bytes;
                    heard[heard_length] = '\0';
                }
            }
            else if (!strncmp(start, "4.file,", 7)) {
                CHECK(strlen(notices) + strlen(start) + 2 < sizeof(notices));
                strcat(strcat(notices, start), "\n");
            }
            else if (!strncmp(start, "3.end,", 6)) ends++;
            start = end + 1;
        }
        kept -= start - wire;
        memmove(wire, start, kept + 1);
    }
}
static void forget(void) {
    receive();
    heard_length = pdf_bytes = 0;
    heard[0] = notices[0] = '\0';
    ends = 0;
}

/*
 * What a job has allocated, measured without the code under test: all files in
 * its folder, those which were deleted, but are still open, and the folder. The
 * content is what the same files need without the blocks of the file system.
 */
static uint64_t allocated(const char* path, pid_t pid, uint64_t* content) {
    uint64_t sum = 0, bytes = 0;
    const uint64_t block = 4096;
    ino_t known[256];
    int count = 0;
    struct stat folder, status;
    struct dirent* item;
    char fds[64];
    if (stat(path, &folder)) return 0;
    sum = (uint64_t) folder.st_blocks * 512;
    snprintf(fds, sizeof(fds), "/proc/%i/fd", (int) pid);
    for (int part = 0; part < 2; part++) {
        DIR* files = opendir(part ? fds : path);
        if (files == NULL) continue;
        while ((item = readdir(files)) != NULL) {
            if (fstatat(dirfd(files), item->d_name, &status, 0) || !S_ISREG(status.st_mode)
                    || status.st_dev != folder.st_dev || (part && status.st_nlink != 0)) continue;
            int i = 0;
            while (part && i < count && known[i] != status.st_ino) i++;
            if (part && i < count) continue;
            if (part && count < 256) known[count++] = status.st_ino;
            sum += (uint64_t) status.st_blocks * 512;
            bytes += (status.st_size + block - 1) / block * block;
        }
        closedir(files);
    }
    if (content != NULL) *content = bytes;
    return sum;
}

/*
 * The calls of guacd's sources go through these, see run.sh. The process waits
 * for an answer to its write when it is stopped, so what it has allocated then is
 * the most it ever had, unless it has freed something before.
 */
int __real_pthread_create(pthread_t*, const pthread_attr_t*, void* (*)(void*), void*);
int __real_pthread_join(pthread_t, void**);
int __real_kill(pid_t, int);
int __real_prctl(int, unsigned long, unsigned long, unsigned long, unsigned long);
static atomic_int threads;
static int refuse_thread, refuse_filter, settled;
static pthread_mutex_t stop_lock = PTHREAD_MUTEX_INITIALIZER;
static char stop_path[1024];
static uint64_t at_stop, content_at_stop;

/* Lets the file system write everything to the disk, which adds its own blocks */
static void settle(const char* path) {
    int folder = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (folder < 0) return;
    syncfs(folder);
    close(folder);
}

int __wrap_pthread_create(pthread_t* thread, const pthread_attr_t* attributes, void* (*start)(void*), void* data) {
    if (refuse_thread && --refuse_thread == 0) return EAGAIN;
    int error = __real_pthread_create(thread, attributes, start, data);
    if (!error) atomic_fetch_add(&threads, 1);
    return error;
}
/* The browser sends nothing for a job after its last output, and freeing the job waits for that first */
int __wrap_pthread_join(pthread_t thread, void** result) {
    int error = __real_pthread_join(thread, result);
    CHECK(error == 0);
    atomic_fetch_sub(&threads, 1);
    if (current != NULL && pthread_equal(thread, current->job->output_thread) && atomic_exchange(&current->acknowledging, 0))
        CHECK(pthread_join(current->browser, NULL) == 0);
    return error;
}
int __wrap_kill(pid_t pid, int number) {
    pthread_mutex_lock(&stop_lock);
    if (number == SIGKILL && stop_path[0]) {
        if (settled) settle(stop_path);
        uint64_t content, now = allocated(stop_path, pid, &content);
        if (now > at_stop) {
            at_stop = now;
            content_at_stop = content;
        }
    }
    pthread_mutex_unlock(&stop_lock);
    return __real_kill(pid, number);
}
int __wrap_prctl(int option, unsigned long a, unsigned long b, unsigned long c, unsigned long d) {
    if (refuse_filter && option == PR_SET_NO_NEW_PRIVS) {
        errno = EINVAL;
        return -1;
    }
    return __real_prctl(option, a, b, c, d);
}

static int count(const char* path) {
    int found = 0;
    DIR* folder = opendir(path);
    CHECK(folder != NULL);
    while (readdir(folder) != NULL) found++;
    closedir(folder);
    return found;
}
#define ROOT_IS_EMPTY() CHECK(count(GUAC_RDP_STORAGE_ROOT) == 2)

static struct print* begin(void) {
    struct print* print = calloc(1, sizeof(struct print));
    forget();
    /* guacd holds this lock while it handles what the guest prints */
    pthread_mutex_lock(&rdp->message_lock);
    guac_rdp_print_job* job = print->job = guac_rdp_print_job_alloc(user, NULL);
    pthread_mutex_unlock(&rdp->message_lock);
    if (job == NULL) {
        free(print);
        receive();
        return NULL;
    }
    CHECK(job->storage.reserved == GUAC_RDP_STORAGE_PRINT_RESERVED);
    snprintf(print->path, sizeof(print->path), "%s", job->storage_path);
    print->pid = job->filter_pid;
    pthread_mutex_lock(&stop_lock);
    strcpy(stop_path, print->path);
    at_stop = content_at_stop = 0;
    pthread_mutex_unlock(&stop_lock);
    atomic_store(&print->acknowledging, 1);
    atomic_store(&print->delay, 200);
    atomic_store(&print->status, GUAC_PROTOCOL_STATUS_SUCCESS);
    CHECK(pthread_create(&print->browser, NULL, acknowledge, print) == 0);
    current = print;
    return print;
}
/* Sends a part of the document and returns whether the job still takes it */
static int say(struct print* print, const char* format, ...) {
    char text[4096];
    va_list values;
    va_start(values, format);
    int length = vsnprintf(text, sizeof(text), format, values);
    va_end(values);
    CHECK(length < (int) sizeof(text));
    pthread_mutex_lock(&rdp->message_lock);
    int written = guac_rdp_print_job_write(print->job, text, length);
    pthread_mutex_unlock(&rdp->message_lock);
    return written >= 0;
}
static int finished(struct print* print) {
    pthread_mutex_lock(&print->job->state_lock);
    int result = print->job->finished;
    pthread_mutex_unlock(&print->job->state_lock);
    return result;
}
static double now(void) {
    struct timespec time;
    clock_gettime(CLOCK_MONOTONIC, &time);
    return time.tv_sec + time.tv_nsec / 1e9;
}
/* Waits for a line of the stand-in converter. Returns 0 if the job ends instead. */
static int hear(struct print* print, const char* line) {
    char expected[128];
    snprintf(expected, sizeof(expected), "%s\n", line);
    double end = now() + 120;
    for (;;) {
        int over = finished(print);
        receive();
        /* A PDF also contains zero bytes */
        char* found = memmem(heard, heard_length, expected, strlen(expected));
        if (found != NULL) {
            heard_length -= found + strlen(expected) - heard;
            memmove(heard, found + strlen(expected), heard_length + 1);
            return 1;
        }
        if (over) return 0;
        if (now() > end) fprintf(stderr, "waiting for %s, got %.200s\n", line, heard);
        CHECK(now() <= end);
        usleep(500);
    }
}
#define DO(print, answer, ...) do { CHECK(say(print, __VA_ARGS__)); CHECK(hear(print, answer)); } while (0)
/* Ends the document. Nothing of the job may be left. */
static void end(struct print* print) {
    char path[1024];
    strcpy(path, print->path);
    pid_t pid = print->pid;
    pthread_mutex_lock(&rdp->message_lock);
    guac_rdp_print_job_free(print->job);
    pthread_mutex_unlock(&rdp->message_lock);
    CHECK(!atomic_load(&print->acknowledging) && atomic_load(&threads) == 0);
    CHECK(access(path, F_OK) != 0 && __real_kill(pid, 0) != 0);
    current = NULL;
    free(print);
    receive();
}
/* The converter gets no answer to its last command, because the job was stopped at the limit */
static void stopped(struct print* print) {
    double limit = now() + 120;
    while (!finished(print)) {
        CHECK(now() < limit);
        usleep(500);
    }
    end(print);
    CHECK(strstr(notices, GUAC_RDP_PRINT_JOB_TOO_LARGE));
    CHECK(content_at_stop <= LIMIT && at_stop <= GUAC_RDP_STORAGE_PRINT_RESERVED);
}
static void fine(struct print* print) {
    end(print);
    CHECK(strstr(notices, "15.application/pdf") && !strstr(notices, "hyperwatch") && ends == 1);
}
static uint64_t holds(struct print* print) {
    return allocated(print->path, print->pid, NULL);
}
static void result(const char* name, uint64_t content, uint64_t space) {
    printf("%-34s content %9llu of %llu, on the disk %9llu of %llu\n", name, (unsigned long long) content,
        (unsigned long long) LIMIT, (unsigned long long) space, (unsigned long long) GUAC_RDP_STORAGE_PRINT_RESERVED);
    fflush(stdout);
}
/* The job has exactly this much content now, and no more than it may on the disk */
static void check_full(struct print* print, uint64_t expected) {
    uint64_t content, space = allocated(print->path, print->pid, &content);
    CHECK(content == expected && space <= GUAC_RDP_STORAGE_PRINT_RESERVED);
    if (settled) {
        settle(print->path);
        CHECK(allocated(print->path, print->pid, &content) <= GUAC_RDP_STORAGE_PRINT_RESERVED && content == expected);
    }
}

static void limits(void) {
    const long long all = LIMIT;
    struct print* print;
    settled = 1;

    step = "exactly the limit, in one file";
    print = begin();
    DO(print, "open 0", "%%!PS\n%%%%Title: EXACT\nopen 0\n");
    DO(print, "write 0", "write 0 %lli 65536\n", all);
    check_full(print, LIMIT);
    result(step, LIMIT, holds(print));
    /* What is there can be written again, but one more byte is too much */
    DO(print, "pwrite 0", "pwrite 0 0 1048576\n");
    DO(print, "pwrite 0", "pwrite 0 %lli 100\n", all - 100);
    say(print, "write 0 1 1\n");
    stopped(print);
    CHECK(content_at_stop == LIMIT);
    result("one byte above the limit", content_at_stop, at_stop);

    step = "one allocation above the limit";
    print = begin();
    DO(print, "open 0", "open 0\n");
    DO(print, "write 0", "write 0 %lli 65536\n", all - 4096);
    say(print, "write 0 8192 8192\n");
    stopped(print);
    CHECK(content_at_stop == LIMIT - 4096);
    result(step, content_at_stop, at_stop);

    step = "a single write above the limit";
    print = begin();
    DO(print, "open 0", "open 0\n");
    say(print, "pwrite 0 0 %lli\n", all + 1 > (8 << 20) ? (long long) 8 << 20 : all + 1);
    if (small) { stopped(print); CHECK(content_at_stop == 0); }
    else { CHECK(hear(print, "pwrite 0")); fine(print); }

    step = "several files at the same time";
    for (int deleted = 0; deleted < 3; deleted++) {
        print = begin();
        for (int i = 0; i < 8; i++) {
            if (deleted == 2) DO(print, "nameless 0", "nameless %i\n", i);
            else DO(print, "open 0", "open %i\n", i);
            if (deleted == 1) DO(print, "unlink 0", "unlink %i\n", i);
        }
        for (int part = 0; part < 4; part++)
            for (int i = 0; i < 8; i++) DO(print, "write 0", "write %i %lli 16384\n", i, all / 32);
        check_full(print, LIMIT);
        say(print, "write 3 1 1\n");
        stopped(print);
        CHECK(content_at_stop == LIMIT);
        result(deleted == 0 ? "8 files" : deleted == 1 ? "8 files, deleted but open" : "8 files which never had a name", content_at_stop, at_stop);
    }

    step = "rapid file and immediate exit";
    for (int i = 0; i < 10; i++) {
        print = begin();
        say(print, "dash %lli\n", all + (long long) MIB);
        stopped(print);
        if (i == 0) result(step, content_at_stop, at_stop);
    }

    step = "space which is free again";
    print = begin();
    DO(print, "open 0", "open 0\n");
    DO(print, "write 0", "write 0 %lli 65536\n", all);
    DO(print, "truncate 0", "truncate 0 0\n");
    DO(print, "seek 0", "seek 0 0\n");
    DO(print, "write 0", "write 0 %lli 65536\n", all / 2);
    DO(print, "open 0", "open 1\n");
    DO(print, "write 0", "write 1 %lli 65536\n", all / 2);
    DO(print, "unlink 0", "unlink 0\n");
    DO(print, "close 0", "close 0\n");
    DO(print, "append 0", "append 2\n");
    DO(print, "write 0", "write 2 %lli 65536\n", all / 2);
    check_full(print, LIMIT);
    fine(print);

    /* Files of five blocks which are all in different places need another block each */
    step = "bookkeeping of the file system";
    print = begin();
    const int files = GUAC_RDP_STORAGE_ENTRIES - 10;
    for (int part = 0; part < 4; part++) {
        DO(print, "spread 0", "spread %i\n", files);
        settle(print->path);
    }
    DO(print, "open 0", "open 0\n");
    DO(print, "write 0", "write 0 %lli 65536\n", all - files * 6LL * 4096);
    DO(print, "spread 0", "spread %i\n", files);
    say(print, "write 0 %lli 4096\n", all);
    stopped(print);
    /* Nearly all of the storage is in use, so this really was the most */
    CHECK(at_stop > GUAC_RDP_STORAGE_PRINT_RESERVED - GUAC_RDP_STORAGE_PRINT_RESERVED / 20);
    result(step, content_at_stop, at_stop);

    step = "number of files";
    print = begin();
    DO(print, "many 0", "many 0 %i\n", GUAC_RDP_STORAGE_ENTRIES);
    say(print, "many 1000000 1\n");
    stopped(print);
    settled = 0;
}

/* Whatever else a program could do is refused, and it goes on */
static void other_ways(void) {
    step = "other ways to take up space";
    struct print* print = begin();
    CHECK(say(print, "other-ways\n") && hear(print, "end 0"));
    receive();
    end(print);
    print = begin();
    say(print, "other-ways\n");
    char line[64];
    static const char* const ways[] = { "fallocate", "larger", "larger by name", "gap", "gap after seek", "sync_file_range", "fadvise", "reserve", "shared mapping", "private mapping", "writev", "pwritev", "pwritev2",
        "copy_file_range", "sendfile", "splice", "io_uring", "aio", "rename", "rename inside", "link", "symlink", "mkdir", "mknod",
        "setxattr", "reserved", "not reserved", "chmod", "flock", "openat2", "socket", "socketpair", "unshare", "clone3", "newer call", "fork", "execve", "elsewhere",
        "memory file" };
    for (size_t i = 0; i < sizeof(ways) / sizeof(ways[0]); i++) {
        double limit = now() + 60;
        char* found;
        snprintf(line, sizeof(line), "%s ", ways[i]);
        while ((found = strstr(heard, line)) == NULL || strchr(found, '\n') == NULL) {
            CHECK(!strstr(heard, "prepare") && now() < limit);
            usleep(500);
            receive();
        }
        while (found > heard && found[-1] != '\n') found = strstr(found + 1, line);
        step = ways[i];
        CHECK(atoi(found + strlen(line)) != 0);
    }
    CHECK(hear(print, "end 0"));
    check_full(print, 0);
    DO(print, "open 0", "open 0\n");
    DO(print, "write 0", "write 0 65536 4096\n");
    fine(print);
    CHECK(access("/tmp/converter-moved", F_OK) != 0 && access("/tmp/converter-linked", F_OK) != 0);

    step = "system calls of 32-bit programs";
    print = begin();
    say(print, "old-call\n");
    CHECK(!hear(print, "old-call 0"));
    end(print);
    ROOT_IS_EMPTY();
}

/* Reserves storage for another session, without using it */
static guac_rdp_storage* other(int number, uint64_t bytes) {
    char path[256];
    guac_rdp_storage* storage = calloc(1, sizeof(guac_rdp_storage));
    snprintf(path, sizeof(path), GUAC_RDP_STORAGE_ROOT "/other-%i-%i", (int) getpid(), number);
    CHECK(guac_rdp_storage_open(storage, path) == 0);
    if (guac_rdp_storage_reserve(storage, bytes, bytes) == 0) return storage;
    guac_rdp_storage_close(storage);
    rmdir(path);
    free(storage);
    return NULL;
}
static void leave(guac_rdp_storage* storage, int number) {
    char path[256];
    snprintf(path, sizeof(path), GUAC_RDP_STORAGE_ROOT "/other-%i-%i", (int) getpid(), number);
    CHECK(rmdir(path) == 0);
    guac_rdp_storage_close(storage);
    free(storage);
}
static void shared_storage(void) {
    step = "shared storage which is nearly full";
    /* Exactly the room for one more job */
    uint64_t rest = GUAC_RDP_STORAGE_TOTAL - GUAC_RDP_STORAGE_PRINT_RESERVED;
    guac_rdp_storage* taken = other(0, rest);
    CHECK(taken != NULL);
    struct print* print = begin();
    CHECK(print != NULL);
    DO(print, "open 0", "open 0\n");
    DO(print, "write 0", "write 0 %lli 65536\n", (long long) LIMIT);
    /* Neither a session nor another job gets anything of it meanwhile, and the job gets nothing of theirs */
    CHECK(other(1, 1) == NULL && taken->reserved == rest);
    CHECK(count(GUAC_RDP_STORAGE_ROOT) == 4);
    say(print, "write 0 1 1\n");
    stopped(print);
    CHECK(taken->reserved == rest);
    leave(taken, 0);

    /* One byte less is not enough. The refusal is not the one for a job that is too large. */
    taken = other(0, rest + 1);
    CHECK(taken != NULL && begin() == NULL);
    CHECK(strstr(notices, GUAC_RDP_PRINT_JOB_REFUSED) && !strstr(notices, GUAC_RDP_PRINT_JOB_TOO_LARGE));
    leave(taken, 0);
    ROOT_IS_EMPTY();
}

/* Another process with its own browser, as guacd has one for each session */
static void separate(void) {
    char name[] = "/tmp/print-limits-XXXXXX";
    CHECK((output = mkostemp(name, O_CLOEXEC)) >= 0 && unlink(name) == 0);
    position = 0;
    user->socket = guac_socket_open(fcntl(output, F_DUPFD_CLOEXEC, 0));
    forget();
}
static void all_ended(pid_t* children, int number) {
    int status;
    for (int i = 0; i < number; i++) CHECK(waitpid(children[i], &status, 0) == children[i] && status == 0);
}
static void simultaneous(void) {
    step = "simultaneous jobs";
    enum { MOST = 3 };
    const uint64_t rest = GUAC_RDP_STORAGE_TOTAL - MOST * GUAC_RDP_STORAGE_PRINT_RESERVED;
    pid_t children[MOST];
    int ready[2], go[2];
    char byte;
    guac_rdp_storage* taken = other(0, rest);
    CHECK(taken != NULL && pipe2(ready, O_CLOEXEC) == 0 && pipe2(go, O_CLOEXEC) == 0);
    signal(SIGCHLD, SIG_DFL);
    for (int i = 0; i < MOST; i++) {
        if ((children[i] = fork()) == 0) {
            signal(SIGCHLD, SIG_IGN);
            close(go[1]);
            separate();
            struct print* print = begin();
            CHECK(print != NULL);
            DO(print, "open 0", "open 0\n");
            DO(print, "unlink 0", "unlink 0\n");
            DO(print, "write 0", "write 0 %lli 32768\n", (long long) LIMIT);
            check_full(print, LIMIT);
            CHECK(write(ready[1], "x", 1) == 1);
            CHECK(read(go[0], &byte, 1) == 0);
            /* Only one of them wants more, which does not matter to the others */
            if (i == 1) {
                say(print, "write 0 1 1\n");
                stopped(print);
            }
            else {
                DO(print, "pwrite 0", "pwrite 0 0 4096\n");
                fine(print);
            }
            _exit(0);
        }
    }
    for (int i = 0; i < MOST; i++) CHECK(read(ready[0], &byte, 1) == 1);
    /* All of them are full now, so there is no room for another one */
    CHECK(begin() == NULL && strstr(notices, GUAC_RDP_PRINT_JOB_REFUSED));
    result("3 jobs at the same time, each", LIMIT, LIMIT);
    close(go[0]); close(go[1]); close(ready[0]); close(ready[1]);
    all_ended(children, MOST);
    leave(taken, 0);
    ROOT_IS_EMPTY();
    signal(SIGCHLD, SIG_IGN);
}

/* Random steps, compared with a simple model after each of them */
static uint64_t at_most;
static uint64_t random_job(unsigned int* seed) {
    struct print* print = begin();
    CHECK(print != NULL);
    uint64_t size[6] = { 0 }, most = 0;
    int open[6] = { 0 }, next = 0, number[6];
    for (int turn = 0; turn < 60; turn++) {
        int i = rand_r(seed) % 6, action = rand_r(seed) % 8;
        if (!open[i]) {
            number[i] = i;
            if (rand_r(seed) % 2) DO(print, "nameless 0", "nameless %i\n", i);
            else {
                DO(print, "open 0", "open %i\n", i);
                /* The name can be used again */
                DO(print, "unlink 0", "unlink %i\n", i);
            }
            open[i] = 1;
            size[i] = 0;
            next++;
        }
        else if (action == 0) {
            DO(print, "close 0", "close %i\n", number[i]);
            open[i] = 0;
            size[i] = 0;
        }
        else if (action == 1) {
            size[i] = size[i] / 2 / 4096 * 4096;
            DO(print, "truncate 0", "truncate %i %llu\n", number[i], (unsigned long long) size[i]);
            DO(print, "seek 0", "seek %i %llu\n", number[i], (unsigned long long) size[i]);
        }
        else {
            uint64_t bytes = (rand_r(seed) % (LIMIT / 4096 / 3) + 1) * 4096, sum = bytes;
            for (int k = 0; k < 6; k++) sum += size[k];
            CHECK(say(print, "write %i %llu %i\n", number[i], (unsigned long long) bytes, 4096 << rand_r(seed) % 5));
            if (!hear(print, "write 0")) {
                /* Only what does not fit is refused */
                CHECK(sum > LIMIT);
                stopped(print);
                return content_at_stop;
            }
            CHECK(sum <= LIMIT);
            size[i] += bytes;
        }
        uint64_t held, expected = 0;
        if (rand_r(seed) % 8 == 0) settle(print->path);
        allocated(print->path, print->pid, &held);
        for (int k = 0; k < 6; k++) expected += size[k];
        CHECK(held == expected && held <= LIMIT && holds(print) <= GUAC_RDP_STORAGE_PRINT_RESERVED);
        if (holds(print) > at_most) at_most = holds(print);
        if (held > most) most = held;
    }
    fine(print);
    return most;
}
static void under_load(void) {
    step = "repeated jobs under load";
    pid_t children[4], busy[8];
    signal(SIGCHLD, SIG_DFL);
    for (int i = 0; i < 8; i++) {
        if ((busy[i] = fork()) == 0) {
            /* They must not go on if a check fails */
            __real_prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
            for (;;);
        }
    }
    for (int i = 0; i < (small ? 3 : 2); i++) {
        if ((children[i] = fork()) == 0) {
            signal(SIGCHLD, SIG_IGN);
            separate();
            unsigned int seed = 139 + i;
            uint64_t most = 0;
            for (int turn = 0; turn < (small ? 25 : 6); turn++) {
                uint64_t peak = random_job(&seed);
                if (peak > most) most = peak;
            }
            result("random jobs under load, highest", most, at_most);
            _exit(0);
        }
    }
    all_ended(children, small ? 3 : 2);
    int status;
    for (int i = 0; i < 8; i++) CHECK(__real_kill(busy[i], SIGKILL) == 0 && waitpid(busy[i], &status, 0) == busy[i]);
    signal(SIGCHLD, SIG_IGN);
    ROOT_IS_EMPTY();
}

/* The threads of a job, the browser and the end of the job in every order */
static void threads_and_ends(void) {
    struct print* print;
    int descriptors = count("/proc/self/fd"), tasks = count("/proc/self/task");

    step = "late acknowledgements";
    print = begin();
    atomic_store(&print->delay, 100000);
    DO(print, "print 0", "print 40000\n");
    fine(print);
    CHECK(pdf_bytes > 40000);

    step = "end while the browser acknowledges";
    for (int i = 0; i < 60; i++) {
        print = begin();
        atomic_store(&print->delay, i % 3 * 50);
        say(print, "%%!PS\nprint 8192\n");
        fine(print);
        CHECK(pdf_bytes >= 8192);
    }

    step = "jobs without content";
    for (int i = 0; i < 60; i++) {
        print = begin();
        if (i % 2) usleep(i * 50);
        end(print);
        CHECK(!strstr(notices, "hyperwatch"));
    }

    step = "browser cancels the conversion";
    for (int i = 0; i < 20; i++) {
        print = begin();
        say(print, "print 100000000\n");
        usleep(i * 400);
        atomic_store(&print->status, GUAC_PROTOCOL_STATUS_CLIENT_FORBIDDEN);
        double limit = now() + 30;
        while (!finished(print)) { CHECK(now() < limit); usleep(200); }
        end(print);
        CHECK(!strstr(notices, "hyperwatch"));
    }

    /* The process is in the middle of a write or waits for its answer */
    step = "session ends during the conversion";
    for (int i = 0; i < 40; i++) {
        print = begin();
        if (i % 4) DO(print, "forever 0", "forever 2000000\n");
        else say(print, "forever 2000000\n");
        usleep(i * 200);
        guac_rdp_print_job_kill(print->job);
        end(print);
        CHECK(!strstr(notices, "hyperwatch"));
        ROOT_IS_EMPTY();
    }

    step = "a job which cannot start";
    for (int number = 1; number <= 3; number++) {
        if (number < 3) refuse_thread = number;
        else refuse_filter = 1;
        CHECK(begin() == NULL && refuse_thread == 0);
        refuse_filter = 0;
        CHECK(strstr(notices, GUAC_RDP_PRINT_JOB_REFUSED));
        CHECK(atomic_load(&threads) == 0);
        ROOT_IS_EMPTY();
    }

    step = "threads and file descriptors";
    CHECK(atomic_load(&threads) == 0 && count("/proc/self/task") == tasks && count("/proc/self/fd") == descriptors);
}

/* Without guacd nobody answers any more. The converter must not go on then. */
static void guacd_ends(void) {
    step = "guacd is killed during the conversion";
    pid_t* converter = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(converter != MAP_FAILED);
    signal(SIGCHLD, SIG_DFL);
    pid_t guacd = fork();
    if (guacd == 0) {
        signal(SIGCHLD, SIG_IGN);
        separate();
        struct print* print = begin();
        *converter = print->pid;
        DO(print, "forever 0", "forever 2000000\n");
        __real_kill(getpid(), SIGKILL);
    }
    int status;
    CHECK(waitpid(guacd, &status, 0) == guacd && WIFSIGNALED(status));
    char state[64];
    snprintf(state, sizeof(state), "/proc/%i/exe", (int) *converter);
    double limit = now() + 10;
    char target[256];
    while (readlink(state, target, sizeof(target)) > 0) { CHECK(now() < limit); usleep(500); }
    signal(SIGCHLD, SIG_IGN);
    munmap(converter, 4096);
    /* The supervisor of the gateway removes the folder */
    DIR* root = opendir(GUAC_RDP_STORAGE_ROOT);
    struct dirent* item;
    int found = 0;
    while ((item = readdir(root)) != NULL) {
        char path[512];
        if (strncmp(item->d_name, ".print-", 7)) continue;
        found++;
        snprintf(path, sizeof(path), GUAC_RDP_STORAGE_ROOT "/%s/3000", item->d_name);
        CHECK(unlink(path) == 0);
        *strrchr(path, '/') = '\0';
        CHECK(rmdir(path) == 0);
    }
    closedir(root);
    CHECK(found == 1);
}

/* The program that the gateway really uses */
static void ghostscript(const char* name, int fits, const char* document) {
    step = name;
    double start = now();
    struct print* print = begin();
    CHECK(print != NULL);
    say(print, "%%!PS\n%%%%Title: %s\n%s\n", name, document);
    if (fits) {
        fine(print);
        return;
    }
    while (!finished(print) && now() < start + 120) {
        uint64_t content;
        CHECK(allocated(print->path, print->pid, &content) <= GUAC_RDP_STORAGE_PRINT_RESERVED && content <= LIMIT);
        usleep(1000);
    }
    stopped(print);
    CHECK(strstr(notices, name));
    result(name, content_at_stop, at_stop);
}
static void documents(void) {
    static const char page[] = "/Helvetica findfont 20 scalefont setfont 72 72 moveto (Hello) show showpage";
    ghostscript("SMALL", 1, page);
    CHECK(pdf_bytes > 1000 && !strncmp(heard, "%PDF-", 5) && strstr(notices, "9.SMALL.pdf"));

    /* Random pixels cannot be compressed, and no page is like another one. So the conversion has to store them all. */
    ghostscript("LARGE", 0, "/s 60000 string def\n<< /ColorImageFilter /FlateEncode /AutoFilterColorImages false >> setdistillerparams\n"
        "0 1 59999 { s exch rand 255 and put } for 0 1 100000 { /n exch def s 0 n 255 and put s 1 n -8 bitshift 255 and put "
        "1000 1000 8 [1000 0 0 1000 0 0] { s } false 3 colorimage showpage } for");
    ghostscript("SMALL", 1, page);
    /* As fast as possible, into one file and into twenty at the same time */
    ghostscript("FAST", 0, "/s 65000 string def (t) (w) .tempfile exch pop { dup s writestring } loop");
    ghostscript("MANY", 0, "/s 65000 string def /f [ 1 1 20 { pop null (w+) .tempfile exch pop } for ] def { f { s writestring } forall } loop");
    ghostscript("SMALL", 1, page);
    ROOT_IS_EMPTY();
}

int main(void) {
    /* run.sh looks for this line */
    puts("started");
    fflush(stdout);
    signal(SIGPIPE, SIG_IGN);
    signal(SIGCHLD, SIG_IGN);
    small = LIMIT < 64 * MIB;
    CHECK(mkdir(GUAC_RDP_STORAGE_ROOT, 0700) == 0);

    client = guac_client_alloc();
    user = guac_user_alloc();
    rdp = calloc(1, sizeof(guac_rdp_client));
    CHECK(client != NULL && user != NULL && rdp != NULL);
    pthread_mutexattr_t recursive;
    pthread_mutexattr_init(&recursive);
    pthread_mutexattr_settype(&recursive, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&rdp->message_lock, &recursive);
    client->data = rdp;
    user->client = client;
    user->owner = 1;
    separate();
    CHECK(guac_client_add_user(client, user, 0, NULL) == 0);

    /* The stand-in for Ghostscript has the same name in this folder */
    char* path = strdup(getenv("PATH"));
    char with[4096];
    snprintf(with, sizeof(with), "%s:%s", CONVERTER_FOLDER, path);
    CHECK(setenv("PATH", with, 1) == 0);
    threads_and_ends();
    limits();
    other_ways();
    shared_storage();
    simultaneous();
    under_load();
    guacd_ends();

    CHECK(setenv("PATH", path, 1) == 0);
    free(path);
    documents();

    step = "end";
    CHECK(rmdir(GUAC_RDP_STORAGE_ROOT) == 0);
    puts("PASS");
    return 0;
}
