// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

/* Runs the patched guacd sources against a real folder with small limits. It
 * is only built and run in the compile stage, and never enters the gateway. */
#include "config.h"

#include "download.h"
#include "fs.h"
#include "print-job.h"
#include "rdp.h"
#include "upload.h"

#include <guacamole/client.h>
#include <guacamole/protocol.h>
#include <guacamole/socket.h>
#include <guacamole/stream.h>
#include <guacamole/user.h>
#include <winpr/file.h>
#include <winpr/nt.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define MIB (1 << 20)
#define CHECK(value) do { if (!(value)) { \
    fprintf(stderr, "storage-limits.c:%i: %s\n", __LINE__, #value); exit(1); } } while (0)

static guac_client* client;
static guac_user* user;
static guac_rdp_client* rdp;
static int output;
static char block[MIB];

/* What the folder really takes up, measured without the code under test */
static uint64_t measured;
static int entries;
static int measure_item(const char* path, const struct stat* status, int type, struct FTW* position) {
    (void) path; (void) type;
    if (position->level > 0) {
        entries++;
        if (S_ISREG(status->st_mode)) measured += (uint64_t) status->st_blocks * 512;
    }
    return 0;
}
static uint64_t disk(const char* path) {
    measured = 0; entries = 0;
    CHECK(nftw(path, measure_item, 32, FTW_PHYS) == 0);
    return measured;
}
static int remove_item(const char* path, const struct stat* status, int type, struct FTW* position) {
    (void) status; (void) type; (void) position;
    return remove(path);
}
static void discard(guac_rdp_fs* fs) {
    char path[256];
    snprintf(path, sizeof(path), "%s", fs->drive_path);
    guac_rdp_fs_free(fs);
    CHECK(nftw(path, remove_item, 32, FTW_PHYS | FTW_DEPTH) == 0);
}

static guac_rdp_fs* session(const char* name) {
    char path[256];
    snprintf(path, sizeof(path), GUAC_RDP_STORAGE_ROOT "/%s", name);
    return guac_rdp_fs_alloc(client, path, 1, 0, 0);
}
static int create(guac_rdp_fs* fs, const char* path) {
    return guac_rdp_fs_open(fs, path, GENERIC_READ | GENERIC_WRITE, 0, FILE_OVERWRITE_IF, 0);
}
/* Writes until refused and returns the error. The content is only a byte per block if sparse. */
static int fill(guac_rdp_fs* fs, int file, int sparse) {
    uint64_t offset = 0;
    for (;;) {
        int written = guac_rdp_fs_write(fs, file, offset, block, sparse ? 1 : 65536);
        if (written < 0) return written;
        offset += sparse ? 8192 : written;
        CHECK(offset < 64 * MIB);
    }
}
/* ext4 may add a block for a scattered file later, which the cost of the entry covers */
static void consistent(guac_rdp_fs* fs) {
    uint64_t bytes = disk(fs->drive_path);
    CHECK(bytes <= fs->used && fs->used <= bytes + (uint64_t) entries * GUAC_RDP_STORAGE_ENTRY_COST);
    CHECK(fs->used <= GUAC_RDP_STORAGE_SESSION && fs->used <= fs->storage.reserved);
}

/* What guacd sent to the browser since the last call */
static char* sent(void) {
    static char text[4 * MIB];
    static off_t position;
    guac_socket_flush(user->socket);
    ssize_t length = pread(output, text, sizeof(text) - 1, position);
    CHECK(length >= 0 && length < (ssize_t) sizeof(text) - 1);
    position += length;
    text[length] = '\0';
    return text;
}

static void one_session(void) {
    guac_rdp_fs* first = session("first");
    guac_rdp_fs* second = session("second");
    guac_rdp_fs_info info;

    for (int sparse = 0; sparse < 2; sparse++) {
        int file = create(first, "\\large.bin");
        CHECK(file >= 0);
        CHECK(fill(first, file, sparse) == GUAC_RDP_FS_ENOSPC);
        CHECK(guac_rdp_fs_get_status(GUAC_RDP_FS_ENOSPC) == STATUS_DISK_FULL);
        CHECK(guac_rdp_fs_get_status(GUAC_RDP_FS_ESHARED) == STATUS_DISK_FULL);
        consistent(first);
        CHECK(first->used > GUAC_RDP_STORAGE_SESSION - 128 * 1024);
        CHECK(first->files[file].incomplete);
        CHECK(guac_rdp_fs_get_info(first, &info) == 0);
        CHECK(info.blocks_total == 1024 && info.blocks_available * 4096ull == GUAC_RDP_STORAGE_SESSION - first->used);

        /* The other session does not notice anything */
        int other = create(second, "\\other.bin");
        CHECK(guac_rdp_fs_write(second, other, 0, block, MIB) == MIB);
        consistent(second);
        guac_rdp_fs_close(second, other);

        /* A deleted file counts until it is closed, and then gives everything back */
        CHECK(guac_rdp_fs_delete(first, file) == 0);
        CHECK(create(first, "\\none.txt") == GUAC_RDP_FS_ENOSPC || guac_rdp_fs_write(first, file, 0, block, 65536) == GUAC_RDP_FS_ENOSPC);
        CHECK(first->used > GUAC_RDP_STORAGE_SESSION - 128 * 1024);
        guac_rdp_fs_close(first, file);
        CHECK(first->used <= GUAC_RDP_STORAGE_ENTRY_COST);
        CHECK(first->storage.reserved <= 2 * GUAC_RDP_STORAGE_STEP);
    }

    /* The ID of a closed file is not usable any more */
    int file = create(first, "\\closed.txt");
    guac_rdp_fs_close(first, file);
    CHECK(guac_rdp_fs_write(first, file, 0, block, 1) == GUAC_RDP_FS_EINVAL);
    CHECK(guac_rdp_fs_get_file(first, file) == NULL);
    guac_rdp_fs_close(first, file);

    /* Many small files and folders are limited as well */
    char path[64];
    int count = 0, result;
    do {
        snprintf(path, sizeof(path), "\\entry-%i", count++);
        result = guac_rdp_fs_open(first, path, GENERIC_READ, 0, FILE_CREATE, count % 2 ? FILE_DIRECTORY_FILE : 0);
        if (result >= 0) guac_rdp_fs_close(first, result);
    } while (result >= 0);
    CHECK(result == GUAC_RDP_FS_ENOSPC);
    consistent(first);
    CHECK(entries == GUAC_RDP_STORAGE_ENTRIES);

    discard(first);
    discard(second);
}

/* Random operations of a guest never make the count differ from the disk */
static void random_operations(void) {
    guac_rdp_fs* fs = session("random");
    int open[8], used = 0;
    char path[64], target[64];
    srand(20261226);
    for (int step = 0; step < 6000; step++) {
        snprintf(path, sizeof(path), "\\%s%i", rand() % 3 ? "" : "folder\\", rand() % 12);
        snprintf(target, sizeof(target), "\\%s%i", rand() % 3 ? "" : "folder\\", rand() % 12);
        int action = rand() % 10;
        if (action < 4 && used < 8) {
            static const int dispositions[] = { FILE_CREATE, FILE_OPEN, FILE_OPEN_IF, FILE_OVERWRITE, FILE_OVERWRITE_IF, FILE_SUPERSEDE };
            int folder = rand() % 20 == 0;
            int file = guac_rdp_fs_open(fs, folder ? "\\folder" : path, GENERIC_READ | GENERIC_WRITE, 0,
                    dispositions[rand() % 6], folder ? FILE_DIRECTORY_FILE : 0);
            if (file >= 0) open[used++] = file;
        }
        else if (used > 0) {
            int slot = rand() % used, file = open[slot];
            if (action < 7) guac_rdp_fs_write(fs, file, rand() % (6 * MIB), block, rand() % (MIB / 2));
            else if (action == 7) guac_rdp_fs_truncate(fs, file, rand() % (6 * MIB));
            else if (action == 8 && rand() % 2) guac_rdp_fs_delete(fs, file);
            else if (action == 8 && fs->files[file].attributes != FILE_ATTRIBUTE_DIRECTORY) guac_rdp_fs_rename(fs, file, target);
            else if (action == 9) { guac_rdp_fs_close(fs, file); open[slot] = open[--used]; }
        }
        CHECK(fs->used <= GUAC_RDP_STORAGE_SESSION);
        if (step % 50 == 49) {
            while (used > 0) guac_rdp_fs_close(fs, open[--used]);
            consistent(fs);
        }
    }

    /* After the guest has deleted everything, nothing is left of all this */
    for (int i = 0; i < 26; i++) {
        snprintf(path, sizeof(path), i == 24 ? "\\folder" : i == 25 ? "\\none" : i < 12 ? "\\%i" : "\\folder\\%i", i % 12);
        int file = guac_rdp_fs_open(fs, path, GENERIC_READ, 0, FILE_OPEN, 0);
        if (file < 0) continue;
        CHECK(guac_rdp_fs_delete(fs, file) == 0);
        guac_rdp_fs_close(fs, file);
    }
    CHECK(fs->used == 0 && disk(fs->drive_path) == 0 && entries == 0);
    discard(fs);
}

static void all_sessions(void) {
    guac_rdp_fs* first = session("total-1");
    CHECK(fill(first, create(first, "\\a"), 0) == GUAC_RDP_FS_ENOSPC);

    /* A session which ends without any cleanup still counts, until its folder is gone */
    pid_t child = fork();
    if (child == 0) {
        guac_rdp_fs* second = session("total-2");
        CHECK(fill(second, create(second, "\\b"), 0) == GUAC_RDP_FS_ENOSPC);
        _exit(0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && status == 0);

    guac_rdp_fs* third = session("total-3");
    int file = create(third, "\\c");
    CHECK(fill(third, file, 0) == GUAC_RDP_FS_ESHARED);
    consistent(third);
    CHECK(disk(GUAC_RDP_STORAGE_ROOT) <= GUAC_RDP_STORAGE_TOTAL);
    guac_rdp_fs_info info;
    CHECK(guac_rdp_fs_get_info(third, &info) == 0 && info.blocks_available * 4096ull < 128 * 1024);

    /* The first session can still use what it has */
    char byte;
    CHECK(guac_rdp_fs_read(first, 0, 0, &byte, 1) == 1);

    /* The folder of the ended session cannot be used by another one */
    guac_rdp_fs* again = session("total-2");
    CHECK(create(again, "\\d") == GUAC_RDP_FS_EACCES);
    guac_rdp_fs_free(again);
    guac_rdp_fs* twice = session("total-1");
    CHECK(create(twice, "\\d") == GUAC_RDP_FS_EACCES);
    guac_rdp_fs_free(twice);

    CHECK(nftw(GUAC_RDP_STORAGE_ROOT "/total-2", remove_item, 32, FTW_PHYS | FTW_DEPTH) == 0);
    CHECK(fill(third, file, 0) == GUAC_RDP_FS_ENOSPC);
    discard(first);
    discard(third);
}

/* Several sessions which write at the same time never get past the total */
static void simultaneous_sessions(void) {
    pid_t children[6];
    for (int i = 0; i < 6; i++) {
        if ((children[i] = fork()) == 0) {
            char name[32];
            snprintf(name, sizeof(name), "race-%i", i);
            guac_rdp_fs* fs = session(name);
            int file = create(fs, "\\x"), error = file < 0 ? file : fill(fs, file, 0);
            CHECK(error == GUAC_RDP_FS_ENOSPC || error == GUAC_RDP_FS_ESHARED);
            _exit(0);
        }
    }
    int status;
    for (int i = 0; i < 6; i++)
        CHECK(waitpid(children[i], &status, 0) == children[i] && status == 0);
    uint64_t bytes = disk(GUAC_RDP_STORAGE_ROOT);
    CHECK(bytes <= GUAC_RDP_STORAGE_TOTAL && bytes > GUAC_RDP_STORAGE_TOTAL - 2 * MIB);
    for (int i = 0; i < 6; i++) {
        char path[128];
        snprintf(path, sizeof(path), GUAC_RDP_STORAGE_ROOT "/race-%i", i);
        CHECK(nftw(path, remove_item, 32, FTW_PHYS | FTW_DEPTH) == 0);
    }
}

static void browser_transfers(void) {
    guac_rdp_fs* fs = rdp->filesystem = session("browser");

    /* An upload which does not fit is refused, and leaves nothing behind */
    guac_stream stream = { 0 };
    CHECK(guac_rdp_upload_put_handler(user, NULL, &stream, "application/octet-stream", "/big.iso") == 0);
    CHECK(strstr(sent(), "17.OK (STREAM BEGIN),1.0;"));
    int blobs = 0;
    while (stream.blob_handler != NULL) {
        CHECK(++blobs < 1000);
        stream.blob_handler(user, &stream, block, 6048);
    }
    CHECK(blobs > 600 && stream.end_handler == NULL);
    CHECK(strstr(sent(), "17.FAIL (DRIVE FULL),3.781;"));
    CHECK(fs->used == 0 && disk(fs->drive_path) == 0 && entries == 0);

    /* The next one works */
    CHECK(guac_rdp_upload_put_handler(user, NULL, &stream, "text/plain", "/small.txt") == 0);
    stream.blob_handler(user, &stream, block, 100);
    stream.end_handler(user, &stream);
    CHECK(strstr(sent(), "15.OK (STREAM END),1.0;") && !strstr(sent(), "FAIL"));
    consistent(fs);
    CHECK(entries == 1);

    /* A download gives its space back once the browser has the whole file, or refuses it */
    for (int refused = 0; refused < 2; refused++) {
        uint64_t before = fs->used;
        int folder = guac_rdp_fs_open(fs, "\\Download", GENERIC_READ, 0, FILE_OPEN_IF, FILE_DIRECTORY_FILE);
        guac_rdp_fs_close(fs, folder);
        int file = create(fs, "\\Download\\report.pdf");
        CHECK(guac_rdp_fs_write(fs, file, 0, block, MIB) == MIB);
        guac_stream* download = guac_rdp_download_to_user(user, "\\Download\\report.pdf");
        CHECK(download != NULL && guac_rdp_fs_delete(fs, file) == 0);
        guac_rdp_fs_close(fs, file);
        CHECK(fs->used > MIB);
        int acks = 0, handles = fs->open_files;
        CHECK(handles == 1);
        while (fs->open_files) {
            CHECK(++acks < 1000);
            download->ack_handler(user, download, "", refused ? GUAC_PROTOCOL_STATUS_CLIENT_OVERRUN : GUAC_PROTOCOL_STATUS_SUCCESS);
        }
        CHECK(refused ? acks == 1 : acks == 257);
        CHECK(fs->used == before + (refused ? 0 : GUAC_RDP_STORAGE_ENTRY_COST));
        sent();
    }

    /* The status says when it is the other sessions that take up the space */
    guac_rdp_fs* others[2] = { session("busy-1"), session("busy-2") };
    for (int i = 0; i < 2; i++)
        CHECK(fill(others[i], create(others[i], "\\x"), 0) == GUAC_RDP_FS_ENOSPC);
    guac_rdp_upload_put_handler(user, NULL, &stream, "application/octet-stream", "/big.iso");
    while (stream.blob_handler != NULL)
        stream.blob_handler(user, &stream, block, 6048);
    CHECK(strstr(sent(), "19.FAIL (GATEWAY FULL),3.513;"));

    /* Printing needs its own part of the total */
    CHECK(guac_rdp_print_job_alloc(user, NULL) == NULL);
    CHECK(strstr(sent(), GUAC_RDP_PRINT_JOB_REFUSED));
    discard(others[0]);
    discard(others[1]);
    discard(fs);
    rdp->filesystem = NULL;
    disk(GUAC_RDP_STORAGE_ROOT);
    CHECK(entries == 0);
}

int main(void) {
    char name[] = "/tmp/storage-limits-XXXXXX";
    signal(SIGPIPE, SIG_IGN);
    CHECK(mkdir(GUAC_RDP_STORAGE_ROOT, 0700) == 0);
    CHECK((output = mkostemp(name, O_CLOEXEC)) >= 0 && unlink(name) == 0);

    /* Not compressible, and not a hole */
    for (int i = 0; i < MIB; i++) block[i] = (char) (rand() >> 7);

    client = guac_client_alloc();
    user = guac_user_alloc();
    CHECK(client != NULL && user != NULL);
    rdp = calloc(1, sizeof(guac_rdp_client));
    pthread_mutex_init(&rdp->message_lock, NULL);
    client->data = rdp;
    user->client = client;
    user->owner = 1;
    user->socket = guac_socket_open(fcntl(output, F_DUPFD_CLOEXEC, 0));
    CHECK(guac_client_add_user(client, user, 0, NULL) == 0);
    sent();

    one_session();
    random_operations();
    all_sessions();
    simultaneous_sessions();
    browser_transfers();

    CHECK(rmdir(GUAC_RDP_STORAGE_ROOT) == 0);
    puts("PASS");
    return 0;
}
