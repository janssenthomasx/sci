/* Whole-file reads from a host-authorized directory root. Only private fixture files. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "sa_std.h"

/* Compare the whole-file payload against expected bytes; on denial require
   the documented permission error and a cleared out-handle. */
static int check_read(const char *path, uint64_t cap, int want,
                      const uint8_t *want_bytes, size_t want_len) {
    sa_std_fallible_u64 v = sa_fs_read_file((const uint8_t *)path, strlen(path), cap);
    if (v.status != want || (want != SA_STD_OK && v.value != 0)) {
        fprintf(stderr, "FAIL %s status=%d want=%d handle=%llu\n",
                path, v.status, want, (unsigned long long)v.value);
        return 0;
    }
    if (want != SA_STD_OK) return 1;
    uint64_t h = v.value;
    uint64_t n = sa_fs_read_buffer_len(h);
    const uint8_t *data = sa_fs_read_buffer_data(h);
    int good = data && (n == want_len) && !memcmp(data, want_bytes, want_len);
    if (!good) fprintf(stderr, "FAIL %s len=%llu want=%zu data=[%.*s]\n", path,
                       (unsigned long long)n, want_len, (int)(n < 64 ? n : 64),
                       data ? (const char *)data : "");
    int freed = sa_fs_read_buffer_free(h);
    return good && freed == SA_STD_OK;
}

static int check_read_b64(const char *path, uint64_t cap, const char *expected) {
    sa_std_fallible_u64 v = sa_fs_read_file_base64((const uint8_t *)path, strlen(path), cap);
    if (v.status != SA_STD_OK || v.value == 0) {
        fprintf(stderr, "FAIL %s base64 status=%d handle=%llu\n", path,
                v.status, (unsigned long long)v.value);
        return 0;
    }
    uint64_t h = v.value;
    uint64_t n = sa_fs_read_buffer_len(h);
    const uint8_t *data = sa_fs_read_buffer_data(h);
    size_t want_len = strlen(expected);
    int good = data && (n == want_len) && !memcmp(data, expected, want_len);
    if (!good) fprintf(stderr, "FAIL %s base64 len=%llu want=%zu data=[%.*s]\n",
                       path, (unsigned long long)n, want_len,
                       (int)(n < 64 ? n : 64), data ? (const char *)data : "");
    int freed = sa_fs_read_buffer_free(h);
    return good && freed == SA_STD_OK;
}

static int denied(const char *path) {
    return check_read(path, 64, SA_STD_ERR_PERMISSION_DENIED, NULL, 0);
}

static int dir_mode(void) {
    /* The grant fd is pinned at startup. Renaming the root now proves the
       capability still reaches the same object without any pathname. */
    if (rename("data", "renamed") != 0) return 1;

    /* More than 32 child files: no per-file broker handles are supplied. */
    for (int i = 0; i < 40; i++) {
        char path[32], text[8];
        snprintf(path, sizeof path, "data/f%02d.txt", i);
        snprintf(text, sizeof text, "f%02d\n", i);
        if (!check_read(path, 8, SA_STD_OK, (const uint8_t *)text, strlen(text))) return 2;
    }
    printf("PASS dir forty-files-beyond-broker-limit\n");

    /* Nested directories resolved beneath the grant. */
    if (!check_read("data/a/b/c/note.txt", 16, SA_STD_OK,
                    (const uint8_t *)"nested\n", 7)) return 3;
    printf("PASS dir nested-directories\n");

    /* Renamed root above is still the same pinned object. */
    if (!check_read("data/f00.txt", 8, SA_STD_OK,
                    (const uint8_t *)"f00\n", 4)) return 4;
    printf("PASS dir renamed-root-still-reads\n");

    /* Binary payload with NUL and high bytes. */
    uint8_t binary[256];
    for (int i = 0; i < 256; i++) binary[i] = (uint8_t)i;
    if (!check_read("data/bin.dat", 300, SA_STD_OK, binary, sizeof binary)) return 5;
    printf("PASS dir binary-file\n");

    /* The Base64 API goes through the same scoped reader. */
    if (!check_read_b64("data/f00.txt", 16, "ZjAwCg==")) return 6;
    printf("PASS dir base64-api\n");

    /* Cap semantics preserved. */
    if (!check_read("data/f00.txt", 3, SA_STD_ERR_TRUNCATED, NULL, 0)) return 7;
    if (!check_read("data/f00.txt", 8, SA_STD_OK,
                    (const uint8_t *)"f00\n", 4)) return 7;
    printf("PASS dir cap-and-independent-cursor\n");

    /* Refusals. */
    if (!denied("data/link")) return 8;          /* relative symlink escape */
    if (!denied("data/abs")) return 8;           /* absolute symlink escape */
    if (!denied("data/../secret.txt")) return 9; /* parent escape */
    if (!denied("secret.txt")) return 10;        /* no grant at all */
    if (!denied("data")) return 10;              /* directory is not a file */
    printf("PASS dir symlink-dotdot-unbound-and-nondir-rejected\n");
    return 0;
}

static int exact_mode(void) {
    /* The pre-existing exact-file + broker-fd path must still work. */
    if (!check_read("approved.txt", 6, SA_STD_OK,
                    (const uint8_t *)"hello\n", 6)) return 2;
    if (!check_read("approved.txt", 5, SA_STD_ERR_TRUNCATED, NULL, 0)) return 3;
    if (!check_read("approved.txt", 6, SA_STD_OK,
                    (const uint8_t *)"hello\n", 6)) return 4;
    printf("PASS exact broker-fd-path-preserved\n");
    if (!check_read_b64("approved.txt", 64, "aGVsbG8K")) return 5;
    printf("PASS exact base64-path-preserved\n");
    /* A directory that is not granted is still denied. */
    if (!denied("data/f00.txt")) return 6;
    printf("PASS exact unbound-child-rejected\n");
    return 0;
}

static int plain_denied_mode(const char *mode) {
    if (!denied("approved.txt")) return 2;
    printf("PASS %s denied\n", mode);
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 2) return 1;
    const char *mode = argv[1];
    if (!strcmp(mode, "dir")) return dir_mode();
    if (!strcmp(mode, "exact")) return exact_mode();
    if (!strcmp(mode, "deny") || !strcmp(mode, "missing")) return plain_denied_mode(mode);
    return 1;
}
