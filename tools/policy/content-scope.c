/* Six ordinary whole-file interfaces, the test's own files and optional
   host-brokered read-only FDs. Nothing is read outside this private fixture. */
#include <stdint.h>
#include <fcntl.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "sa_std.h"
typedef sa_std_fallible_u64 (*fall_fn)(const uint8_t *,uint64_t,uint64_t);
typedef int32_t (*out_fn)(const uint8_t *,uint64_t,uint64_t,uint64_t *);
struct api { const char *name; fall_fn value; out_fn out; int base64; };
static struct api apis[] = {
    {"bytes", sa_fs_read_file, NULL, 0}, {"text", sa_fs_read_to_string, NULL, 0},
    {"base64", sa_fs_read_file_base64, NULL, 1}, {"out-bytes", NULL, sa_std_fs_read_file, 0},
    {"out-text", NULL, sa_std_fs_read_to_string, 0}, {"out-base64", NULL, sa_std_fs_read_file_base64, 1}
};
static int call(struct api a, const char *path, size_t cap, int want, const char *plain) {
    int rc;
    uint64_t h = 99;
    if (a.value) {
        sa_std_fallible_u64 v = a.value((const uint8_t *)path, strlen(path), cap);
        rc = v.status; h = v.value;
    } else {
        rc = a.out((const uint8_t *)path, strlen(path), cap, &h);
    }
    if (rc != want || (want != SA_STD_OK && h != 0)) {
        fprintf(stderr, "%s: %s status=%d want=%d handle=%llu\n", a.name,path,rc,want,(unsigned long long)h);
        return 0;
    }
    if (want != SA_STD_OK) return 1;
    const char *data = a.base64 ? "aGVsbG8K" : plain;
    size_t length = strlen(data);
    int good = h && sa_fs_read_buffer_len(h) == length &&
        !memcmp(sa_fs_read_buffer_data(h), data, length);
    return good && sa_fs_read_buffer_free(h) == SA_STD_OK;
}
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    const char *mode = argv[1];
    const int scoped = !strcmp(mode,"scoped");
    const int ambient = !strcmp(mode,"managed") || !strcmp(mode,"trusted");
    const int read = scoped || ambient;
    if (scoped) {
        const char *text = getenv("SA_POLICY_READ_FDS");
        if (!text) return 3;
        int flags=fcntl(atoi(text), F_GETFD);
        if (flags < 0 || !(flags & FD_CLOEXEC)) return 3;
        if (rename("approved.txt","archived.txt") != 0) return 3;
    }
    for (size_t i=0; i<sizeof(apis)/sizeof(apis[0]); i++) {
        struct api a = apis[i];
        if (!call(a,"approved.txt",6,read?SA_STD_OK:SA_STD_ERR_PERMISSION_DENIED,"hello\n")) return 4;
        printf("PASS content %s %s\n",mode,a.name);
    }
    if (scoped || ambient) {
        if (!call(apis[0],"approved.txt",5,SA_STD_ERR_TRUNCATED,NULL)) return 5;
        if (!call(apis[0],"approved.txt",6,SA_STD_OK,"hello\n")) return 6;
        puts(scoped ? "PASS content scoped independent-cursor-and-limit" :
             (!strcmp(mode,"managed") ? "PASS content managed independent-cursor-and-limit" :
                                       "PASS content trusted independent-cursor-and-limit"));
    }
    if (scoped) {
        if (!call(apis[0],"another.txt",32,SA_STD_ERR_PERMISSION_DENIED,NULL)) return 7;
        /* A granted directory root now brokers descendants via openat2. */
        if (!call(apis[0],"directory/note",32,SA_STD_OK,"child\n")) return 8;
        puts("PASS content scoped directory-child-read-and-unbound-resource");
        uint64_t chunked=0;
        const uint8_t chapter[]="chapter.txt";
        if (sa_std_fs_read_file(chapter,sizeof chapter-1,11001,&chunked)!=SA_STD_OK ||
            sa_fs_read_buffer_len(chunked)!=11001) return 9;
        const uint8_t *contents=sa_fs_read_buffer_data(chunked);
        if (!contents) return 9;
        for (size_t n=0;n<11001;n++) if (contents[n]!=(uint8_t)(65+n%23)) return 9;
        if (sa_fs_read_buffer_free(chunked)!=SA_STD_OK) return 9;
        puts("PASS content scoped second-file-multichunk");
    }
    return 0;
}
