// Build: gcc -O2 -pthread -o c_engine c_engine.c
// Run:   ./c_engine /tmp/cengine.sock

#define _GNU_SOURCE
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <limits.h>

#define OP_UPLOAD_START   0x01
#define OP_UPLOAD_CHUNK   0x02
#define OP_UPLOAD_FINISH  0x03
#define OP_UPLOAD_DONE    0x81

#define OP_DOWNLOAD_START 0x11
#define OP_DOWNLOAD_CHUNK 0x91
#define OP_DOWNLOAD_DONE  0x92

#define OP_ERROR          0xFF

// error codes (payload JSON: {"code": "...", "message": "..."})
#define E_BAD_CID        "E_BAD_CID"
#define E_NOT_FOUND      "E_NOT_FOUND"
#define E_HASH_MISMATCH  "E_HASH_MISMATCH"
#define E_BUSY           "E_BUSY"
#define E_PROTO          "E_PROTO"

#define MAX_FILES        128

static const char* g_sock_path = NULL;

/* ============ I/O helpers for frames ============ */

ssize_t read_n(int fd, void* buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, (char*)buf + got, n - got);
        if (r == 0) return 0; // peer closed
        if (r < 0) {
            if (errno == EINTR) continue;
            perror("read");
            return -1;
        }
        got += (size_t)r;
    }
    return (ssize_t)got;
}

int write_all(int fd, const void* buf, size_t n) {
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = write(fd, (const char*)buf + sent, n - sent);
        if (w < 0) {
            if (errno == EINTR) continue;
            perror("write");
            return -1;
        }
        sent += (size_t)w;
    }
    return 0;
}

int send_frame(int fd, uint8_t op, const void* payload, uint32_t len) {
    uint8_t header[5];
    header[0] = op;
    uint32_t be_len = htonl(len);
    memcpy(header + 1, &be_len, 4);
    if (write_all(fd, header, 5) < 0) return -1;
    if (len && write_all(fd, payload, len) < 0) return -1;
    return 0;
}

/* ============ simple FNV-1a 64-bit hash ============ */

static uint64_t fnv1a64(const uint8_t *data, size_t len) {
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < len; ++i) {
        h ^= (uint64_t)data[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

/* ============ content & manifest on disk ============ */

static int ensure_dir(const char *path) {
    if (mkdir(path, 0755) == 0) return 0;
    if (errno == EEXIST) return 0;
    perror("mkdir");
    return -1;
}

static int write_atomic(const char *path, const uint8_t *data, size_t len) {
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s.tmp-%ld", path, (long)getpid());
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        perror("open tmp");
        return -1;
    }
    if (write_all(fd, data, len) < 0) {
        close(fd);
        unlink(tmp);
        return -1;
    }
    if (fsync(fd) < 0) {
        perror("fsync");
        // ادامه می‌دهیم، ولی در حالت ایده‌آل باید برگشت دهیم
    }
    close(fd);
    if (rename(tmp, path) < 0) {
        perror("rename");
        unlink(tmp);
        return -1;
    }
    return 0;
}

/* ذخیرهٔ یک بلاک در blocks/aa/bb/hash (اگر وجود نداشت) */
static int store_block_to_disk(const char *hash_hex,
                               const uint8_t *data,
                               size_t size)
{
    if (ensure_dir("blocks") < 0) return -1;

    char aa[3] = { hash_hex[0], hash_hex[1], '\0' };
    char bb[3] = { hash_hex[2], hash_hex[3], '\0' };

    char dir1[PATH_MAX];
    char dir2[PATH_MAX];
    snprintf(dir1, sizeof(dir1), "blocks/%s", aa);
    if (ensure_dir(dir1) < 0) return -1;

    snprintf(dir2, sizeof(dir2), "%s/%s", dir1, bb);
    if (ensure_dir(dir2) < 0) return -1;

    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s/%s", dir2, hash_hex);

    // اگر قبلاً این بلاک ذخیره شده، دوباره نمی‌نویسیم
    if (access(path, F_OK) == 0) {
        return 0;
    }

    return write_atomic(path, data, size);
}

/* ============ error sending ============ */

static int send_error(int fd, const char *code, const char *message) {
    char *buf = NULL;
    int n = asprintf(&buf,
                     "{\"code\":\"%s\",\"message\":\"%s\"}",
                     code, message ? message : "");
    if (n < 0 || !buf) {
        const char fallback[] = "{\"code\":\"E_PROTO\",\"message\":\"internal error\"}";
        return send_frame(fd, OP_ERROR, fallback, (uint32_t)strlen(fallback));
    }
    int rc = send_frame(fd, OP_ERROR, buf, (uint32_t)n);
    free(buf);
    return rc;
}

/* ============ in-memory representation ============ */

// یک چانک در حافظه
typedef struct {
    uint32_t index;
    uint32_t size;
    uint8_t *data;
    char     hash_hex[32]; // هش FNV-1a به صورت رشته hex (16 کاراکتر + '\0')
} Chunk;

// سشن آپلود برای هر connection
typedef struct {
    char    *filename;
    uint64_t total_size;
    size_t   chunk_cap;
    size_t   chunk_count;
    Chunk   *chunks;
} UploadSession;

// فایل ذخیره‌شده
typedef struct {
    char    *cid;
    char    *filename;
    uint64_t total_size;
    size_t   chunk_count;
    Chunk   *chunks;
} StoredFile;

static StoredFile g_files[MAX_FILES];
static size_t     g_file_count = 0;
static pthread_mutex_t g_files_lock = PTHREAD_MUTEX_INITIALIZER;

static int store_file_in_memory(const char *cid, UploadSession *sess) {
    pthread_mutex_lock(&g_files_lock);
    if (g_file_count >= MAX_FILES) {
        pthread_mutex_unlock(&g_files_lock);
        return -1;
    }
    StoredFile *sf = &g_files[g_file_count++];
    sf->cid        = strdup(cid);
    sf->filename   = sess->filename;
    sf->total_size = sess->total_size;
    sf->chunk_count = sess->chunk_count;
    sf->chunks      = sess->chunks;

    sess->filename   = NULL;
    sess->chunks     = NULL;
    sess->chunk_cap  = 0;
    sess->chunk_count= 0;
    pthread_mutex_unlock(&g_files_lock);
    return 0;
}

static StoredFile* find_file_by_cid(const char *cid) {
    StoredFile *res = NULL;
    pthread_mutex_lock(&g_files_lock);
    for (size_t i = 0; i < g_file_count; ++i) {
        if (strcmp(g_files[i].cid, cid) == 0) {
            res = &g_files[i];
            break;
        }
    }
    pthread_mutex_unlock(&g_files_lock);
    return res;
}

static void free_upload_session(UploadSession *s) {
    if (!s) return;
    free(s->filename);
    if (s->chunks) {
        for (size_t i = 0; i < s->chunk_count; ++i) {
            free(s->chunks[i].data);
        }
        free(s->chunks);
    }
    free(s);
}

/* ============ connection handler ============ */

static void* handle_connection(void *arg) {
    int cfd = (int)(intptr_t)arg;
    UploadSession *sess = NULL;

    for (;;) {
        uint8_t header[5];
        ssize_t r = read_n(cfd, header, sizeof(header));
        if (r == 0) break; // closed
        if (r < 0) break;  // error

        uint8_t op = header[0];
        uint32_t len;
        memcpy(&len, header + 1, 4);
        len = ntohl(len);

        uint8_t *payload = NULL;
        if (len) {
            payload = (uint8_t*)malloc(len);
            if (!payload) {
                perror("malloc");
                send_error(cfd, E_PROTO, "out of memory");
                break;
            }
            if (read_n(cfd, payload, len) <= 0) {
                free(payload);
                break;
            }
        }

        if (op == OP_UPLOAD_START) {
            printf("[ENGINE] UPLOAD_START: name=\"%.*s\"\n", (int)len, (char*)payload);
            fflush(stdout);

            if (sess) {
                send_error(cfd, E_PROTO, "UPLOAD_START received twice");
                free(payload);
                break;
            }

            sess = calloc(1, sizeof(UploadSession));
            if (!sess) {
                perror("calloc");
                send_error(cfd, E_PROTO, "out of memory");
                free(payload);
                break;
            }
            sess->filename = strndup((char*)payload, len);
            sess->total_size = 0;
            sess->chunk_cap = 0;
            sess->chunk_count = 0;
            sess->chunks = NULL;

        } else if (op == OP_UPLOAD_CHUNK) {
            if (!sess) {
                send_error(cfd, E_PROTO, "UPLOAD_CHUNK before UPLOAD_START");
                free(payload);
                break;
            }

            // رشد آرایهٔ چانک‌ها
            if (sess->chunk_count == sess->chunk_cap) {
                size_t new_cap = sess->chunk_cap ? sess->chunk_cap * 2 : 16;
                Chunk *nc = realloc(sess->chunks, new_cap * sizeof(Chunk));
                if (!nc) {
                    perror("realloc");
                    send_error(cfd, E_PROTO, "out of memory");
                    free(payload);
                    break;
                }
                sess->chunks = nc;
                sess->chunk_cap = new_cap;
            }

            Chunk *ch = &sess->chunks[sess->chunk_count];
            ch->index = (uint32_t)sess->chunk_count;
            ch->size  = len;
            ch->data  = (uint8_t*)malloc(len);
            if (!ch->data) {
                perror("malloc");
                send_error(cfd, E_PROTO, "out of memory");
                free(payload);
                break;
            }
            memcpy(ch->data, payload, len);

            // محاسبهٔ hash چانک با FNV-1a و ذخیره به صورت hex
            uint64_t hv = fnv1a64(ch->data, ch->size);
            snprintf(ch->hash_hex, sizeof(ch->hash_hex),
                     "%016" PRIx64, hv);

            // ذخیرهٔ بلاک روی دیسک (content-addressable)
            if (store_block_to_disk(ch->hash_hex, ch->data, ch->size) != 0) {
                send_error(cfd, E_PROTO, "failed to store block");
                free(payload);
                break;
            }

            sess->chunk_count++;
            sess->total_size += len;

        } else if (op == OP_UPLOAD_FINISH) {
            if (!sess) {
                send_error(cfd, E_PROTO, "UPLOAD_FINISH before UPLOAD_START");
                free(payload);
                break;
            }

            // ساخت مانیفست JSON در حافظه
            char *manifest = NULL;
            size_t mlen = 0;
            FILE *mf = open_memstream(&manifest, &mlen);
            if (!mf) {
                perror("open_memstream");
                send_error(cfd, E_PROTO, "cannot create manifest");
                break;
            }

            fprintf(mf,
                    "{"
                    "\"version\":1,"
                    "\"hash_algo\":\"demo-fnv1a\","
                    "\"chunk_size\":262144,"
                    "\"total_size\":%" PRIu64 ","
                    "\"filename\":\"%s\","
                    "\"chunks\":[",
                    sess->total_size,
                    sess->filename ? sess->filename : "");

            for (size_t i = 0; i < sess->chunk_count; ++i) {
                Chunk *ch = &sess->chunks[i];
                fprintf(mf,
                        "%s{\"index\":%u,\"size\":%u,\"hash\":\"%s\"}",
                        (i == 0 ? "" : ","),
                        ch->index,
                        ch->size,
                        ch->hash_hex);
            }
            fprintf(mf, "]}");
            fflush(mf);
            fclose(mf);

            printf("[ENGINE] manifest built: %zu bytes\n", mlen);
            fflush(stdout);

            // CID = هش FNV-1a روی مانیفست (فاز ۲، هنوز multibase واقعی نیست)
            uint64_t hcid = fnv1a64((const uint8_t*)manifest, mlen);
            char cid[64];
            snprintf(cid, sizeof(cid), "demo-%016" PRIx64, hcid);

            printf("[ENGINE] UPLOAD_FINISH -> CID=%s (chunks=%zu, total=%" PRIu64 ")\n",
                   cid, sess->chunk_count, sess->total_size);
            fflush(stdout);

            // ذخیرهٔ مانیفست روی دیسک: manifests/<cid>.json
            if (ensure_dir("manifests") != 0) {
                send_error(cfd, E_PROTO, "failed to create manifests dir");
                free(manifest);
                break;
            }
            char mpath[PATH_MAX];
            snprintf(mpath, sizeof(mpath), "manifests/%s.json", cid);
            if (write_atomic(mpath, (const uint8_t*)manifest, mlen) != 0) {
                send_error(cfd, E_PROTO, "failed to write manifest");
                free(manifest);
                break;
            }
            free(manifest);

            // ثبت فایل در حافظه برای دانلود
            if (store_file_in_memory(cid, sess) != 0) {
                send_error(cfd, E_BUSY, "file table full");
                break;
            }

            // ارسال CID به Gateway
            send_frame(cfd, OP_UPLOAD_DONE, cid, (uint32_t)strlen(cid));

            free_upload_session(sess);
            sess = NULL;

        } else if (op == OP_DOWNLOAD_START) {
            // payload = cid
            char *cid = (char*)malloc(len + 1);
            if (!cid) {
                perror("malloc");
                send_error(cfd, E_PROTO, "out of memory");
                free(payload);
                break;
            }
            memcpy(cid, payload, len);
            cid[len] = '\0';

            printf("[ENGINE] DOWNLOAD_START: cid=\"%s\"\n", cid);
            fflush(stdout);

            StoredFile *sf = find_file_by_cid(cid);
            if (!sf) {
                send_error(cfd, E_NOT_FOUND, "CID not found");
                free(cid);
                free(payload);
                break;
            }

            // فاز ۲: هنوز از RAM می‌خوانیم، نه از فایل‌های blocks/
            for (size_t i = 0; i < sf->chunk_count; ++i) {
                Chunk *ch = &sf->chunks[i];
                if (send_frame(cfd, OP_DOWNLOAD_CHUNK,
                               ch->data, ch->size) < 0) {
                    free(cid);
                    free(payload);
                    goto done;
                }
            }

            send_frame(cfd, OP_DOWNLOAD_DONE, NULL, 0);

            free(cid);

        } else if (op == OP_ERROR) {
            // نباید از Gateway بیاید، نادیده می‌گیریم
        } else {
            send_error(cfd, E_PROTO, "unknown opcode");
            free(payload);
            break;
        }

        free(payload);
    }

done:
    if (sess) free_upload_session(sess);
    close(cfd);
    return NULL;
}

/* ============ main: Unix domain socket server ============ */

int main(int argc, char** argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s /tmp/cengine.sock\n", argv[0]);
        return 2;
    }
    g_sock_path = argv[1];

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        return 2;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, g_sock_path, sizeof(addr.sun_path) - 1);
    unlink(g_sock_path);
    if (bind(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(fd);
        return 2;
    }
    if (listen(fd, 64) < 0) {
        perror("listen");
        close(fd);
        unlink(g_sock_path);
        return 2;
    }

    printf("[ENGINE] listening on %s\n", g_sock_path);
    fflush(stdout);

    for (;;) {
        int cfd = accept(fd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            perror("accept");
            break;
        }
        pthread_t th;
        if (pthread_create(&th, NULL, handle_connection, (void*)(intptr_t)cfd) != 0) {
            perror("pthread_create");
            close(cfd);
            continue;
        }
        pthread_detach(th);
    }

    close(fd);
    unlink(g_sock_path);
    return 0;
}
