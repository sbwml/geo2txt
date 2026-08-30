#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <time.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <arpa/inet.h>

#ifndef VERSION
#define VERSION "1.0.0"
#endif

#define OUT_BUF_SZ 65536
#define TARGET_NAME_MAX 64
#define TARGETS_STATIC_MAX 32

struct out_buf {
    FILE *fp;
    size_t len;
    char buf[OUT_BUF_SZ];
};

static inline void buf_flush(struct out_buf *b) {
    if (b->len > 0) {
        (void)fwrite(b->buf, 1, b->len, b->fp);
        b->len = 0;
    }
}

static inline void buf_putc(struct out_buf *b, char c) {
    if (b->len >= OUT_BUF_SZ)
        buf_flush(b);
    b->buf[b->len++] = c;
}

static inline void buf_write(struct out_buf *b, const void *data, size_t len) {
    if (b->len + len > OUT_BUF_SZ) {
        buf_flush(b);
        if (len >= OUT_BUF_SZ) {
            (void)fwrite(data, 1, len, b->fp);
            return;
        }
    }
    memcpy(b->buf + b->len, data, len);
    b->len += len;
}

static inline void buf_puts(struct out_buf *b, const char *s) {
    buf_write(b, s, strlen(s));
}

static inline char *fmt_u32(char *p, uint32_t v) {
    char tmp[16];
    char *t = tmp;
    do {
        *t++ = (char)('0' + (v % 10));
        v /= 10;
    } while (v > 0);
    while (t > tmp)
        *p++ = *--t;
    return p;
}

static inline void buf_write_u32(struct out_buf *b, uint32_t n) {
    char tmp[16];
    char *p = fmt_u32(tmp, n);
    buf_write(b, tmp, (size_t)(p - tmp));
}

struct slice {
    const uint8_t *p;
    size_t len;
};

static inline int pb_varint(const uint8_t **p, const uint8_t *end, uint64_t *val) {
    const uint8_t *cur = *p;
    uint64_t v = 0;
    int shift = 0;

    for (int i = 0; i < 10; i++) {
        if (cur >= end)
            return -1;
        uint8_t b = *cur++;
        if (!(b & 0x80)) {
            if (i == 9 && b > 1)
                return -1; /* 64-bit varint overflow */
            v |= ((uint64_t)b) << shift;
            *val = v;
            *p = cur;
            return 0;
        }
        v |= ((uint64_t)(b & 0x7f)) << shift;
        shift += 7;
    }
    return -1;
}

static inline int pb_skip(uint32_t wire_type, const uint8_t **p, const uint8_t *end) {
    switch (wire_type) {
    case 0: {
        uint64_t dummy;
        return pb_varint(p, end, &dummy);
    }
    case 1:
        if (*p + 8 > end)
            return -1;
        *p += 8;
        return 0;
    case 2: {
        uint64_t len = 0;
        if (pb_varint(p, end, &len) != 0 || *p + len > end)
            return -1;
        *p += len;
        return 0;
    }
    case 5:
        if (*p + 4 > end)
            return -1;
        *p += 4;
        return 0;
    default:
        return -1;
    }
}

static inline int pb_bytes(const uint8_t **p, const uint8_t *end, struct slice *s) {
    uint64_t len = 0;
    if (pb_varint(p, end, &len) != 0 || *p + len > end)
        return -1;
    s->p = *p;
    s->len = (size_t)len;
    *p += len;
    return 0;
}

static int inspect_entry(struct slice entry, struct slice *code, size_t *count) {
    const uint8_t *p = entry.p;
    const uint8_t *end = entry.p + entry.len;
    size_t cnt = 0;
    bool has_code = false;

    while (p < end) {
        uint64_t tag;
        if (pb_varint(&p, end, &tag) != 0)
            break;
        uint32_t fnum = (uint32_t)(tag >> 3);
        uint32_t wtype = (uint32_t)(tag & 7);

        if (fnum == 1 && wtype == 2) {
            if (pb_bytes(&p, end, code) != 0)
                return -1;
            has_code = true;
        } else if (fnum == 2 && wtype == 2) {
            cnt++;
            if (pb_skip(wtype, &p, end) != 0)
                break;
        } else {
            if (pb_skip(wtype, &p, end) != 0)
                break;
        }
    }

    if (count)
        *count = cnt;
    return has_code ? 0 : -1;
}

static int write_domain(struct slice s, struct out_buf *out) {
    const uint8_t *p = s.p;
    const uint8_t *end = s.p + s.len;
    int64_t type = 0;
    struct slice val = {0};
    bool has_val = false;

    while (p < end) {
        uint64_t tag;
        if (pb_varint(&p, end, &tag) != 0)
            break;
        uint32_t fnum = (uint32_t)(tag >> 3);
        uint32_t wtype = (uint32_t)(tag & 7);

        if (fnum == 1 && wtype == 0) {
            uint64_t v;
            if (pb_varint(&p, end, &v) != 0)
                break;
            type = (int64_t)v;
        } else if (fnum == 2 && wtype == 2) {
            if (pb_bytes(&p, end, &val) != 0)
                break;
            has_val = true;
        } else {
            if (pb_skip(wtype, &p, end) != 0)
                break;
        }
    }

    if (!has_val || val.len == 0)
        return 0;

    const char *prefix = "domain:";
    switch (type) {
    case 0: prefix = "keyword:"; break;
    case 1: prefix = "regexp:";  break;
    case 2: prefix = "domain:";  break;
    case 3: prefix = "full:";    break;
    case 4: prefix = "domain:";  break;
    default: prefix = "domain:"; break;
    }

    buf_puts(out, prefix);
    buf_write(out, val.p, val.len);
    buf_putc(out, '\n');
    return 1;
}

static size_t parse_geosite_entry(struct slice entry, struct out_buf *out) {
    const uint8_t *p = entry.p;
    const uint8_t *end = entry.p + entry.len;
    size_t count = 0;

    while (p < end) {
        uint64_t tag;
        if (pb_varint(&p, end, &tag) != 0)
            break;
        uint32_t fnum = (uint32_t)(tag >> 3);
        uint32_t wtype = (uint32_t)(tag & 7);

        if (fnum == 2 && wtype == 2) {
            struct slice item;
            if (pb_bytes(&p, end, &item) != 0)
                break;
            if (write_domain(item, out))
                count++;
        } else {
            if (pb_skip(wtype, &p, end) != 0)
                break;
        }
    }
    return count;
}

static int write_cidr(struct slice s, struct out_buf *out) {
    const uint8_t *p = s.p;
    const uint8_t *end = s.p + s.len;
    struct slice ip = {0};
    uint32_t prefix = 0;

    while (p < end) {
        uint64_t tag;
        if (pb_varint(&p, end, &tag) != 0)
            break;
        uint32_t fnum = (uint32_t)(tag >> 3);
        uint32_t wtype = (uint32_t)(tag & 7);

        if (fnum == 1 && wtype == 2) {
            if (pb_bytes(&p, end, &ip) != 0)
                break;
        } else if (fnum == 2 && wtype == 0) {
            uint64_t v;
            if (pb_varint(&p, end, &v) != 0)
                break;
            prefix = (uint32_t)v;
        } else {
            if (pb_skip(wtype, &p, end) != 0)
                break;
        }
    }

    if (!ip.p || ip.len == 0)
        return 0;

    if (ip.len == 4) {
        char buf[32];
        char *ptr = buf;
        ptr = fmt_u32(ptr, (uint32_t)ip.p[0]);
        *ptr++ = '.';
        ptr = fmt_u32(ptr, (uint32_t)ip.p[1]);
        *ptr++ = '.';
        ptr = fmt_u32(ptr, (uint32_t)ip.p[2]);
        *ptr++ = '.';
        ptr = fmt_u32(ptr, (uint32_t)ip.p[3]);
        *ptr++ = '/';
        ptr = fmt_u32(ptr, prefix);
        *ptr++ = '\n';
        buf_write(out, buf, (size_t)(ptr - buf));
        return 1;
    }

    if (ip.len == 16) {
        char buf[INET6_ADDRSTRLEN + 16];
        if (!inet_ntop(AF_INET6, ip.p, buf, INET6_ADDRSTRLEN))
            return 0;
        size_t n = strlen(buf);
        char *ptr = buf + n;
        *ptr++ = '/';
        ptr = fmt_u32(ptr, prefix);
        *ptr++ = '\n';
        buf_write(out, buf, (size_t)(ptr - buf));
        return 1;
    }

    return 0;
}

static size_t parse_geoip_entry(struct slice entry, struct out_buf *out) {
    const uint8_t *p = entry.p;
    const uint8_t *end = entry.p + entry.len;
    size_t count = 0;

    while (p < end) {
        uint64_t tag;
        if (pb_varint(&p, end, &tag) != 0)
            break;
        uint32_t fnum = (uint32_t)(tag >> 3);
        uint32_t wtype = (uint32_t)(tag & 7);

        if (fnum == 2 && wtype == 2) {
            struct slice item;
            if (pb_bytes(&p, end, &item) != 0)
                break;
            if (write_cidr(item, out))
                count++;
        } else {
            if (pb_skip(wtype, &p, end) != 0)
                break;
        }
    }
    return count;
}

static int mkdir_p(const char *path, mode_t mode) {
    char tmp[1024];
    size_t len = strlen(path);

    if (len >= sizeof(tmp)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(tmp, path, len + 1);

    while (len > 1 && (tmp[len - 1] == '/' || tmp[len - 1] == '\\'))
        tmp[--len] = '\0';

    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/' || *p == '\\') {
            *p = '\0';
            if (mkdir(tmp, mode) != 0 && errno != EEXIST)
                return -1;
            *p = '/';
        }
    }

    if (mkdir(tmp, mode) != 0 && errno != EEXIST)
        return -1;
    return 0;
}

struct target {
    char name[TARGET_NAME_MAX];
    size_t len;
    bool matched;
};

struct opts {
    const char *subcmd;
    const char *file;
    const char *out_dir;
    bool verbose;
    bool export_all;
    struct target static_targets[TARGETS_STATIC_MAX];
    struct target *targets;
    size_t nr_targets;
    size_t cap_targets;
};

static void opts_init(struct opts *opts) {
    memset(opts, 0, sizeof(*opts));
    opts->targets = opts->static_targets;
    opts->cap_targets = TARGETS_STATIC_MAX;
}

static void opts_free(struct opts *opts) {
    if (opts->targets != opts->static_targets)
        free(opts->targets);
}

static void add_target(struct opts *opts, const char *raw) {
    const char *p = raw;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == ',')
            p++;
        if (!*p)
            break;
        const char *start = p;
        while (*p && *p != ',')
            p++;
        const char *end = p;
        while (end > start && (end[-1] == ' ' || end[-1] == '\t'))
            end--;

        size_t len = (size_t)(end - start);
        if (len == 0)
            continue;

        if (len == 3 && !strncasecmp(start, "all", 3)) {
            opts->export_all = true;
            continue;
        }

        if (len >= TARGET_NAME_MAX)
            len = TARGET_NAME_MAX - 1;

        bool dup = false;
        for (size_t i = 0; i < opts->nr_targets; i++) {
            if (opts->targets[i].len == len && !strncasecmp(opts->targets[i].name, start, len)) {
                dup = true;
                break;
            }
        }
        if (dup)
            continue;

        if (opts->nr_targets >= opts->cap_targets) {
            size_t ncap = opts->cap_targets * 2;
            struct target *t;
            if (opts->targets == opts->static_targets) {
                t = malloc(ncap * sizeof(*t));
                if (t)
                    memcpy(t, opts->static_targets, opts->nr_targets * sizeof(*t));
            } else {
                t = realloc(opts->targets, ncap * sizeof(*t));
            }
            if (!t) {
                fprintf(stderr, "geo2txt: out of memory\n");
                exit(1);
            }
            opts->targets = t;
            opts->cap_targets = ncap;
        }

        struct target *tgt = &opts->targets[opts->nr_targets];
        for (size_t i = 0; i < len; i++)
            tgt->name[i] = (char)tolower((unsigned char)start[i]);
        tgt->name[len] = '\0';
        tgt->len = len;
        tgt->matched = false;
        opts->nr_targets++;
    }
}

static inline bool should_export(struct opts *opts, struct slice code) {
    if (opts->export_all)
        return true;
    for (size_t i = 0; i < opts->nr_targets; i++) {
        if (opts->targets[i].len == code.len &&
            !strncasecmp(opts->targets[i].name, (const char *)code.p, code.len)) {
            opts->targets[i].matched = true;
            return true;
        }
    }
    return false;
}

struct seen_cat {
    char name[TARGET_NAME_MAX];
};

static bool is_first_open(struct seen_cat **seen, size_t *cnt, size_t *cap, const char *name) {
    for (size_t i = 0; i < *cnt; i++) {
        if (!strcmp((*seen)[i].name, name))
            return false;
    }
    if (*cnt >= *cap) {
        size_t ncap = *cap ? *cap * 2 : 64;
        struct seen_cat *p = realloc(*seen, ncap * sizeof(*p));
        if (!p)
            return false;
        *seen = p;
        *cap = ncap;
    }
    size_t len = strlen(name);
    if (len >= TARGET_NAME_MAX)
        len = TARGET_NAME_MAX - 1;
    memcpy((*seen)[*cnt].name, name, len);
    (*seen)[*cnt].name[len] = '\0';
    (*cnt)++;
    return true;
}

static void usage(const char *prog) {
    fprintf(stderr,
        "geo2txt %s - geosite & geoip unpacking CLI tool\n\n"
        "usage: %s <geosite|geoip> -f <file.dat> [options]\n\n"
        "options:\n"
        "  -f, --file <path>     Input .dat file path (required)\n"
        "  -e, --export <name>   Export category (repeatable or comma-separated, or 'all')\n"
        "  -o, --out <dir>       Output directory (default: stdout)\n"
        "  -v, --verbose         Print memory and timing statistics\n"
        "  -V, --version         Show version information\n"
        "  -h, --help            Show this help message\n\n"
        "examples:\n"
        "  %s geosite -f geosite.dat\n"
        "  %s geosite -f geosite.dat -e cn,apple\n"
        "  %s geoip -f geoip.dat -e all -o ./rules\n",
        VERSION, prog, prog, prog, prog);
}

int main(int argc, char **argv) {
    struct opts opts;
    opts_init(&opts);

    struct timespec t0;
    int fd = -1;
    void *map = MAP_FAILED;
    size_t map_sz = 0;
    struct seen_cat *seen_cats = NULL;
    size_t nr_seen = 0;
    size_t cap_seen = 0;
    int rc = 1;

    const char *prog = argv[0];
    const char *slash = strrchr(prog, '/');
#ifdef _WIN32
    const char *bslash = strrchr(prog, '\\');
    if (bslash && (!slash || bslash > slash))
        slash = bslash;
#endif
    if (slash)
        prog = slash + 1;

    if (argc < 2) {
        usage(prog);
        return 1;
    }

    if (!strcmp(argv[1], "-h") || !strcmp(argv[1], "--help") || !strcmp(argv[1], "help")) {
        usage(prog);
        return 0;
    }

    if (!strcmp(argv[1], "-V") || !strcmp(argv[1], "--version") || !strcmp(argv[1], "version")) {
        printf("geo2txt version %s\n", VERSION);
        return 0;
    }

    if (strcmp(argv[1], "geosite") && strcmp(argv[1], "geoip")) {
        fprintf(stderr, "geo2txt: unknown command '%s' (must be 'geosite' or 'geoip')\n\n", argv[1]);
        usage(prog);
        return 1;
    }
    opts.subcmd = argv[1];

    for (int i = 2; i < argc; i++) {
        const char *arg = argv[i];
        if (!strcmp(arg, "-h") || !strcmp(arg, "--help")) {
            usage(prog);
            rc = 0;
            goto out;
        } else if (!strcmp(arg, "-V") || !strcmp(arg, "--version")) {
            printf("geo2txt version %s\n", VERSION);
            rc = 0;
            goto out;
        } else if (!strcmp(arg, "-v") || !strcmp(arg, "--verbose")) {
            opts.verbose = true;
        } else if (!strcmp(arg, "-f") || !strcmp(arg, "--file")) {
            if (++i >= argc) {
                fprintf(stderr, "geo2txt: option '%s' requires an argument\n", arg);
                goto out;
            }
            opts.file = argv[i];
        } else if (!strncmp(arg, "-f=", 3)) {
            opts.file = arg + 3;
        } else if (!strncmp(arg, "--file=", 7)) {
            opts.file = arg + 7;
        } else if (!strcmp(arg, "-o") || !strcmp(arg, "--out")) {
            if (++i >= argc) {
                fprintf(stderr, "geo2txt: option '%s' requires an argument\n", arg);
                goto out;
            }
            opts.out_dir = argv[i];
        } else if (!strncmp(arg, "-o=", 3)) {
            opts.out_dir = arg + 3;
        } else if (!strncmp(arg, "--out=", 6)) {
            opts.out_dir = arg + 6;
        } else if (!strcmp(arg, "-e") || !strcmp(arg, "--export")) {
            if (++i >= argc) {
                fprintf(stderr, "geo2txt: option '%s' requires an argument\n", arg);
                goto out;
            }
            add_target(&opts, argv[i]);
        } else if (!strncmp(arg, "-e=", 3)) {
            add_target(&opts, arg + 3);
        } else if (!strncmp(arg, "--export=", 9)) {
            add_target(&opts, arg + 9);
        } else {
            fprintf(stderr, "geo2txt: unrecognized option '%s'\n\n", arg);
            usage(prog);
            goto out;
        }
    }

    if (!opts.file || !opts.file[0]) {
        fprintf(stderr, "geo2txt: -f/--file option is required\n\n");
        usage(prog);
        goto out;
    }

    if (opts.verbose)
        clock_gettime(CLOCK_MONOTONIC, &t0);

    fd = open(opts.file, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "geo2txt: %s: %s\n", opts.file, strerror(errno));
        goto out;
    }

    struct stat st;
    if (fstat(fd, &st) < 0) {
        fprintf(stderr, "geo2txt: fstat %s: %s\n", opts.file, strerror(errno));
        goto out;
    }

    if (st.st_size == 0) {
        rc = 0;
        goto out;
    }

    map_sz = (size_t)st.st_size;
    map = mmap(NULL, map_sz, PROT_READ, MAP_PRIVATE, fd, 0);
    if (map == MAP_FAILED) {
        fprintf(stderr, "geo2txt: mmap %s: %s\n", opts.file, strerror(errno));
        goto out;
    }

#ifdef MADV_SEQUENTIAL
    (void)madvise(map, map_sz, MADV_SEQUENTIAL);
#endif

    bool is_geosite = !strcmp(opts.subcmd, "geosite");
    bool list_only = (!opts.export_all && opts.nr_targets == 0);

    if (list_only) {
        struct out_buf ob = { .fp = stdout };
        const uint8_t *p = map;
        const uint8_t *end = (const uint8_t *)map + map_sz;

        while (p < end) {
            uint64_t tag;
            if (pb_varint(&p, end, &tag) != 0)
                break;
            uint32_t fnum = (uint32_t)(tag >> 3);
            uint32_t wtype = (uint32_t)(tag & 7);

            if (fnum == 1 && wtype == 2) {
                struct slice entry;
                if (pb_bytes(&p, end, &entry) != 0) {
                    fprintf(stderr, "geo2txt: malformed entry in %s\n", opts.file);
                    break;
                }
                struct slice code;
                size_t cnt = 0;
                if (inspect_entry(entry, &code, &cnt) == 0 && code.len > 0) {
                    buf_write(&ob, code.p, code.len);
                    buf_puts(&ob, " (");
                    buf_write_u32(&ob, (uint32_t)cnt);
                    buf_puts(&ob, ")\n");
                }
            } else {
                if (pb_skip(wtype, &p, end) != 0)
                    break;
            }
        }
        buf_flush(&ob);
    } else {
        if (opts.out_dir && opts.out_dir[0]) {
            if (mkdir_p(opts.out_dir, 0755) != 0) {
                fprintf(stderr, "geo2txt: mkdir %s: %s\n", opts.out_dir, strerror(errno));
                goto out;
            }
        }

        struct out_buf ob = { .fp = stdout };
        const uint8_t *p = map;
        const uint8_t *end = (const uint8_t *)map + map_sz;

        while (p < end) {
            uint64_t tag;
            if (pb_varint(&p, end, &tag) != 0)
                break;
            uint32_t fnum = (uint32_t)(tag >> 3);
            uint32_t wtype = (uint32_t)(tag & 7);

            if (fnum == 1 && wtype == 2) {
                struct slice entry;
                if (pb_bytes(&p, end, &entry) != 0) {
                    fprintf(stderr, "geo2txt: malformed entry in %s\n", opts.file);
                    break;
                }
                struct slice code;
                if (inspect_entry(entry, &code, NULL) == 0 && code.len > 0) {
                    if (should_export(&opts, code)) {
                        char lower[256];
                        size_t clen = code.len < sizeof(lower) - 1 ? code.len : sizeof(lower) - 1;
                        for (size_t i = 0; i < clen; i++)
                            lower[i] = (char)tolower((unsigned char)code.p[i]);
                        lower[clen] = '\0';

                        if (opts.out_dir && opts.out_dir[0]) {
                            char path[1024];
                            size_t dlen = strlen(opts.out_dir);
                            while (dlen > 0 && (opts.out_dir[dlen - 1] == '/' || opts.out_dir[dlen - 1] == '\\'))
                                dlen--;

                            int n = snprintf(path, sizeof(path), "%.*s/%s_%s.txt",
                                             (int)dlen, opts.out_dir, opts.subcmd, lower);
                            if (n < 0 || (size_t)n >= sizeof(path)) {
                                fprintf(stderr, "geo2txt: output path too long: %s_%s.txt\n",
                                        opts.subcmd, lower);
                                goto out;
                            }

                            const char *fmode = is_first_open(&seen_cats, &nr_seen, &cap_seen, lower) ? "wb" : "ab";
                            FILE *fp = fopen(path, fmode);
                            if (!fp) {
                                fprintf(stderr, "geo2txt: open %s: %s\n", path, strerror(errno));
                                goto out;
                            }

                            struct out_buf f_ob = { .fp = fp };
                            if (is_geosite)
                                parse_geosite_entry(entry, &f_ob);
                            else
                                parse_geoip_entry(entry, &f_ob);

                            buf_flush(&f_ob);
                            fclose(fp);
                        } else {
                            if (opts.export_all || opts.nr_targets > 1) {
                                buf_puts(&ob, "# Category: ");
                                buf_write(&ob, code.p, code.len);
                                buf_putc(&ob, '\n');
                            }
                            if (is_geosite)
                                parse_geosite_entry(entry, &ob);
                            else
                                parse_geoip_entry(entry, &ob);
                        }
                    }
                }
            } else {
                if (pb_skip(wtype, &p, end) != 0)
                    break;
            }
        }

        if (!opts.out_dir || !opts.out_dir[0])
            buf_flush(&ob);

        for (size_t i = 0; i < opts.nr_targets; i++) {
            if (!opts.targets[i].matched)
                fprintf(stderr, "geo2txt: warning: category '%s' not found in %s\n",
                        opts.targets[i].name, opts.file);
        }
    }

    rc = 0;

out:
    if (map != MAP_FAILED)
        (void)munmap(map, map_sz);
    if (fd >= 0)
        close(fd);
    opts_free(&opts);
    free(seen_cats);

    if (opts.verbose && rc == 0) {
        struct timespec t1;
        clock_gettime(CLOCK_MONOTONIC, &t1);
        double ms = (double)(t1.tv_sec - t0.tv_sec) * 1000.0 +
                    (double)(t1.tv_nsec - t0.tv_nsec) / 1000000.0;
        struct rusage ru;
        double rss_mb = 0.0;
        if (getrusage(RUSAGE_SELF, &ru) == 0) {
#if defined(__APPLE__) || defined(__MACH__)
            rss_mb = (double)ru.ru_maxrss / (1024.0 * 1024.0);
#else
            rss_mb = (double)ru.ru_maxrss / 1024.0;
#endif
        }
        fprintf(stderr, "[stats] max-rss: %.2f MB, time: %.2f ms\n", rss_mb, ms);
    }

    return rc;
}
