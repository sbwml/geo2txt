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
#define TARGET_NAME_MAX 128
#define TARGET_TAG_MAX 64
#define ATTR_NAME_MAX 32
#define TARGET_ATTRS_MAX 8
#define TARGETS_STATIC_MAX 32

struct target {
    char name[TARGET_NAME_MAX];
    size_t len;
    char tag[TARGET_TAG_MAX];
    size_t tag_len;
    char attrs[TARGET_ATTRS_MAX][ATTR_NAME_MAX];
    size_t attr_lens[TARGET_ATTRS_MAX];
    size_t nr_attrs;
    size_t count;
};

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

static int write_domain(struct slice s, struct out_buf *out, const struct target *tgt) {
    const uint8_t *p = s.p;
    const uint8_t *end = s.p + s.len;
    int64_t type = 0;
    struct slice val = {0};
    bool has_val = false;
    bool matched_attr = false;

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
        } else if (fnum == 3 && wtype == 2) {
            if (tgt && tgt->nr_attrs > 0 && !matched_attr) {
                struct slice attr_slice;
                if (pb_bytes(&p, end, &attr_slice) != 0)
                    break;
                const uint8_t *ap = attr_slice.p;
                const uint8_t *aend = attr_slice.p + attr_slice.len;
                while (ap < aend) {
                    uint64_t atag;
                    if (pb_varint(&ap, aend, &atag) != 0)
                        break;
                    uint32_t afnum = (uint32_t)(atag >> 3);
                    uint32_t awtype = (uint32_t)(atag & 7);

                    if (afnum == 1 && awtype == 2) {
                        struct slice key_slice;
                        if (pb_bytes(&ap, aend, &key_slice) != 0)
                            break;
                        for (size_t k = 0; k < tgt->nr_attrs; k++) {
                            if (key_slice.len == tgt->attr_lens[k] &&
                                !strncasecmp((const char *)key_slice.p, tgt->attrs[k], key_slice.len)) {
                                matched_attr = true;
                                break;
                            }
                        }
                        if (matched_attr)
                            break;
                    } else {
                        if (pb_skip(awtype, &ap, aend) != 0)
                            break;
                    }
                }
            } else {
                if (pb_skip(wtype, &p, end) != 0)
                    break;
            }
        } else {
            if (pb_skip(wtype, &p, end) != 0)
                break;
        }
    }

    if (!has_val || val.len == 0)
        return 0;

    if (tgt && tgt->nr_attrs > 0 && !matched_attr)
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

static size_t parse_geosite_entry(struct slice entry, struct out_buf *out, const struct target *tgt) {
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
            if (write_domain(item, out, tgt))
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
        memset(tgt, 0, sizeof(*tgt));
        for (size_t i = 0; i < len; i++)
            tgt->name[i] = (char)tolower((unsigned char)start[i]);
        tgt->name[len] = '\0';
        tgt->len = len;

        const char *at = memchr(tgt->name, '@', tgt->len);
        if (at && opts->subcmd && strcmp(opts->subcmd, "geosite") == 0) {
            tgt->tag_len = (size_t)(at - tgt->name);
            if (tgt->tag_len >= sizeof(tgt->tag))
                tgt->tag_len = sizeof(tgt->tag) - 1;
            memcpy(tgt->tag, tgt->name, tgt->tag_len);
            tgt->tag[tgt->tag_len] = '\0';

            const char *cur = at + 1;
            const char *name_end = tgt->name + tgt->len;
            while (cur < name_end && tgt->nr_attrs < TARGET_ATTRS_MAX) {
                const char *next_at = memchr(cur, '@', (size_t)(name_end - cur));
                const char *seg_end = next_at ? next_at : name_end;
                size_t seg_len = (size_t)(seg_end - cur);
                if (seg_len > 0) {
                    if (seg_len >= ATTR_NAME_MAX)
                        seg_len = ATTR_NAME_MAX - 1;
                    bool attr_dup = false;
                    for (size_t a = 0; a < tgt->nr_attrs; a++) {
                        if (tgt->attr_lens[a] == seg_len && !memcmp(tgt->attrs[a], cur, seg_len)) {
                            attr_dup = true;
                            break;
                        }
                    }
                    if (!attr_dup) {
                        memcpy(tgt->attrs[tgt->nr_attrs], cur, seg_len);
                        tgt->attrs[tgt->nr_attrs][seg_len] = '\0';
                        tgt->attr_lens[tgt->nr_attrs] = seg_len;
                        tgt->nr_attrs++;
                    }
                }
                if (!next_at)
                    break;
                cur = next_at + 1;
            }

            char *out_p = tgt->name;
            memcpy(out_p, tgt->tag, tgt->tag_len);
            out_p += tgt->tag_len;
            for (size_t a = 0; a < tgt->nr_attrs; a++) {
                *out_p++ = '@';
                memcpy(out_p, tgt->attrs[a], tgt->attr_lens[a]);
                out_p += tgt->attr_lens[a];
            }
            *out_p = '\0';
            tgt->len = (size_t)(out_p - tgt->name);
        } else {
            tgt->tag_len = tgt->len;
            if (tgt->tag_len >= sizeof(tgt->tag))
                tgt->tag_len = sizeof(tgt->tag) - 1;
            memcpy(tgt->tag, tgt->name, tgt->tag_len);
            tgt->tag[tgt->tag_len] = '\0';
            tgt->nr_attrs = 0;
        }

        bool dup = false;
        for (size_t i = 0; i < opts->nr_targets; i++) {
            if (opts->targets[i].len == tgt->len && !strcmp(opts->targets[i].name, tgt->name)) {
                dup = true;
                break;
            }
        }
        if (dup)
            continue;

        opts->nr_targets++;
    }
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

static size_t export_entry(struct opts *opts, struct slice entry, const char *name,
                           const struct target *tgt, bool is_geosite,
                           struct seen_cat **seen, size_t *nr_seen, size_t *cap_seen,
                           struct out_buf *stdout_ob) {
    size_t cnt = 0;
    if (opts->out_dir && opts->out_dir[0]) {
        char path[1024];
        size_t dlen = strlen(opts->out_dir);
        while (dlen > 0 && (opts->out_dir[dlen - 1] == '/' || opts->out_dir[dlen - 1] == '\\'))
            dlen--;

        int n = snprintf(path, sizeof(path), "%.*s/%s_%s.txt",
                         (int)dlen, opts->out_dir, opts->subcmd, name);
        if (n < 0 || (size_t)n >= sizeof(path)) {
            fprintf(stderr, "geo2txt: output path too long: %s_%s.txt\n",
                    opts->subcmd, name);
            return 0;
        }

        const char *fmode = is_first_open(seen, nr_seen, cap_seen, name) ? "wb" : "ab";
        FILE *fp = fopen(path, fmode);
        if (!fp) {
            fprintf(stderr, "geo2txt: open %s: %s\n", path, strerror(errno));
            return 0;
        }

        struct out_buf f_ob = { .fp = fp };
        if (is_geosite)
            cnt = parse_geosite_entry(entry, &f_ob, tgt);
        else
            cnt = parse_geoip_entry(entry, &f_ob);

        buf_flush(&f_ob);
        fclose(fp);
    } else {
        size_t prev_len = stdout_ob->len;
        if (opts->export_all || opts->nr_targets > 1) {
            buf_puts(stdout_ob, "# Category: ");
            buf_puts(stdout_ob, name);
            buf_putc(stdout_ob, '\n');
        }
        if (is_geosite)
            cnt = parse_geosite_entry(entry, stdout_ob, tgt);
        else
            cnt = parse_geoip_entry(entry, stdout_ob);

        if (cnt == 0 && (opts->export_all || opts->nr_targets > 1))
            stdout_ob->len = prev_len;
    }
    return cnt;
}

static void usage(const char *prog) {
    fprintf(stderr,
        "geo2txt %s - geosite & geoip unpacking CLI tool\n\n"
        "usage: %s <geosite|geoip> -f <file.dat> [options]\n\n"
        "options:\n"
        "  -f, --file <path>     Input .dat file path (required)\n"
        "  -e, --export <name>   Export category (repeatable or comma-separated, or 'all')\n"
        "                        Supports 'tag[@attr]' for geosite (e.g. steam@cn)\n"
        "  -o, --out <dir>       Output directory (default: stdout)\n"
        "  -v, --verbose         Print memory and timing statistics\n"
        "  -V, --version         Show version information\n"
        "  -h, --help            Show this help message\n\n"
        "examples:\n"
        "  %s geosite -f geosite.dat\n"
        "  %s geosite -f geosite.dat -e cn,apple\n"
        "  %s geosite -f geosite.dat -e steam@cn\n"
        "  %s geoip -f geoip.dat -e all -o ./rules\n",
        VERSION, prog, prog, prog, prog, prog);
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
        rc = 0;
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
                    if (opts.export_all) {
                        char lower[TARGET_NAME_MAX];
                        size_t clen = code.len < sizeof(lower) - 1 ? code.len : sizeof(lower) - 1;
                        for (size_t i = 0; i < clen; i++)
                            lower[i] = (char)tolower((unsigned char)code.p[i]);
                        lower[clen] = '\0';

                        (void)export_entry(&opts, entry, lower, NULL, is_geosite,
                                           &seen_cats, &nr_seen, &cap_seen, &ob);
                    } else {
                        for (size_t t = 0; t < opts.nr_targets; t++) {
                            struct target *tgt = &opts.targets[t];
                            if (tgt->tag_len == code.len &&
                                !strncasecmp(tgt->tag, (const char *)code.p, code.len)) {
                                tgt->count += export_entry(&opts, entry, tgt->name, tgt, is_geosite,
                                                           &seen_cats, &nr_seen, &cap_seen, &ob);
                            }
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

        rc = 0;
        for (size_t i = 0; i < opts.nr_targets; i++) {
            if (opts.targets[i].count == 0) {
                fprintf(stderr, "geo2txt: category '%s' not found in %s\n",
                        opts.targets[i].name, opts.file);
                rc = 1;
                if (opts.out_dir && opts.out_dir[0]) {
                    char path[1024];
                    size_t dlen = strlen(opts.out_dir);
                    while (dlen > 0 && (opts.out_dir[dlen - 1] == '/' || opts.out_dir[dlen - 1] == '\\'))
                        dlen--;
                    snprintf(path, sizeof(path), "%.*s/%s_%s.txt",
                             (int)dlen, opts.out_dir, opts.subcmd, opts.targets[i].name);
                    unlink(path);
                }
            }
        }
    }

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
