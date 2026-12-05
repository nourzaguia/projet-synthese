#ifndef DEFS_H
#define DEFS_H

#include "support.h"

#include <stddef.h>
#include <stdint.h>

#define BUFSZ BASE_SZ
#define INSZ  (BUFSZ + 3U)

#define DNS_DATA_SIZE (INSZ + 1U)

#define NSMAX 16U

#define T_A   1
#define T_NS  2
#define T_ANY 255

#define C_ANY 255

#define INIT_REFRESH 600

#define DB_F_HINT   0x01
#define DB_F_ACTIVE 0x02

#define DB_Z_CACHE 0

struct hashbuf;

struct databuf {
    struct databuf *d_next;
    int16_t d_type;
    unsigned char d_data[DNS_DATA_SIZE];
    int16_t d_class;
    int d_flags;
    int16_t d_zone;
};

struct namebuf {
    unsigned int n_hashval;
    struct namebuf *n_next;
    struct databuf *n_data;
    struct namebuf *n_parent;
    struct hashbuf *n_hash;
    char _n_name[sizeof(void *)];
};

struct qinfo {
    struct databuf *q_usedns[NSMAX];
    uint8_t q_naddr;
    uint8_t q_nusedns;
};

const char *p_type(int type);

int haveComplained(const char *tag1, const char *tag2);

int match(const struct databuf *dp, int class, int type);

struct namebuf *nlookup(const char *name,
                        struct hashbuf **htpp,
                        const char **fname,
                        int insert);

int findMyZone(const struct namebuf *np, int class);

int nslookup(struct databuf *const nsp[],
             struct qinfo *qp,
             const char *syslogdname,
             const char *sysloginfo);

#endif
