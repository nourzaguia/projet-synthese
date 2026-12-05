#include "defs.h"

#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

struct databuf dummybuf = {
    .d_next = NULL,
    .d_type = T_NS,
    .d_data = "ns",
    .d_class = C_ANY,
    .d_flags = 0,
    .d_zone = 0
};

struct databuf dummybuf2 = {
    .d_next = NULL,
    .d_type = T_NS,
    .d_data = "",
    .d_class = C_ANY,
    .d_flags = 0,
    .d_zone = 1
};

struct namebuf dummyNameBuf = {
    .n_hashval = 0,
    .n_next = NULL,
    .n_data = &dummybuf2,
    .n_parent = NULL,
    .n_hash = NULL,
    ._n_name = ""
};

static void
copy_string(char *destination, size_t destination_size, const char *source)
{
    size_t i;

    if (destination == NULL || destination_size == 0) {
        return;
    }

    if (source == NULL) {
        destination[0] = '\0';
        return;
    }

    for (i = 0; i + 1 < destination_size && source[i] != '\0'; ++i) {
        destination[i] = source[i];
    }

    destination[i] = '\0';
}

const char *
p_type(int type)
{
    switch (type) {
    case T_A:
        return "A";
    case T_NS:
        return "NS";
    case T_ANY:
        return "ANY";
    default:
        return "UNKNOWN";
    }
}

int
haveComplained(const char *tag1, const char *tag2)
{
    enum { MAX_COMPLAINTS = 128 };

    struct complaint {
        char tag1[INSZ];
        char tag2[INSZ];
        time_t created;
        bool used;
    };

    static struct complaint list[MAX_COMPLAINTS];
    static atomic_flag list_lock = ATOMIC_FLAG_INIT;

    struct complaint *slot = NULL;
    double oldest_age = -1.0;
    time_t now;
    size_t i;
    int result = 0;

    if (tag1 == NULL || tag2 == NULL) {
        return 0;
    }

    now = time(NULL);

    while (atomic_flag_test_and_set_explicit(&list_lock,
                                              memory_order_acquire)) {
        /* Wait until the short critical section is available. */
    }

    for (i = 0; i < MAX_COMPLAINTS; ++i) {
        double age;

        if (!list[i].used) {
            if (slot == NULL) {
                slot = &list[i];
            }
            continue;
        }

        age = difftime(now, list[i].created);

        if (age >= (double)INIT_REFRESH) {
            list[i].used = false;
            if (slot == NULL) {
                slot = &list[i];
            }
            continue;
        }

        if (strcmp(tag1, list[i].tag1) == 0 &&
            strcmp(tag2, list[i].tag2) == 0) {
            result = 1;
            break;
        }

        /*
         * Remember the oldest live entry so the cache remains bounded
         * if all slots are occupied.
         */
        if (age > oldest_age) {
            oldest_age = age;
            if (slot == NULL) {
                slot = &list[i];
            }
        }
    }

    if (!result) {
        if (slot == NULL) {
            /*
             * This is only possible if all entries were examined without
             * selecting one. Use the first entry as a bounded-cache
             * replacement.
             */
            slot = &list[0];
        }

        copy_string(slot->tag1, sizeof(slot->tag1), tag1);
        copy_string(slot->tag2, sizeof(slot->tag2), tag2);
        slot->created = now;
        slot->used = true;
    }

    atomic_flag_clear_explicit(&list_lock, memory_order_release);
    return result;
}

static void
nslookupComplain(const char *sysloginfo,
                 const char *net_queryname,
                 const char *complaint,
                 const char *net_dname,
                 const struct databuf *a_rr,
                 const struct databuf *nsdp)
{
    char queryname[INSZ];
    char dname[INSZ];
    char info[BUFSZ];
    const char *record_type;

    if (net_queryname == NULL ||
        complaint == NULL ||
        net_dname == NULL ||
        a_rr == NULL) {
        return;
    }

    copy_string(queryname, sizeof(queryname), net_queryname);
    copy_string(dname, sizeof(dname), net_dname);
    copy_string(info, sizeof(info), sysloginfo);

    if (haveComplained(queryname, complaint)) {
        return;
    }

    record_type = p_type(a_rr->d_type);

    fprintf(stderr,
            "%s%s%s: %s for \"%s\" (%s record%s)\n",
            info,
            info[0] != '\0' ? ": " : "",
            queryname,
            complaint,
            dname,
            record_type,
            nsdp != NULL ? "" : ", no NS context");
}

int
match(const struct databuf *dp, int class, int type)
{
    if (dp == NULL) {
        return 0;
    }

    if (dp->d_class != class && class != C_ANY) {
        return 0;
    }

    if (dp->d_type != type && type != T_ANY) {
        return 0;
    }

    return 1;
}

struct namebuf *
nlookup(const char *name,
        struct hashbuf **htpp,
        const char **fname,
        int insert)
{
    (void)insert;

    if (htpp != NULL) {
        *htpp = NULL;
    }

    if (fname != NULL) {
        *fname = name;
    }

    if (name == NULL) {
        return NULL;
    }

    return &dummyNameBuf;
}

int
findMyZone(const struct namebuf *np, int class)
{
    (void)class;

    if (np == NULL) {
        return ERR;
    }

    return DB_Z_CACHE;
}

int
nslookup(struct databuf *const nsp[],
         struct qinfo *qp,
         const char *syslogdname,
         const char *sysloginfo)
{
    size_t server_index;
    size_t used_count;
    unsigned int initial_address_count;

    if (nsp == NULL || qp == NULL) {
        return ERR;
    }

    initial_address_count = qp->q_naddr;
    used_count = qp->q_nusedns;

    if (used_count > NSMAX) {
        used_count = NSMAX;
    }

    /*
     * NSMAX bounds the traversal in case a caller fails to provide a
     * terminating NULL pointer.
     */
    for (server_index = 0; server_index < NSMAX; ++server_index) {
        struct databuf *nsdp = nsp[server_index];
        struct namebuf *np;
        struct hashbuf *tmphtp = NULL;
        const char *fname = NULL;
        char dname[INSZ];
        size_t i;
        bool already_used = false;

        if (nsdp == NULL) {
            break;
        }

        copy_string(dname, sizeof(dname), (const char *)nsdp->d_data);

        for (i = 0; i < used_count; ++i) {
            if (qp->q_usedns[i] == nsdp) {
                already_used = true;
                break;
            }
        }

        if (already_used) {
            continue;
        }

        np = nlookup(dname, &tmphtp, &fname, 1);
        if (np == NULL || fname == NULL) {
            continue;
        }

        if (fname != dname && findMyZone(np, nsdp->d_class) == DB_Z_CACHE) {
            struct namebuf *current = np;
            size_t depth;

            /*
             * Bound parent traversal so a malformed or cyclic name tree
             * cannot cause an infinite loop.
             */
            for (depth = 0;
                 current != NULL && depth < NSMAX;
                 ++depth, current = current->n_parent) {
                struct databuf *dp;

                for (dp = current->n_data; dp != NULL; dp = dp->d_next) {
                    if (!match(dp, nsdp->d_class, T_NS)) {
                        continue;
                    }

                    if (dp->d_zone != DB_Z_CACHE) {
                        static const char complaint[] =
                            "Glue A RR missing";

                        nslookupComplain(sysloginfo,
                                         syslogdname,
                                         complaint,
                                         dname,
                                         dp,
                                         nsdp);
                    }

                    break;
                }
            }
        }
    }

    return (int)qp->q_naddr - (int)initial_address_count;
}

int
main(void)
{
    struct databuf *nsp[2] = {
        &dummybuf,
        NULL
    };
    struct qinfo qp = {0};
    char sysloginfo[INSZ] = "nslookup";
    char syslogdname[INSZ] = "example";

    (void)nslookup(nsp, &qp, syslogdname, sysloginfo);
    return 0;
}
