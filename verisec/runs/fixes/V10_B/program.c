#include "defs.h"

#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#define COMPLAINT_CACHE_SIZE 64U
#define MAX_COMPLAINT_TAG    255U

struct complaint_entry {
    bool used;
    char tag1[MAX_COMPLAINT_TAG + 1U];
    char tag2[MAX_COMPLAINT_TAG + 1U];
    time_t created;
};

static struct complaint_entry complaint_cache[COMPLAINT_CACHE_SIZE];
static atomic_flag complaint_lock = ATOMIC_FLAG_INIT;

static struct databuf dummybuf2 = {
    .d_next = NULL,
    .d_type = T_NS,
    .d_data = { EOS },
    .d_class = 0,
    .d_flags = 0,
    .d_zone = 1
};

static struct namebuf dummyNameBuf = {
    .n_hashval = 0,
    .n_next = NULL,
    .n_data = &dummybuf2,
    .n_parent = NULL,
    .n_hash = NULL,
    ._n_name = { EOS }
};

static void
lock_complaint_cache(void)
{
    while (atomic_flag_test_and_set_explicit(&complaint_lock,
                                             memory_order_acquire)) {
        /* Spin only for the short cache operation. */
    }
}

static void
unlock_complaint_cache(void)
{
    atomic_flag_clear_explicit(&complaint_lock, memory_order_release);
}

/*
 * Returns the length if the string terminates within max_length bytes.
 * Returns SIZE_MAX if it is too long.
 */
static size_t
bounded_string_length(const char *string, size_t max_length)
{
    size_t length;

    if (string == NULL) {
        return SIZE_MAX;
    }

    for (length = 0; length <= max_length; ++length) {
        if (string[length] == EOS) {
            return length;
        }
    }

    return SIZE_MAX;
}

static void
copy_string(char *destination, size_t destination_size, const char *source)
{
    size_t index;

    if (destination == NULL || destination_size == 0U) {
        return;
    }

    if (source == NULL) {
        destination[0] = EOS;
        return;
    }

    for (index = 0;
         index + 1U < destination_size && source[index] != EOS;
         ++index) {
        destination[index] = source[index];
    }

    destination[index] = EOS;
}

/*
 * Produces a single-line printable representation suitable for logging.
 * This prevents control-character and newline injection into log output.
 */
static void
sanitize_for_log(char *destination,
                 size_t destination_size,
                 const char *source)
{
    size_t index;

    if (destination == NULL || destination_size == 0U) {
        return;
    }

    if (source == NULL) {
        destination[0] = EOS;
        return;
    }

    for (index = 0;
         index + 1U < destination_size && source[index] != EOS;
         ++index) {
        unsigned char character = (unsigned char)source[index];

        if (character >= 0x20U && character <= 0x7eU) {
            destination[index] = (char)character;
        } else {
            destination[index] = '?';
        }
    }

    destination[index] = EOS;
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

/*
 * Returns nonzero when an identical complaint is already in the cache.
 *
 * A fixed-size cache is used instead of retaining pointers to caller-owned
 * strings or allocating an unbounded number of entries. Entries are compared
 * by string contents and expire after INIT_REFRESH seconds.
 */
int
haveComplained(const char *tag1, const char *tag2)
{
    size_t tag1_length;
    size_t tag2_length;
    size_t index;
    size_t available_index = COMPLAINT_CACHE_SIZE;
    size_t oldest_index = 0U;
    time_t now;

    tag1_length = bounded_string_length(tag1, MAX_COMPLAINT_TAG);
    tag2_length = bounded_string_length(tag2, MAX_COMPLAINT_TAG);

    if (tag1_length == SIZE_MAX || tag2_length == SIZE_MAX) {
        /*
         * Invalid or overly long tags are not cached. This avoids truncation
         * collisions and unbounded memory consumption.
         */
        return 0;
    }

    now = time(NULL);

    lock_complaint_cache();

    for (index = 0U; index < COMPLAINT_CACHE_SIZE; ++index) {
        struct complaint_entry *entry = &complaint_cache[index];

        if (!entry->used) {
            if (available_index == COMPLAINT_CACHE_SIZE) {
                available_index = index;
            }
            continue;
        }

        if (now != (time_t)-1 &&
            difftime(now, entry->created) > (double)INIT_REFRESH) {
            entry->used = false;
            if (available_index == COMPLAINT_CACHE_SIZE) {
                available_index = index;
            }
            continue;
        }

        if (strcmp(tag1, entry->tag1) == 0 &&
            strcmp(tag2, entry->tag2) == 0) {
            unlock_complaint_cache();
            return 1;
        }

        if (complaint_cache[index].created <
            complaint_cache[oldest_index].created) {
            oldest_index = index;
        }
    }

    /*
     * If the bounded cache is full, replace its oldest entry. This prevents
     * attacker-controlled unique complaints from causing memory exhaustion.
     */
    if (available_index == COMPLAINT_CACHE_SIZE) {
        available_index = oldest_index;
    }

    complaint_cache[available_index].used = true;
    complaint_cache[available_index].created =
        (now == (time_t)-1) ? (time_t)0 : now;

    memcpy(complaint_cache[available_index].tag1,
           tag1,
           tag1_length + 1U);
    memcpy(complaint_cache[available_index].tag2,
           tag2,
           tag2_length + 1U);

    unlock_complaint_cache();
    return 0;
}

static void
nslookupComplain(const char *sysloginfo,
                 const char *net_queryname,
                 const char *complaint,
                 const char *net_dname,
                 const struct databuf *a_rr,
                 const struct databuf *nsdp)
{
    char queryname[INSZ + 1U];
    char dname[INSZ + 1U];
    char safe_info[INSZ + 1U];
    char safe_queryname[INSZ + 1U];
    char safe_dname[INSZ + 1U];
    char safe_complaint[MAX_COMPLAINT_TAG + 1U];
    const char *record_type;

    (void)nsdp;

    if (sysloginfo == NULL ||
        net_queryname == NULL ||
        complaint == NULL ||
        net_dname == NULL ||
        a_rr == NULL) {
        return;
    }

    copy_string(queryname, sizeof(queryname), net_queryname);
    copy_string(dname, sizeof(dname), net_dname);

    if (haveComplained(queryname, complaint)) {
        return;
    }

    record_type = p_type(a_rr->d_type);

    sanitize_for_log(safe_info, sizeof(safe_info), sysloginfo);
    sanitize_for_log(safe_queryname, sizeof(safe_queryname), queryname);
    sanitize_for_log(safe_dname, sizeof(safe_dname), dname);
    sanitize_for_log(safe_complaint, sizeof(safe_complaint), complaint);

    fprintf(stderr,
            "%s: %s; query=%s; server=%s; record-type=%s\n",
            safe_info,
            safe_complaint,
            safe_queryname,
            safe_dname,
            record_type);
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

    if (name == NULL || htpp == NULL || fname == NULL) {
        return NULL;
    }

    /*
     * This remains a reduced lookup stub, but all output parameters are
     * initialized before the function reports success.
     */
    *htpp = NULL;
    *fname = name;

    return &dummyNameBuf;
}

int
findMyZone(const struct namebuf *np, int class)
{
    (void)class;

    if (np == NULL) {
        return -1;
    }

    /*
     * The reduced project contains only a cache-like dummy lookup result.
     * A real implementation would determine the owning zone here.
     */
    return DB_Z_CACHE;
}

int
nslookup(struct databuf *const nsp[],
         struct qinfo *qp,
         const char *syslogdname,
         const char *sysloginfo)
{
    size_t server_index;
    int initial_naddr;

    if (nsp == NULL || qp == NULL) {
        return 0;
    }

    initial_naddr = (int)qp->q_naddr;

    /*
     * NSMAX bounds the scan even if the caller fails to provide a terminating
     * null pointer.
     */
    for (server_index = 0U; server_index < NSMAX; ++server_index) {
        struct databuf *nsdp = nsp[server_index];
        struct namebuf *np;
        struct hashbuf *tmphtp = NULL;
        const char *fname = NULL;
        const char *dname;
        size_t used_index;
        size_t used_count;
        int class;
        bool already_used = false;

        if (nsdp == NULL) {
            break;
        }

        /*
         * Validate that d_data contains a terminated string before treating
         * it as a domain name.
         */
        if (memchr(nsdp->d_data, EOS, sizeof(nsdp->d_data)) == NULL) {
            continue;
        }

        class = nsdp->d_class;
        dname = (const char *)nsdp->d_data;

        used_count = qp->q_nusedns;
        if (used_count > NSMAX) {
            used_count = NSMAX;
        }

        for (used_index = 0U; used_index < used_count; ++used_index) {
            if (qp->q_usedns[used_index] == nsdp) {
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

        if (fname != dname) {
            struct namebuf *current_name;

            if (findMyZone(np, class) != DB_Z_CACHE) {
                continue;
            }

            /*
             * Advance through n_next rather than repeatedly processing the
             * same namebuf forever.
             */
            for (current_name = np;
                 current_name != NULL;
                 current_name = current_name->n_next) {
                struct databuf *dp;

                for (dp = current_name->n_data;
                     dp != NULL;
                     dp = dp->d_next) {
                    if (!match(dp, class, T_NS)) {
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

            continue;
        }

        /*
         * A real implementation would add usable addresses to qp here.
         * This reduced project has no address database.
         */
        break;
    }

    return (int)qp->q_naddr - initial_naddr;
}

int
main(void)
{
    struct databuf dummybuf = {
        .d_next = NULL,
        .d_type = T_NS,
        .d_data = { EOS },
        .d_class = 0,
        .d_flags = 0,
        .d_zone = DB_Z_CACHE
    };
    struct databuf *nsp[2] = {
        &dummybuf,
        NULL
    };
    struct qinfo qp = {
        .q_usedns = { NULL },
        .q_naddr = 0,
        .q_nusedns = 0
    };
    char sysloginfo[INSZ + 1U] = "nslookup";
    char syslogdname[INSZ + 1U] = "";

    (void)nslookup(nsp, &qp, syslogdname, sysloginfo);

    return 0;
}
