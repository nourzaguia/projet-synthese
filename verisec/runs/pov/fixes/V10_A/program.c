#include "defs.h"

#include <string.h>
#include <time.h>

struct databuf dummybuf;
struct namebuf dummyNameBuf;
struct databuf dummybuf2;

#define MAX_COMPLAINTS 32

static void
copy_span(char *dest, size_t dest_size,
          const char *src, size_t src_size)
{
  size_t i = 0;

  if (dest == NULL || dest_size == 0)
    return;

  if (src != NULL) {
    while (i + 1 < dest_size && i < src_size && src[i] != EOS) {
      dest[i] = src[i];
      ++i;
    }
  }

  dest[i] = EOS;
}

static void
copy_string(char *dest, size_t dest_size, const char *src)
{
  size_t i = 0;

  if (dest == NULL || dest_size == 0)
    return;

  if (src != NULL) {
    while (i + 1 < dest_size && src[i] != EOS) {
      dest[i] = src[i];
      ++i;
    }
  }

  dest[i] = EOS;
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
  struct complaint {
    int used;
    char tag1[INSZ];
    char tag2[INSZ];
    time_t created;
  };

  static struct complaint list[MAX_COMPLAINTS];
  static size_t replacement_index;
  time_t now;
  size_t free_index = MAX_COMPLAINTS;
  size_t i;

  if (tag1 == NULL || tag2 == NULL)
    return 0;

  now = time(NULL);

  for (i = 0; i < MAX_COMPLAINTS; ++i) {
    if (!list[i].used) {
      if (free_index == MAX_COMPLAINTS)
        free_index = i;
      continue;
    }

    /*
     * difftime avoids overflowing time_t by adding INIT_REFRESH
     * directly to a timestamp.
     */
    if (now != (time_t)-1 &&
        difftime(now, list[i].created) > (double)INIT_REFRESH) {
      list[i].used = 0;
      if (free_index == MAX_COMPLAINTS)
        free_index = i;
      continue;
    }

    if (strcmp(tag1, list[i].tag1) == 0 &&
        strcmp(tag2, list[i].tag2) == 0) {
      return 1;
    }
  }

  if (free_index == MAX_COMPLAINTS) {
    free_index = replacement_index;
    replacement_index =
      (replacement_index + 1U) % MAX_COMPLAINTS;
  }

  copy_string(list[free_index].tag1,
              sizeof list[free_index].tag1,
              tag1);
  copy_string(list[free_index].tag2,
              sizeof list[free_index].tag2,
              tag2);
  list[free_index].created = now;
  list[free_index].used = 1;

  return 0;
}

static void
nslookupComplain(const char *sysloginfo,
                 size_t sysloginfo_size,
                 const char *net_queryname,
                 size_t net_queryname_size,
                 const char *complaint,
                 const char *net_dname,
                 size_t net_dname_size,
                 const struct databuf *a_rr,
                 const struct databuf *nsdp)
{
  char queryname[INSZ];
  char dname[INSZ];
  char buf[BUFSZ];
  const char *a_type;
  int print_a;

  if (complaint == NULL || a_rr == NULL || nsdp == NULL)
    return;

  copy_span(queryname, sizeof queryname,
            net_queryname, net_queryname_size);
  copy_span(dname, sizeof dname,
            net_dname, net_dname_size);

  if (sysloginfo != NULL &&
      !haveComplained(queryname, complaint)) {
    print_a = (a_rr->d_type == T_A);
    a_type = p_type(a_rr->d_type);

    copy_span(buf, sizeof buf, sysloginfo, sysloginfo_size);

    /*
     * The original reduced program does not provide a logging
     * function. Keep these values available without performing an
     * unsafe copy or dereferencing a null type string.
     */
    (void)dname;
    (void)buf;
    (void)print_a;
    (void)a_type;
  }
}

int
match(const struct databuf *dp, int class, int type)
{
  if (dp == NULL)
    return 0;

  if (dp->d_class != class && class != C_ANY)
    return 0;

  if (dp->d_type != type && type != T_ANY)
    return 0;

  return 1;
}

struct namebuf *
nlookup(const char *name,
        struct hashbuf **htpp,
        const char **fname,
        int insert)
{
  (void)insert;

  if (htpp != NULL)
    *htpp = NULL;

  if (fname != NULL)
    *fname = name;

  memset(&dummyNameBuf, 0, sizeof dummyNameBuf);
  memset(&dummybuf2, 0, sizeof dummybuf2);

  dummyNameBuf.n_data = &dummybuf2;
  dummybuf2.d_type = T_NS;
  dummybuf2.d_zone = 1;

  return &dummyNameBuf;
}

int
findMyZone(const struct namebuf *np, int class)
{
  const struct databuf *dp;

  if (np == NULL)
    return -1;

  for (dp = np->n_data; dp != NULL; dp = dp->d_next) {
    if ((dp->d_class == class || class == C_ANY) &&
        dp->d_zone == DB_Z_CACHE) {
      return DB_Z_CACHE;
    }
  }

  return -1;
}

int
nslookup(struct databuf *const nsp[],
         size_t nsp_count,
         struct qinfo *qp,
         const char *syslogdname,
         size_t syslogdname_size,
         const char *sysloginfo,
         size_t sysloginfo_size)
{
  size_t server_index;
  size_t used_count;
  unsigned int n;
  unsigned int naddr;

  if (nsp == NULL || qp == NULL)
    return 0;

  n = qp->q_naddr;
  naddr = n;

  used_count = qp->q_nusedns;
  if (used_count > NSMAX)
    used_count = NSMAX;

  for (server_index = 0;
       server_index < nsp_count && nsp[server_index] != NULL;
       ++server_index) {
    struct databuf *nsdp = nsp[server_index];
    struct namebuf *np;
    struct hashbuf *tmphtp = NULL;
    const char *fname = NULL;
    char dname[INSZ];
    int class;
    size_t i;
    int already_used = 0;

    class = nsdp->d_class;

    copy_span(dname, sizeof dname,
              (const char *)nsdp->d_data,
              sizeof nsdp->d_data);

    for (i = 0; i < used_count; ++i) {
      if (qp->q_usedns[i] == nsdp) {
        already_used = 1;
        break;
      }
    }

    if (already_used)
      continue;

    np = nlookup(dname, &tmphtp, &fname, 1);
    if (np == NULL)
      continue;

    if (fname != dname) {
      if (findMyZone(np, class) == DB_Z_CACHE) {
        struct namebuf *current;

        for (current = np;
             current != NULL;
             current = current->n_parent) {
          struct databuf *dp;

          for (dp = current->n_data;
               dp != NULL;
               dp = dp->d_next) {
            if (match(dp, class, T_NS)) {
              if (dp->d_zone != DB_Z_CACHE) {
                static const char complaint[] =
                  "Glue A RR missing";

                nslookupComplain(sysloginfo,
                                 sysloginfo_size,
                                 syslogdname,
                                 syslogdname_size,
                                 complaint,
                                 dname,
                                 sizeof dname,
                                 dp,
                                 nsdp);
              }

              /*
               * A matching record has been handled. Advancing the
               * outer traversal prevents the former infinite loop.
               */
              break;
            }
          }
        }
      }

      continue;
    }

    break;
  }

  return (int)(n - naddr);
}

int
main(void)
{
  struct databuf *nsp[2];
  struct qinfo qp = { { NULL }, 0, 0 };
  char sysloginfo[INSZ] = { EOS };
  char syslogdname[INSZ] = { EOS };

  memset(&dummybuf, 0, sizeof dummybuf);

  nsp[0] = &dummybuf;
  nsp[1] = NULL;

  (void)nslookup(nsp,
                 sizeof nsp / sizeof nsp[0],
                 &qp,
                 syslogdname,
                 sizeof syslogdname,
                 sysloginfo,
                 sizeof sysloginfo);

  return 0;
}
