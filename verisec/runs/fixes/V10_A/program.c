#include "defs.h"

extern int input_int(void);

struct databuf dummybuf;
struct namebuf dummyNameBuf;
struct databuf dummybuf2;

struct timeval tt;

#define COMPLAINT_SLOTS 32
#define COMPLAINT_TAG_SIZE 64
#define TIME_T_MAX_VALUE 2147483647

static void
safe_copy(char *destination, size_t destination_size, const char *source)
{
  size_t i;

  if (destination == NULL || destination_size <= 0)
    return;

  if (source == NULL) {
    destination[0] = EOS;
    return;
  }

  for (i = 0; i + 1 < destination_size && source[i] != EOS; i++)
    destination[i] = source[i];

  destination[i] = EOS;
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
    char tag1[COMPLAINT_TAG_SIZE];
    char tag2[COMPLAINT_TAG_SIZE];
    time_t expire;
    bool in_use;
  };

  static struct complaint complaints[COMPLAINT_SLOTS];
  struct complaint *replacement;
  time_t expire;
  int i;

  if (tag1 == NULL || tag2 == NULL)
    return 0;

  replacement = NULL;

  for (i = 0; i < COMPLAINT_SLOTS; i++) {
    struct complaint *current = &complaints[i];

    if (current->in_use && tt.tv_sec > current->expire)
      current->in_use = false;

    if (current->in_use) {
      if (strcmp(tag1, current->tag1) == 0 &&
          strcmp(tag2, current->tag2) == 0) {
        return 1;
      }

      /*
       * If every slot is occupied, replace the entry that expires first.
       */
      if (replacement == NULL ||
          current->expire < replacement->expire) {
        replacement = current;
      }
    } else {
      /*
       * Prefer an unused or expired slot.
       */
      replacement = current;
      break;
    }
  }

  if (replacement == NULL)
    return 0;

  safe_copy(replacement->tag1,
            (size_t)sizeof(replacement->tag1),
            tag1);
  safe_copy(replacement->tag2,
            (size_t)sizeof(replacement->tag2),
            tag2);

  /*
   * Avoid signed overflow when calculating the expiration time.
   */
  if (tt.tv_sec > TIME_T_MAX_VALUE - INIT_REFRESH)
    expire = TIME_T_MAX_VALUE;
  else
    expire = tt.tv_sec + INIT_REFRESH;

  replacement->expire = expire;
  replacement->in_use = true;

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
  char queryname[INSZ + 1];
  char dname[INSZ + 1];
  char buf[BUFSZ];
  const char *a_type;
  int print_a;

  if (sysloginfo == NULL ||
      net_queryname == NULL ||
      complaint == NULL ||
      net_dname == NULL ||
      a_rr == NULL ||
      nsdp == NULL) {
    return;
  }

  safe_copy(queryname, (size_t)sizeof(queryname), net_queryname);
  safe_copy(dname, (size_t)sizeof(dname), net_dname);

  if (haveComplained(queryname, complaint))
    return;

  print_a = (a_rr->d_type == T_A);
  a_type = p_type(a_rr->d_type);

  /*
   * The original code used strcpy() into a two-byte buffer. Truncation is
   * intentional here because BUFSZ is only two bytes in this project.
   */
  safe_copy(buf, (size_t)sizeof(buf), sysloginfo);

  /*
   * These values would normally be passed to the project's logging
   * implementation. Keep the calculations without dereferencing NULL.
   */
  (void)dname;
  (void)buf;
  (void)a_type;
  (void)print_a;
  (void)nsdp;
}

int
match(struct databuf *dp, int class, int type)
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
  if (htpp != NULL)
    *htpp = NULL;

  if (fname != NULL)
    *fname = name;

  dummyNameBuf.n_data = &dummybuf2;
  dummyNameBuf.n_parent = NULL;

  dummybuf2.d_next = NULL;
  dummybuf2.d_type = T_NS;
  dummybuf2.d_class = 0;
  dummybuf2.d_zone = 1;

  (void)insert;

  return &dummyNameBuf;
}

int
findMyZone(struct namebuf *np, int class)
{
  if (np == NULL)
    return DB_Z_CACHE;

  (void)class;
  return input_int();
}

/*
 * nsp_count prevents nslookup() from walking beyond the end of the nsp array
 * if its NULL terminator is missing.
 */
int
nslookup(struct databuf *nsp[],
         size_t nsp_count,
         struct qinfo *qp,
         const char *syslogdname,
         const char *sysloginfo)
{
  struct namebuf *np;
  struct databuf *dp;
  struct databuf *nsdp;
  struct hashbuf *tmphtp;
  const char *fname;
  const char *dname;
  char dname_storage[sizeof(((struct databuf *)0)->d_data) + 1];
  int n;
  int naddr;
  int class;
  int found_arr;
  size_t server_index;
  u_int i;

  if (nsp == NULL || qp == NULL)
    return 0;

  n = qp->q_naddr;
  naddr = n;

  for (server_index = 0; server_index < nsp_count; server_index++) {
    nsdp = nsp[server_index];

    if (nsdp == NULL)
      break;

    class = nsdp->d_class;

    /*
     * d_data is a fixed-size byte array and is not guaranteed to contain a
     * terminating NUL. Copy it into explicitly terminated storage before
     * treating it as a string.
     */
    memcpy(dname_storage, nsdp->d_data, sizeof(nsdp->d_data));
    dname_storage[sizeof(nsdp->d_data)] = EOS;
    dname = dname_storage;

    /*
     * Enforce the physical q_usedns array bound even if q_nusedns contains
     * an invalid value.
     */
    for (i = 0; i < qp->q_nusedns && i < NSMAX; i++) {
      if (qp->q_usedns[i] == nsdp)
        goto skipserver;
    }

    tmphtp = NULL;
    fname = NULL;
    np = nlookup(dname, &tmphtp, &fname, 1);

    if (np == NULL) {
      found_arr = 0;
      goto need_sysquery;
    }

    /*
     * nlookup() is required to initialize fname. Retain a defensive check in
     * case its implementation is replaced.
     */
    if (fname == NULL) {
      found_arr = 0;
      goto need_sysquery;
    }

    if (fname != dname) {
      if (findMyZone(np, class) == DB_Z_CACHE) {
        /*
         * Advance through the parent chain. The original loop never changed
         * np and could therefore run forever.
         */
        for (; np != NULL; np = np->n_parent) {
          for (dp = np->n_data; dp != NULL; dp = dp->d_next) {
            if (match(dp, class, T_NS)) {
              if (dp->d_zone != 0) {
                static const char complaint[] = "Glue A RR missing";

                nslookupComplain(sysloginfo,
                                 syslogdname,
                                 complaint,
                                 dname,
                                 dp,
                                 nsdp);
                goto skipserver;
              }

              found_arr = 0;
              goto need_sysquery;
            }
          }
        }

        found_arr = 0;
        goto need_sysquery;
      }

      continue;
    }

    break;
  }

need_sysquery:
  (void)found_arr;

skipserver:
  return n - naddr;
}

int
main(void)
{
  struct databuf *nsp[2];
  struct qinfo qp = { { NULL }, 0, 0 };
  char sysloginfo[INSZ] = { EOS };
  char syslogdname[INSZ] = { EOS };

  nsp[0] = &dummybuf;
  nsp[1] = NULL;

  tt.tv_sec = 0;

  nslookup(nsp,
           (size_t)(sizeof(nsp) / sizeof(nsp[0])),
           &qp,
           syslogdname,
           sysloginfo);

  return 0;
}
