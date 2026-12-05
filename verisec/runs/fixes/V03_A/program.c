#include "defs.h"

static u_int
encode_ie(void *buf, size_t bufsize,
          const u_int8_t *ie, size_t ielen,
          const char *leader, size_t leader_len)
{
  static const char hex[] = "0123456789abcdef";
  u_int8_t *p;
  size_t remaining;
  size_t i;

  if (buf == NULL)
    return 0;

  if (ielen > 0 && ie == NULL)
    return 0;

  if (leader_len > 0 && leader == NULL)
    return 0;

  /*
   * Require space for the leader and a terminating NUL byte.
   * Using subtraction here avoids overflow in leader_len + 1.
   */
  if (leader_len >= bufsize)
    return 0;

  remaining = bufsize - leader_len;

  /*
   * Each input byte requires two output bytes. Reserve one byte
   * for the terminating NUL character.
   */
  if (ielen > (remaining - 1) / 2)
    return 0;

  p = (u_int8_t *)buf;

  if (leader_len > 0) {
    memcpy(p, leader, leader_len);
    p += leader_len;
  }

  for (i = 0; i < ielen; i++) {
    *p++ = (u_int8_t)hex[(ie[i] >> 4) & 0x0f];
    *p++ = (u_int8_t)hex[ie[i] & 0x0f];
  }

  *p = EOS;

  return (u_int)(p - (u_int8_t *)buf);
}

static int
giwscan_cb(const struct ieee80211_scan_entry *se)
{
  u_int8_t buf[BUFSZ];
  const char rsn_leader[LEADERSZ] = { 'R' };
  size_t ie_length;
  u_int encoded_length;

  if (se == NULL || se->se_rsn_ie == NULL)
    return ERR;

  /*
   * At least the element ID and length fields must be available
   * before either field can be read.
   */
  if (se->se_rsn_ie_len < 2)
    return ERR;

  if (se->se_rsn_ie[0] != IEEE80211_ELEMID_RSN)
    return 0;

  ie_length = (size_t)se->se_rsn_ie[1] + 2;

  /*
   * Do not trust the embedded length unless it fits within the
   * actual allocation supplied by the scan entry.
   */
  if (ie_length > se->se_rsn_ie_len)
    return ERR;

  encoded_length = encode_ie(buf, sizeof(buf),
                             se->se_rsn_ie, ie_length,
                             rsn_leader, sizeof(rsn_leader));
  if (encoded_length == 0)
    return ERR;

  /*
   * The real application may consume buf and encoded_length here.
   * buf is NUL-terminated, but encoded_length remains the authoritative
   * output length.
   */
  return 0;
}

int
main(void)
{
  struct ieee80211_scan_entry se;
  u_int8_t ie[IESZ] = { 0 };

  ie[0] = IEEE80211_ELEMID_RSN;
  ie[1] = IESZ - 2;

  se.se_rsn_ie = ie;
  se.se_rsn_ie_len = sizeof(ie);

  return giwscan_cb(&se);
}
