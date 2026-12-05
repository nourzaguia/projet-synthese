#include "defs.h"

static size_t
encode_ie(void *buf, size_t bufsize,
          const u_int8_t *ie, size_t ielen,
          const char *leader, size_t leader_len)
{
  static const char hex[] = "0123456789abcdef";
  u_int8_t *p;
  size_t i;

  if (buf == NULL || ie == NULL)
    return 0;

  if (leader_len > 0 && leader == NULL)
    return 0;

  /*
   * Reserve space for the leader, two hexadecimal characters per input
   * byte, and a terminating NUL byte. The division-based check avoids
   * overflowing while calculating 2 * ielen.
   */
  if (bufsize <= leader_len)
    return 0;

  if (ielen > (bufsize - leader_len - 1) / 2)
    return 0;

  p = (u_int8_t *)buf;

  if (leader_len > 0) {
    memcpy(p, leader, leader_len);
    p += leader_len;
  }

  for (i = 0; i < ielen; ++i) {
    *p++ = (u_int8_t)hex[(ie[i] >> 4) & 0x0f];
    *p++ = (u_int8_t)hex[ie[i] & 0x0f];
  }

  *p = EOS;

  return (size_t)(p - (u_int8_t *)buf);
}

static int
giwscan_cb(const struct ieee80211_scan_entry *se)
{
  u_int8_t buf[BUFSZ];
  char rsn_leader[LEADERSZ] = { 'R' };
  size_t declared_ie_len;
  size_t encoded_len;

  if (se == NULL)
    return ERR;

  if (se->se_rsn_ie == NULL)
    return ERR;

  /* Two bytes are required for the element ID and payload length. */
  if (se->se_rsn_ie_len < 2)
    return ERR;

  if (se->se_rsn_ie[0] != IEEE80211_ELEMID_RSN)
    return 0;

  declared_ie_len = (size_t)se->se_rsn_ie[1] + 2;

  /*
   * Do not trust the length stored inside the information element unless
   * it is consistent with the actual size of the supplied allocation.
   */
  if (declared_ie_len > se->se_rsn_ie_len)
    return ERR;

  encoded_len = encode_ie(buf, sizeof(buf),
                          se->se_rsn_ie, declared_ie_len,
                          rsn_leader, sizeof(rsn_leader));

  if (encoded_len == 0)
    return ERR;

  /*
   * The real callback can consume or return 'buf' and 'encoded_len' here.
   * The buffer is NUL-terminated, while encoded_len excludes that NUL.
   */
  return 0;
}

int
main(void)
{
  u_int8_t ie[IESZ] = { 0 };
  struct ieee80211_scan_entry se;

  ie[0] = IEEE80211_ELEMID_RSN;
  ie[1] = (u_int8_t)(IESZ - 2);

  se.se_rsn_ie = ie;
  se.se_rsn_ie_len = sizeof(ie);

  if (giwscan_cb(&se) != 0)
    return 1;

  return 0;
}
