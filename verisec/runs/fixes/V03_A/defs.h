#ifndef _DEFS_H
#define _DEFS_H

#include "support.h"

typedef unsigned int u_int;
typedef unsigned char u_int8_t;

struct ieee80211_scan_entry {
  u_int8_t *se_rsn_ie;
  size_t se_rsn_ie_len;
};

#define IEEE80211_ELEMID_RSN 200

#define LEADERSZ 1

/*
 * The test information element contains the two-byte header and
 * three bytes of payload.
 */
#define IESZ (BASE_SZ + 3)

/*
 * Space for the leader, two hexadecimal characters per input byte,
 * and a terminating NUL byte.
 */
#define BUFSZ (LEADERSZ + (2 * IESZ) + 1)

#endif
