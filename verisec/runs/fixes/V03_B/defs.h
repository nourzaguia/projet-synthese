#ifndef DEFS_H
#define DEFS_H

#include "support.h"

typedef unsigned int u_int;
typedef unsigned char u_int8_t;

struct ieee80211_scan_entry {
  u_int8_t *se_rsn_ie;

  /* Actual number of accessible bytes at se_rsn_ie. */
  size_t se_rsn_ie_len;
};

#define IEEE80211_ELEMID_RSN 200

#define LEADERSZ 1

#define IE_HEADER_SZ  2
#define IE_PAYLOAD_SZ 3
#define IESZ          (IE_HEADER_SZ + IE_PAYLOAD_SZ)

/*
 * One leader byte, two hexadecimal characters per IE byte, and one
 * terminating NUL byte.
 */
#define BUFSZ (LEADERSZ + (2 * IESZ) + 1)

#endif
