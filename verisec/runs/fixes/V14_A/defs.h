#ifndef DEFS_H
#define DEFS_H

#include "support.h"

#define GECOS (BASE_SZ + 2)
#define LOGIN (BASE_SZ + 2)

/*
 * In the worst case, every GECOS character is '&' and expands to the
 * maximum-length login name. The conditional also handles a hypothetical
 * LOGIN value smaller than one.
 */
#define BUF ((GECOS) * (((LOGIN) > 1) ? (LOGIN) : 1))

#endif
