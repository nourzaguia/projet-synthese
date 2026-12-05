#ifndef DEFS_H
#define DEFS_H

#include "support.h"

#define BUFSZ  (BASE_SZ + 4U)
#define INSZ   (BUFSZ + 5U)

/*
 * Dot-stuffing can at most double the input size. The additional byte is for
 * the terminating NUL.
 */
#define OUTSZ  ((2U * INSZ) + 1U)

#endif
