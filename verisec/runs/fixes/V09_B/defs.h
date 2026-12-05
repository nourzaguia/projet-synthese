#ifndef DEFS_H
#define DEFS_H

#include "support.h"

/*
 * Fixed upper bound used for internal and caller-provided path buffers.
 * Operations reject paths that do not fit rather than truncating them.
 */
#define MAXPATHLEN 4096

int resolve_path(const char *pathname,
                 char *result,
                 size_t result_size,
                 const char *chroot_path);

#endif
