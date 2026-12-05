#ifndef DEFS_H
#define DEFS_H

#include "support.h"

#include <limits.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define MAXPATHLEN ((size_t)PATH_MAX)

char *confined_realpath(const char *pathname,
                        char *result,
                        size_t result_size,
                        const char *chroot_path);

#endif
