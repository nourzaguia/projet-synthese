#ifndef DEFS_H
#define DEFS_H

#include "support.h"

/*
 * PATH_MAX is optional on POSIX systems. The function still checks the
 * actual resolved path length before copying it into this buffer.
 */
#ifdef PATH_MAX
#define MAXPATHLEN PATH_MAX
#else
#define MAXPATHLEN 4096
#endif

char *fb_realpath(const char *path, char *resolved, size_t resolved_size);

#endif
