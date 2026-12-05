#ifndef DEFS_H
#define DEFS_H

#include "support.h"

/*
 * Returns a dynamically allocated canonical absolute path.
 * The caller must free the returned string.
 */
char *fb_realpath(const char *path);

#endif
