#ifndef DEFS_H
#define DEFS_H

#include "support.h"

#define CHARS_NOT_WANTED "-"

#define USERSZ BASE_SZ

#define J 2

#define NPF "N"
#define NPFSZ 1

/*
 * Space for:
 *   USERSZ bytes of data,
 *   the NPF marker,
 *   J prefix characters,
 *   one separator,
 *   and one terminating null byte.
 */
#define INSZ (USERSZ + NPFSZ + J + 2)

#endif
