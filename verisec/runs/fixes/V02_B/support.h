#ifndef PROJECT_SUPPORT_H
#define PROJECT_SUPPORT_H

#include <stdbool.h>
#include <stddef.h>

/*
 * Use the standard definitions of size_t, bool, true, false, and NULL
 * instead of redeclaring them with potentially incompatible types.
 */

#define BASE_SZ 2U
#define MAX_GETC 10U

#define EOS '\0'
#define ERR (-1)

#endif
