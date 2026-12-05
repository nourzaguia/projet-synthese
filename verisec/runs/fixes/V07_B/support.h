#ifndef PROJECT_SUPPORT_H
#define PROJECT_SUPPORT_H

#include <stddef.h>

#define BASE_SZ ((size_t)2)

/*
 * Returns the next input byte as an unsigned-char value converted to int,
 * or EOF when no input remains.
 */
int input_int(void);

/*
 * Reads the next non-whitespace ASCII byte into *result.
 * Returns 1 on success and 0 on EOF.
 */
int read_nonspace_ascii(int *result);

#endif
