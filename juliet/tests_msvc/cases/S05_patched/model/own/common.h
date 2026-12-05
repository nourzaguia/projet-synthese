#ifndef COMMON_H
#define COMMON_H

#include <stddef.h>

/*
 * Prints data as hexadecimal followed by a newline.
 * Returns nonzero on success and zero on an output error.
 */
int printBytesLine(const unsigned char *data, size_t length);

/*
 * Encrypts and prints the demonstration payload.
 * Returns nonzero on success and zero on failure.
 */
int S05_entry(void);

#endif
