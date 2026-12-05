#ifndef COMMON_H
#define COMMON_H

#include <stddef.h>
#include <windows.h>

void printLine(const char *message);
void printBytesLine(const BYTE *data, size_t length);

/*
 * Returns 0 on success and nonzero on failure.
 */
int S17_entry(void);

#endif
