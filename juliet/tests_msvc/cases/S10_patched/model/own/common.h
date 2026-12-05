#ifndef COMMON_H
#define COMMON_H

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stddef.h>

#define PASSWORD_MAX_BYTES 1024

/*
 * Reads one password line.
 *
 * Console echo is disabled when stdin is a console. Passwords that exceed
 * the buffer are rejected rather than silently truncated.
 */
BOOL readPassword(
    const char *prompt,
    char *buffer,
    size_t bufferSize,
    size_t *passwordLength
);

/* Clears memory in a way that Windows guarantees will not be optimized out. */
void clearSensitiveMemory(void *buffer, size_t size);

void printLine(const char *text);

#endif
