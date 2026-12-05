#ifndef SUPPORT_H
#define SUPPORT_H

#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#define BASE_SZ  2
#define MAX_GETC 10
#define EOS      '\0'
#define ERR      (-1)

/*
 * Project-specific functions.
 *
 * Standard string and memory functions are declared by <string.h>, and
 * standard types such as size_t and bool come from their standard headers.
 */
char *strncpy_ptr(char *dest, const char *src, size_t n);

int support_getc(void);

char *strrand(char *s);
int istrrand(char *s);
int istrchr(const char *s, int c);
int istrrchr(const char *s, int c);
int istrncmp(const char *s1, int start, const char *s2, size_t n);
int istrstr(const char *haystack, const char *needle);

#endif
