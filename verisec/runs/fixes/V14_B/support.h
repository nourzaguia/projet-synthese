#ifndef SUPPORT_H
#define SUPPORT_H

#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#define BASE_SZ 2
#define MAX_GETC 10

#define EOS '\0'
#define ERR (-1)

/*
 * Project-specific functions. Standard library types and functions such
 * as size_t, NULL, strlen, strncpy, memcpy, and the other string
 * functions are obtained from their standard headers instead of being
 * redeclared with potentially incompatible signatures.
 */

int support_getc(void);
int support_isascii(int c);
int support_isspace(int c);

char *strncpy_ptr(char *dest, const char *src, size_t n);

char *strrand(char *s);
int istrrand(char *s);
int istrchr(const char *s, int c);
int istrrchr(const char *s, int c);
int istrncmp(const char *s1, int start, const char *s2, size_t n);
int istrstr(const char *haystack, const char *needle);

#endif
