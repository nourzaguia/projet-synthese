#ifndef SUPPORT_H
#define SUPPORT_H

/*
 * Use the implementation's standard definitions instead of redefining
 * size_t, NULL, bool, EOF, and standard string functions with potentially
 * incompatible types.
 */
#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#define BASE_SZ  2U
#define MAX_GETC 10

/*
 * Project-specific support-function declarations. Standard library functions
 * such as strlen(), strncmp(), memcpy(), and strchr() are provided by their
 * standard headers and are not redeclared here.
 */
char *strrand(char *s);
int istrrand(char *s);
int istrchr(const char *s, int c);
int istrrchr(const char *s, int c);
int istrncmp(const char *s1, int start, const char *s2, size_t n);
int istrstr(const char *haystack, const char *needle);
char *strncpy_ptr(char *dest, const char *src, size_t n);

#endif
