#ifndef SUPPORT_H
#define SUPPORT_H

/*
 * Use the standard definitions and declarations rather than redefining
 * size_t, bool, NULL, and standard library functions with potentially
 * incompatible types.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#define BASE_SZ 2
#define MAX_GETC 10
#define EOS '\0'
#define ERR (-1)

/* Project-specific support functions. */
char *strncpy_ptr(char *dest, const char *src, size_t n);

char *strrand(char *s);
int istrrand(char *s);
int istrchr(const char *s, int c);
int istrrchr(const char *s, int c);
int istrncmp(const char *s1, int start, const char *s2, size_t n);
int istrstr(const char *haystack, const char *needle);

#endif
