#ifndef SUPPORT_H
#define SUPPORT_H

#include <stdbool.h>
#include <stddef.h>

#define BASE_SZ 2U
#define MAX_GETC 10U
#define EOS '\0'
#define ERR (-1)

/*
 * Project-specific helper declarations. Standard library functions and types
 * are obtained from their standard headers rather than redeclared here.
 */
char *strrand(char *s);
int istrrand(char *s);
int istrchr(const char *s, int c);
int istrrchr(const char *s, int c);
int istrncmp(const char *s1, int start, const char *s2, size_t n);
int istrstr(const char *haystack, const char *needle);

#endif
