#ifndef SUPPORT_H
#define SUPPORT_H

#include <stdbool.h>
#include <stddef.h>

#define BASE_SZ 2
#define MAX_GETC 10
#define EOS '\0'
#define ERR (-1)

/*
 * String and memory function declarations use the standard size_t type,
 * rather than a signed int typedef.
 */
char *strchr(const char *s, int c);
char *strrchr(const char *s, int c);
char *strstr(const char *haystack, const char *needle);
char *strncpy(char *dest, const char *src, size_t n);
char *strncpy_ptr(char *dest, const char *src, size_t n);
char *strcpy(char *dest, const char *src);
size_t strlen(const char *s);
int strncmp(const char *s1, const char *s2, size_t n);
int strcmp(const char *s1, const char *s2);
char *strcat(char *dest, const char *src);

void *memcpy(void *dest, const void *src, size_t n);

int isascii(int c);
int isspace(int c);

/* Project-specific input function, named to avoid colliding with stdio getc. */
int support_getc(void);

char *strrand(char *s);
int istrrand(char *s);
int istrchr(const char *s, int c);
int istrrchr(const char *s, int c);
int istrncmp(const char *s1, int start, const char *s2, size_t n);
int istrstr(const char *haystack, const char *needle);

char *strncat(char *dest, const char *src, size_t n);

#endif
