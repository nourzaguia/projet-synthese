#ifndef SUPPORT_H
#define SUPPORT_H

#define BASE_SZ 2

/*
 * Maximum number of characters one get_tag() operation will consume.
 * This prevents an unbounded input stream from keeping the parser in its
 * whitespace or value loops indefinitely.
 */
#define MAX_GETC 4096

#ifndef NULL
#define NULL ((void *)0)
#endif

#define EOS 0
#define EOF (-1)
#define ERR (-1)

typedef unsigned int size_t;
typedef int bool;

#define true 1
#define false 0

char *strchr(const char *s, int c);
char *strrchr(const char *s, int c);
char *strstr(const char *haystack, const char *needle);
char *strncpy(char *dest, const char *src, size_t n);
char *strncpy_ptr(char *dest, const char *src, size_t n);
char *strcpy(char *dest, const char *src);
unsigned int strlen(const char *s);
int strncmp(const char *s1, const char *s2, size_t n);
int strcmp(const char *s1, const char *s2);
char *strcat(char *dest, const char *src);

void *memcpy(void *dest, const void *src, size_t n);

int isascii(int c);
int isspace(int c);

int getc(void);

char *strrand(char *s);
int istrrand(char *s);
int istrchr(const char *s, int c);
int istrrchr(const char *s, int c);
int istrncmp(const char *s1, int start, const char *s2, size_t n);
int istrstr(const char *haystack, const char *needle);

char *strncat(char *dest, const char *src, size_t n);

#endif
