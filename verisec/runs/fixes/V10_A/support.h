#ifndef _SUPPORT_H
#define _SUPPORT_H

#define BASE_SZ 2
#define MAX_GETC 10

#ifndef NULL
#define NULL ((void *)0)
#endif

#define EOS 0

#ifndef EOF
#define EOF (-1)
#endif

#define ERR (-1)

typedef unsigned long size_t;
typedef int bool;

#define true 1
#define false 0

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
char *strncat(char *dest, const char *src, size_t n);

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

#endif
