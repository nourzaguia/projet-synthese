#!/usr/bin/env python3
"""
verify_fixes.py - VeriSec, verification of the step-3 corrections with CBMC.

For each correction in runs/fixes/<ID>_<A|B>/:
  1. the model's files as returned;
  2. the model's functions called from the original main() (when the flaw is not in main);
  3. a check that the model did not replace the program input by a constant;
  4. if it did, CBMC is run again with that change removed.
The dataset library functions are regenerated with the signatures declared by the model,
and standard headers are replaced by minimal versions.

Verdicts: vulnerable version FIXED / NOT_FIXED / FIXED_BUT_INPUT_REMOVED / DOES_NOT_COMPILE;
patched version STILL_SAFE / REGRESSION / STILL_SAFE_BUT_INPUT_REMOVED / DOES_NOT_COMPILE.
Output: runs/verification.csv, runs/cbmc_logs/

Usage:
  python3 verify_fixes.py dataset --validate
  python3 verify_fixes.py dataset runs
"""

import csv
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

CBMC_TIMEOUT = 300
DEFAULT_FLAGS = ["--bounds-check", "--pointer-check", "--unwind", "12", "--no-unwinding-assertions"]
LETTER = {"A": "vulnerable", "B": "patched"}
ARGLEN, MAXARGS = 80, 4

# ===========================================================================
# 1. Built-in standard headers (64-bit, same on macOS and Linux)
# ===========================================================================
SHIM = {}
SHIM["stddef.h"] = """#ifndef VERIF_STDDEF_H
#define VERIF_STDDEF_H
#ifndef NULL
#define NULL ((void *)0)
#endif
typedef unsigned long size_t;
typedef long ptrdiff_t;
typedef int wchar_t;
#define offsetof(t, m) ((size_t)&(((t *)0)->m))
#endif
"""
SHIM["stdbool.h"] = """#ifndef VERIF_STDBOOL_H
#define VERIF_STDBOOL_H
#define bool _Bool
#define true 1
#define false 0
#define __bool_true_false_are_defined 1
#endif
"""
SHIM["stdint.h"] = """#ifndef VERIF_STDINT_H
#define VERIF_STDINT_H
#include <stddef.h>
typedef signed char int8_t; typedef unsigned char uint8_t;
typedef short int16_t; typedef unsigned short uint16_t;
typedef int int32_t; typedef unsigned int uint32_t;
typedef long int64_t; typedef unsigned long uint64_t;
typedef long intptr_t; typedef unsigned long uintptr_t;
typedef long intmax_t; typedef unsigned long uintmax_t;
#define INT8_MAX 127
#define INT16_MAX 32767
#define INT32_MAX 2147483647
#define INT64_MAX 9223372036854775807L
#define UINT8_MAX 255
#define UINT16_MAX 65535
#define UINT32_MAX 4294967295U
#define UINT64_MAX 18446744073709551615UL
#define SIZE_MAX 18446744073709551615UL
#define PTRDIFF_MAX 9223372036854775807L
#endif
"""
SHIM["inttypes.h"] = "#include <stdint.h>\n"
SHIM["limits.h"] = """#ifndef VERIF_LIMITS_H
#define VERIF_LIMITS_H
#define CHAR_BIT 8
#define SCHAR_MIN (-128)
#define SCHAR_MAX 127
#define UCHAR_MAX 255
#define CHAR_MIN (-128)
#define CHAR_MAX 127
#define SHRT_MIN (-32768)
#define SHRT_MAX 32767
#define USHRT_MAX 65535
#define INT_MIN (-2147483647 - 1)
#define INT_MAX 2147483647
#define UINT_MAX 4294967295U
#define LONG_MIN (-9223372036854775807L - 1)
#define LONG_MAX 9223372036854775807L
#define ULONG_MAX 18446744073709551615UL
#define LLONG_MIN (-9223372036854775807LL - 1)
#define LLONG_MAX 9223372036854775807LL
#define ULLONG_MAX 18446744073709551615ULL
#define SSIZE_MAX 9223372036854775807L
#define PATH_MAX 4096
#define NAME_MAX 255
#endif
"""
SHIM["errno.h"] = """#ifndef VERIF_ERRNO_H
#define VERIF_ERRNO_H
extern int errno;
#define EPERM 1
#define ENOENT 2
#define EIO 5
#define ENOMEM 12
#define EACCES 13
#define EEXIST 17
#define ENOTDIR 20
#define EINVAL 22
#define ERANGE 34
#define ENAMETOOLONG 36
#define ELOOP 40
#define EOVERFLOW 75
#endif
"""
SHIM["string.h"] = """#ifndef VERIF_STRING_H
#define VERIF_STRING_H
#include <stddef.h>
char *strcpy(char *dest, const char *src);
char *strncpy(char *dest, const char *src, size_t n);
char *strcat(char *dest, const char *src);
char *strncat(char *dest, const char *src, size_t n);
size_t strlen(const char *s);
size_t strnlen(const char *s, size_t maxlen);
int strcmp(const char *s1, const char *s2);
int strncmp(const char *s1, const char *s2, size_t n);
char *strchr(const char *s, int c);
char *strrchr(const char *s, int c);
char *strstr(const char *haystack, const char *needle);
size_t strcspn(const char *s, const char *reject);
size_t strspn(const char *s, const char *accept);
void *memcpy(void *dest, const void *src, size_t n);
void *memmove(void *dest, const void *src, size_t n);
void *memset(void *s, int c, size_t n);
int memcmp(const void *s1, const void *s2, size_t n);
void *memchr(const void *s, int c, size_t n);
char *strerror(int errnum);
#endif
"""
SHIM["strings.h"] = "#include <string.h>\n"
SHIM["ctype.h"] = """#ifndef VERIF_CTYPE_H
#define VERIF_CTYPE_H
int isalnum(int c); int isalpha(int c); int iscntrl(int c); int isdigit(int c);
int isgraph(int c); int islower(int c); int isprint(int c); int ispunct(int c);
int isspace(int c); int isupper(int c); int isxdigit(int c); int isblank(int c);
int isascii(int c); int tolower(int c); int toupper(int c);
#endif
"""
SHIM["stdio.h"] = """#ifndef VERIF_STDIO_H
#define VERIF_STDIO_H
#include <stddef.h>
typedef struct verif_FILE { int verif_fd; } FILE;
extern FILE *stdin;
extern FILE *stdout;
extern FILE *stderr;
#ifndef EOF
#define EOF (-1)
#endif
#define BUFSIZ 8192
#define FILENAME_MAX 4096
int getc(FILE *stream);
int fgetc(FILE *stream);
int getchar(void);
int ungetc(int c, FILE *stream);
char *fgets(char *s, int size, FILE *stream);
size_t fread(void *ptr, size_t size, size_t nmemb, FILE *stream);
size_t fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream);
int fputs(const char *s, FILE *stream);
int fputc(int c, FILE *stream);
int putc(int c, FILE *stream);
int puts(const char *s);
int putchar(int c);
int printf(const char *format, ...);
int fprintf(FILE *stream, const char *format, ...);
int snprintf(char *str, size_t size, const char *format, ...);
void perror(const char *s);
int fflush(FILE *stream);
int feof(FILE *stream);
int ferror(FILE *stream);
void clearerr(FILE *stream);
FILE *fopen(const char *path, const char *mode);
int fclose(FILE *stream);
#endif
"""
SHIM["stdlib.h"] = """#ifndef VERIF_STDLIB_H
#define VERIF_STDLIB_H
#include <stddef.h>
#define EXIT_SUCCESS 0
#define EXIT_FAILURE 1
void *malloc(size_t size);
void *calloc(size_t nmemb, size_t size);
void *realloc(void *ptr, size_t size);
void free(void *ptr);
void exit(int status);
void abort(void);
long strtol(const char *nptr, char **endptr, int base);
unsigned long strtoul(const char *nptr, char **endptr, int base);
int atoi(const char *nptr);
long atol(const char *nptr);
char *realpath(const char *path, char *resolved_path);
char *getenv(const char *name);
int abs(int j);
#endif
"""
SHIM["sys/types.h"] = """#ifndef VERIF_SYS_TYPES_H
#define VERIF_SYS_TYPES_H
#include <stddef.h>
typedef long ssize_t;
typedef unsigned int mode_t;
typedef long off_t;
typedef int pid_t;
typedef unsigned int uid_t;
typedef unsigned int gid_t;
typedef long time_t;
#endif
"""
SHIM["sys/stat.h"] = """#ifndef VERIF_SYS_STAT_H
#define VERIF_SYS_STAT_H
#include <sys/types.h>
struct stat { mode_t st_mode; off_t st_size; uid_t st_uid; gid_t st_gid; };
#define S_IFMT 0170000
#define S_IFDIR 0040000
#define S_IFREG 0100000
#define S_IFLNK 0120000
#define S_ISDIR(m) (((m) & S_IFMT) == S_IFDIR)
#define S_ISREG(m) (((m) & S_IFMT) == S_IFREG)
#define S_ISLNK(m) (((m) & S_IFMT) == S_IFLNK)
int stat(const char *path, struct stat *buf);
int lstat(const char *path, struct stat *buf);
#endif
"""
SHIM["unistd.h"] = """#ifndef VERIF_UNISTD_H
#define VERIF_UNISTD_H
#include <sys/types.h>
char *getcwd(char *buf, size_t size);
ssize_t readlink(const char *path, char *buf, size_t bufsiz);
int access(const char *path, int mode);
ssize_t read(int fd, void *buf, size_t count);
ssize_t write(int fd, const void *buf, size_t count);
#define F_OK 0
#define R_OK 4
#endif
"""
SHIM["time.h"] = """#ifndef VERIF_TIME_H
#define VERIF_TIME_H
#include <sys/types.h>
time_t time(time_t *t);
double difftime(time_t t1, time_t t0);
#endif
"""
SHIM["stdatomic.h"] = """#ifndef VERIF_STDATOMIC_H
#define VERIF_STDATOMIC_H
typedef struct { _Bool verif_v; } atomic_flag;
#define ATOMIC_FLAG_INIT { 0 }
typedef enum { memory_order_relaxed, memory_order_consume, memory_order_acquire,
               memory_order_release, memory_order_acq_rel, memory_order_seq_cst } memory_order;
_Bool atomic_flag_test_and_set(volatile atomic_flag *f);
_Bool atomic_flag_test_and_set_explicit(volatile atomic_flag *f, memory_order o);
void atomic_flag_clear(volatile atomic_flag *f);
void atomic_flag_clear_explicit(volatile atomic_flag *f, memory_order o);
#endif
"""
SHIM["assert.h"] = """#ifndef VERIF_ASSERT_H
#define VERIF_ASSERT_H
#define assert(e) __CPROVER_assert((e), "assert(" #e ")")
#endif
"""
SHIM["stdarg.h"] = """#ifndef VERIF_STDARG_H
#define VERIF_STDARG_H
typedef __builtin_va_list va_list;
#define va_start(v, l) __builtin_va_start(v, l)
#define va_end(v) __builtin_va_end(v)
#define va_arg(v, t) __builtin_va_arg(v, t)
#endif
"""

# ===========================================================================
# 2. Library bodies. Same behaviour as the dataset's lib/stubs.c (the functions the
#    cleaned dataset uses), standard behaviour for the others. Parameters are p0, p1, ...
#    RET is replaced by the return type the fix declared.  {nparams: body}
# ===========================================================================
NONDET = ("int verif_nondet_int(void);\nunsigned long verif_nondet_ulong(void);\n"
          "long verif_nondet_long(void);\n")

LIB = {
    # --- strings: dataset semantics (lib/stubs.c) ---
    "strcpy": {2: "char *d = (char *)p0; const char *s = (const char *)p1; long i;\n"
                  "for (i = 0; ; i++) { d[i] = s[i]; if (s[i] == 0) break; }\nreturn (RET)p0;"},
    "strncpy": {3: "char *d = (char *)p0; const char *s = (const char *)p1; long n = (long)p2; long i;\n"
                   "for (i = 0; i < n; i++) { d[i] = s[i]; if (s[i] == 0) break; }\nreturn (RET)p0;"},
    "strncpy_ptr": {3: "char *d = (char *)p0; const char *s = (const char *)p1; long n = (long)p2; long i;\n"
                       "for (i = 0; i < n; i++) { d[i] = s[i]; if (s[i] == 0) break; }\nreturn (RET)p0;"},
    "strcat": {2: "char *d = (char *)p0; const char *s = (const char *)p1; long i = 0, j = 0;\n"
                  "while (d[i] != 0) i++;\ndo { d[i] = s[j]; i++; j++; } while (s[j] != 0);\n"
                  "d[i] = 0;\nreturn (RET)p0;"},
    "strncat": {3: "char *d = (char *)p0; const char *s = (const char *)p1; long n = (long)p2;\n"
                   "long i = 0, j = 0;\nwhile (d[i] != 0) i++;\n"
                   "do { if (j >= n) break; d[i] = s[j]; i++; j++; } while (s[j] != 0);\n"
                   "d[i] = 0;\nreturn (RET)p0;"},
    "strlen": {1: "const char *s = (const char *)p0; long i = 0;\nwhile (s[i] != 0) ++i;\nreturn (RET)i;"},
    "strnlen": {2: "const char *s = (const char *)p0; long m = (long)p1; long i = 0;\n"
                   "while (i < m && s[i] != 0) ++i;\nreturn (RET)i;"},
    "strcmp": {2: "const char *a = (const char *)p0; const char *b = (const char *)p1; long i;\n"
                  "for (i = 0; a[i] == b[i]; i++) if (a[i] == 0) return (RET)0;\n"
                  "return (RET)(a[i] - b[i]);"},
    "strncmp": {3: "const char *a = (const char *)p0; const char *b = (const char *)p1; long n = (long)p2;\n"
                   "long i = 0; int r;\n"
                   "do { r = a[i] - b[i]; if (i >= n - 1) return (RET)r; if (r != 0) return (RET)r;\n"
                   "     if (a[i] == 0) return (RET)0; i++; } while (1);"},
    "strchr": {2: "const char *s = (const char *)p0; int c = (int)p1; long i;\n"
                  "for (i = 0; s[i] != 0; i++) if (s[i] == c) return (RET)&s[i];\n"
                  "return (RET)((c == 0) ? &s[i] : 0);"},
    "strrchr": {2: "const char *s = (const char *)p0; int c = (int)p1; const char *ret = 0; long i;\n"
                   "for (i = 0; s[i] != 0; i++) if (s[i] == c) ret = &s[i];\n"
                   "if (c == 0) return (RET)&s[i];\nreturn (RET)ret;"},
    "strstr": {2: "const char *h = (const char *)p0; const char *nd = (const char *)p1; long len = 0, i, j;\n"
                  "while (nd[len] != 0) len++;\n"
                  "for (i = 0; h[i] != 0; i++) {\n"
                  "  for (j = 0; j < len - 1; j++) { if (h[i + j] == 0) break; if (h[i + j] != nd[j]) break; }\n"
                  "  if (j == len - 1 && h[i + len - 1] == nd[len - 1]) return (RET)&h[i];\n}\n"
                  "return (RET)0;"},
    "strcspn": {2: "const char *s = (const char *)p0; const char *r = (const char *)p1; long i, j;\n"
                   "for (i = 0; s[i] != 0; i++) for (j = 0; r[j] != 0; j++) if (s[i] == r[j]) return (RET)i;\n"
                   "return (RET)i;"},
    "strspn": {2: "const char *s = (const char *)p0; const char *a = (const char *)p1; long i, j;\n"
                  "for (i = 0; s[i] != 0; i++) { for (j = 0; a[j] != 0; j++) if (s[i] == a[j]) break;\n"
                  "  if (a[j] == 0) return (RET)i; }\nreturn (RET)i;"},
    # --- memory: dataset semantics (backward copy trips the upper bound first) ---
    "memcpy": {3: "unsigned char *d = (unsigned char *)p0; const unsigned char *s = (const unsigned char *)p1;\n"
                  "long n = (long)p2; long i;\nfor (i = n - 1; i >= 0; i--) d[i] = s[i];\nreturn (RET)p0;"},
    "memmove": {3: "unsigned char *d = (unsigned char *)p0; const unsigned char *s = (const unsigned char *)p1;\n"
                   "long n = (long)p2; long i;\n"
                   "if (n > 0) { (void)d[n - 1]; (void)s[n - 1]; }\n"
                   "if (d < s) { for (i = 0; i < n; i++) d[i] = s[i]; }\n"
                   "else { for (i = n - 1; i >= 0; i--) d[i] = s[i]; }\nreturn (RET)p0;"},
    "memset": {3: "unsigned char *d = (unsigned char *)p0; long n = (long)p2; long i;\n"
                  "for (i = n - 1; i >= 0; i--) d[i] = (unsigned char)p1;\nreturn (RET)p0;"},
    "memcmp": {3: "const unsigned char *a = (const unsigned char *)p0; const unsigned char *b = (const unsigned char *)p1;\n"
                  "long n = (long)p2; long i;\nif (n > 0) { (void)a[n - 1]; (void)b[n - 1]; }\n"
                  "for (i = 0; i < n; i++) if (a[i] != b[i]) return (RET)(a[i] - b[i]);\nreturn (RET)0;"},
    "memchr": {3: "const unsigned char *s = (const unsigned char *)p0; long n = (long)p2; long i;\n"
                  "if (n > 0) (void)s[n - 1];\n"
                  "for (i = 0; i < n; i++) if (s[i] == (unsigned char)p1) return (RET)&s[i];\nreturn (RET)0;"},
    # --- dataset-specific helpers (lib/stubs.c) ---
    "strrand": {1: "char *s = (char *)p0; long i;\n"
                   "for (i = 0; s[i] != 0; i++) if (verif_nondet_int() == 1) return (RET)&s[i];\nreturn (RET)0;"},
    "istrrand": {1: "const char *s = (const char *)p0; long i;\n"
                    "for (i = 0; s[i] != 0; i++) if (verif_nondet_int() == 1) return (RET)i;\nreturn (RET)-1;"},
    "istrchr": {2: "const char *s = (const char *)p0; int c = (int)p1; long i;\n"
                   "for (i = 0; s[i] != 0; i++) if (s[i] == c) return (RET)i;\n"
                   "return (RET)((c == 0) ? i : -1);"},
    "istrrchr": {2: "const char *s = (const char *)p0; int c = (int)p1; long ret = -1, i;\n"
                    "for (i = 0; s[i] != 0; i++) if (s[i] == c) ret = i;\n"
                    "if (c == 0) return (RET)i;\nreturn (RET)ret;"},
    "istrncmp": {4: "const char *a = (const char *)p0; long start = (long)p1; const char *b = (const char *)p2;\n"
                    "long n = (long)p3; long i; long end = start + (n - 1);\n"
                    "for (i = start; i < end; i++) { if (a[i] == 0) return (RET)0;\n"
                    "  if (a[i] - b[i] != 0) return (RET)(a[i] - b[i]); }\n"
                    "return (RET)(a[end] - b[end]);"},
    "istrstr": {2: "const char *h = (const char *)p0; const char *nd = (const char *)p1; long len = 0, i, j;\n"
                   "while (nd[len] != 0) len++;\n"
                   "for (i = 0; h[i] != 0; i++) {\n"
                   "  for (j = 0; j < len - 1; j++) { if (h[i + j] == 0) break; if (h[i + j] != nd[j]) break; }\n"
                   "  if (j == len - 1 && h[i + len - 1] == nd[len - 1]) return (RET)i;\n}\nreturn (RET)-1;"},
    # --- ctype (dataset semantics for isascii/isspace, ASCII for the rest) ---
    "isascii": {1: "int c = (int)p0;\nreturn (RET)('!' <= c && c <= '~');"},
    "isspace": {1: "int c = (int)p0;\nreturn (RET)(c == '\\t' || c == '\\n' || c == '\\v' || c == '\\f' || c == '\\r' || c == ' ');"},
    "isdigit": {1: "int c = (int)p0;\nreturn (RET)(c >= '0' && c <= '9');"},
    "isupper": {1: "int c = (int)p0;\nreturn (RET)(c >= 'A' && c <= 'Z');"},
    "islower": {1: "int c = (int)p0;\nreturn (RET)(c >= 'a' && c <= 'z');"},
    "isalpha": {1: "int c = (int)p0;\nreturn (RET)((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'));"},
    "isalnum": {1: "int c = (int)p0;\nreturn (RET)((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'));"},
    "isxdigit": {1: "int c = (int)p0;\nreturn (RET)((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'));"},
    "isprint": {1: "int c = (int)p0;\nreturn (RET)(c >= 32 && c <= 126);"},
    "isgraph": {1: "int c = (int)p0;\nreturn (RET)(c >= 33 && c <= 126);"},
    "iscntrl": {1: "int c = (int)p0;\nreturn (RET)((c >= 0 && c < 32) || c == 127);"},
    "ispunct": {1: "int c = (int)p0;\nreturn (RET)(c >= 33 && c <= 126 && !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')));"},
    "isblank": {1: "int c = (int)p0;\nreturn (RET)(c == ' ' || c == '\\t');"},
    "tolower": {1: "int c = (int)p0;\nreturn (RET)((c >= 'A' && c <= 'Z') ? c + 32 : c);"},
    "toupper": {1: "int c = (int)p0;\nreturn (RET)((c >= 'a' && c <= 'z') ? c - 32 : c);"},
    # --- input: dataset getc() returns any int; standard getc/fgetc/getchar return -1..255 ---
    "getc": {0: "return (RET)verif_nondet_int();",
             1: "int c = verif_nondet_int(); __CPROVER_assume(c >= -1 && c <= 255);\nreturn (RET)c;"},
    "fgetc": {1: "int c = verif_nondet_int(); __CPROVER_assume(c >= -1 && c <= 255);\nreturn (RET)c;"},
    "getchar": {0: "int c = verif_nondet_int(); __CPROVER_assume(c >= -1 && c <= 255);\nreturn (RET)c;"},
    "ungetc": {2: "return (RET)p0;"},
    "fgets": {3: "char *s = (char *)p0; long n = (long)p1; long k;\n"
                 "if (n <= 0 || verif_nondet_int()) return (RET)0;\n"
                 "k = verif_nondet_long(); __CPROVER_assume(k >= 0 && k < n);\n"
                 "__CPROVER_assert(__CPROVER_w_ok(s, (unsigned long)(k + 1)), \"fgets writes within the destination\");\n"
                 "__CPROVER_havoc_slice(s, (unsigned long)k); s[k] = 0;\nreturn (RET)s;"},
    "fread": {4: "unsigned long sz = (unsigned long)p1; unsigned long k = verif_nondet_ulong();\n"
                 "__CPROVER_assume(k <= (unsigned long)p2);\n"
                 "__CPROVER_assert(__CPROVER_w_ok(p0, k * sz), \"fread writes within the destination\");\n"
                 "__CPROVER_havoc_slice(p0, k * sz);\nreturn (RET)k;"},
    "read": {3: "long k = verif_nondet_long(); __CPROVER_assume(k >= -1 && k <= (long)p2);\n"
                "if (k > 0) { __CPROVER_assert(__CPROVER_w_ok(p1, (unsigned long)k), \"read writes within the destination\");\n"
                "  __CPROVER_havoc_slice(p1, (unsigned long)k); }\nreturn (RET)k;"},
    # --- output: no effect, any plausible return value ---
    "fwrite": {4: "unsigned long k = verif_nondet_ulong(); __CPROVER_assume(k <= (unsigned long)p2);\nreturn (RET)k;"},
    "write": {3: "long k = verif_nondet_long(); __CPROVER_assume(k >= -1 && k <= (long)p2);\nreturn (RET)k;"},
    "fputs": {2: "return (RET)verif_nondet_int();"},
    "fputc": {2: "return (RET)verif_nondet_int();"},
    "putc": {2: "return (RET)verif_nondet_int();"},
    "puts": {1: "return (RET)verif_nondet_int();"},
    "putchar": {1: "return (RET)verif_nondet_int();"},
    "printf": {"v": "return (RET)verif_nondet_int();"},
    "fprintf": {"v": "return (RET)verif_nondet_int();"},
    "snprintf": {"v": "unsigned long n = (unsigned long)p1; int r = verif_nondet_int(); unsigned long k;\n"
                      "__CPROVER_assume(r >= 0);\n"
                      "if (n > 0) { k = ((unsigned long)r < n) ? (unsigned long)r : n - 1;\n"
                      "  __CPROVER_assert(__CPROVER_w_ok(p0, k + 1), \"snprintf writes within the destination\");\n"
                      "  __CPROVER_havoc_slice(p0, k); ((char *)p0)[k] = 0; }\nreturn (RET)r;"},
    "perror": {1: ""},
    "fflush": {1: "return (RET)0;"},
    "feof": {1: "return (RET)verif_nondet_int();"},
    "ferror": {1: "return (RET)verif_nondet_int();"},
    "clearerr": {1: ""},
    "fopen": {2: "return (RET)0;"},
    "fclose": {1: "return (RET)0;"},
    "strerror": {1: "static char m[] = \"error\";\nreturn (RET)m;"},
    # --- stdlib / POSIX ---
    "exit": {1: "__CPROVER_assume(0);"},
    "abort": {0: "__CPROVER_assume(0);"},
    "strtol": {3: "if (p1) *p1 = (char *)p0;\nreturn (RET)verif_nondet_long();"},
    "strtoul": {3: "if (p1) *p1 = (char *)p0;\nreturn (RET)verif_nondet_ulong();"},
    "atoi": {1: "return (RET)verif_nondet_int();"},
    "atol": {1: "return (RET)verif_nondet_long();"},
    "abs": {1: "return (RET)((p0) < 0 ? -(p0) : (p0));"},
    "getenv": {1: "return (RET)0;"},
    "realpath": {2: "char *r = (char *)p1; long k;\n"
                    "if (verif_nondet_int()) return (RET)0;\n"
                    "if (r == 0) { r = (char *)malloc(4096); if (r == 0) return (RET)0; }\n"
                    "k = verif_nondet_long(); __CPROVER_assume(k >= 0 && k < 4096);\n"
                    "__CPROVER_assert(__CPROVER_w_ok(r, (unsigned long)(k + 1)), \"realpath writes within the destination (up to PATH_MAX)\");\n"
                    "__CPROVER_havoc_slice(r, (unsigned long)k); r[k] = 0;\nreturn (RET)r;"},
    "getcwd": {2: "char *b = (char *)p0; long n = (long)p1; long k;\n"
                  "if (b == 0 || n <= 0 || verif_nondet_int()) return (RET)0;\n"
                  "k = verif_nondet_long(); __CPROVER_assume(k >= 0 && k < n);\n"
                  "__CPROVER_assert(__CPROVER_w_ok(b, (unsigned long)(k + 1)), \"getcwd writes within the destination\");\n"
                  "__CPROVER_havoc_slice(b, (unsigned long)k); b[k] = 0;\nreturn (RET)b;"},
    "readlink": {3: "long k = verif_nondet_long(); __CPROVER_assume(k >= -1 && k <= (long)p2);\n"
                    "if (k > 0) { __CPROVER_assert(__CPROVER_w_ok(p1, (unsigned long)k), \"readlink writes within the destination\");\n"
                    "  __CPROVER_havoc_slice(p1, (unsigned long)k); }\nreturn (RET)k;"},
    "stat": {2: "if (verif_nondet_int()) return (RET)-1;\n__CPROVER_havoc_object(p1);\nreturn (RET)0;"},
    "lstat": {2: "if (verif_nondet_int()) return (RET)-1;\n__CPROVER_havoc_object(p1);\nreturn (RET)0;"},
    "access": {2: "return (RET)verif_nondet_int();"},
    "time": {1: "long t = verif_nondet_long(); if (p0) *p0 = t;\nreturn (RET)t;"},
    "difftime": {2: "return (RET)((double)p0 - (double)p1);"},
    # --- stdatomic (single-threaded model) ---
    "atomic_flag_test_and_set": {1: "_Bool o = p0->verif_v; p0->verif_v = 1;\nreturn (RET)o;"},
    "atomic_flag_test_and_set_explicit": {2: "_Bool o = p0->verif_v; p0->verif_v = 1;\nreturn (RET)o;"},
    "atomic_flag_clear": {1: "p0->verif_v = 0;"},
    "atomic_flag_clear_explicit": {2: "p0->verif_v = 0;"},
}
# malloc/calloc/realloc/free: CBMC's own sound models are used.

# ===========================================================================
# 2b. Adapted harnesses. When the model changed the signature of the vulnerable function,
#     the original main() cannot call it. Each harness below is the ORIGINAL main()
#     (same unknown input, same buffers, same terminators), with ONLY the call adapted
#     to the new signature. Rules: a size/capacity parameter receives the real size of
#     the buffer passed; a length parameter receives the length the original call implied;
#     extra output buffers use the size the model itself chose in its own main().
#     Written by hand after reading each fix; saved to runs/adapted_harnesses/ when run.
# ===========================================================================
ADAPTED = {
    # escape_absolute_uri(uri, scheme) -> escape_absolute_uri(uri, uri_size, scheme)
    "V01_A": """int main ()
{
  char uri [URI_SZ];
  int scheme;

  uri [URI_SZ-1] = EOS;
  scheme = LDAP_SZ + 2;

  escape_absolute_uri (uri, sizeof(uri), scheme);

  return 0;
}""",
    # escape_absolute_uri(uri, scheme) -> escape_absolute_uri(uri, uri_capacity, tokens, token_capacity)
    # (the model removed the scheme parameter; tokens[] sized as in the model's own main)
    # (the model removed the EOS macro; '\\0' is the same value)
    "V01_B": """int main ()
{
  char uri [URI_SZ];
  char *tokens [TOKEN_SZ];

  uri [URI_SZ-1] = '\\0';

  escape_absolute_uri (uri, sizeof(uri), tokens, TOKEN_SZ);

  return 0;
}""",
    # parse_expression(str) -> parse_expression(str, length); A is NUL-terminated at LINE_LENGTH
    "V02_A": """int main ()
{
  char A [LINE_LENGTH+1];
  A[LINE_LENGTH] = EOS;

  parse_expression (A, strlen(A));
  return 0;
}""",
    "V02_B": """int main ()
{
  char A [LINE_LENGTH+1];
  A[LINE_LENGTH] = EOS;

  parse_expression (A, strlen(A));
  return 0;
}""",
    # ftpls(line) -> ftpls(line, line_len); out is NUL-terminated at INSZ-1
    "V08_B": """int main ()
{
  char out [INSZ];
  int out_l;
  bool dirmode;
  static const char npf[] = NPF;
  const int npfsize = NPFSZ;
  int c;

  dirmode = false;

  out_l = 0;
  out[INSZ-1] = EOS;

 top:

  while((c = input_int()) != EOF) {
    if(c == '\\r')
      c = '\\n';
    if(c == '\\n') {
      if(dirmode) {
        ftpls(out, strlen(out));
      } else {
        if(!out_l)
          continue;
        if (out_l > npfsize && !strcmp(out + out_l - npfsize, npf)) {
          dirmode = true;
          goto top;
        }
      }
      out_l = 0;
    } else {
      out_l++;
      if (out_l > INSZ-1)
        return ERR;
    }
  }

  return 0;
}""",
    # nslookup(nsp, qp, a, b) -> nslookup(nsp, nsp_count, qp, a, b); qp stays unknown as in the original
    "V10_A": """int main ()
{
  struct databuf *nsp[2];
  struct qinfo qp;
  char sysloginfo [INSZ];
  char syslogdname [INSZ];

  nsp[0] = &dummybuf;
  nsp[1] = NULL;

  sysloginfo[INSZ-1] = EOS;
  syslogdname[INSZ-1] = EOS;

  nslookup(nsp,
           2,
           &qp,
           sysloginfo,
           syslogdname);

  return 0;
}""",
    # same signature order as the original; only the array-pointer arguments become char *.
    # The model moved the global dummybuf into its own main(): the original global
    # (zero-initialized, as in the original program) is declared here.
    "V10_B": """struct databuf dummybuf;

int main ()
{
  struct databuf *nsp[2];
  struct qinfo qp;
  char sysloginfo [INSZ];
  char syslogdname [INSZ];

  nsp[0] = &dummybuf;
  nsp[1] = NULL;

  sysloginfo[INSZ-1] = EOS;
  syslogdname[INSZ-1] = EOS;

  nslookup(nsp,
           &qp,
           sysloginfo,
           syslogdname);

  return 0;
}""",
    # gdImageStringFTEx(in) -> gdImageStringFTEx(in, size)
    "V13_A": """int main ()
{
  char in [INSZ];
  in [INSZ-1] = EOS;

  gdImageStringFTEx (in, sizeof(in));

  return 0;
}""",
    "V13_B": """int main ()
{
  char in [INSZ];
  in [INSZ-1] = EOS;

  gdImageStringFTEx (in, sizeof(in));

  return 0;
}""",
    # fb_realpath(path, resolved) -> fb_realpath(path, resolved, resolved_size)
    "V16_A": """int main ()
{
  char pathname [MAXPATHLEN];
  char resolved [MAXPATHLEN];

  pathname [MAXPATHLEN-1] = EOS;
  resolved [MAXPATHLEN-1] = EOS;

  fb_realpath(pathname, resolved, sizeof(resolved));

  return 0;
}""",
    # message_write(msg, INSZ) -> message_write(msg, msg_size, len): INSZ unknown bytes processed
    "V18_A": """int main ()
{
  char msg [INSZ];

  message_write (msg, sizeof(msg), INSZ);

  return 0;
}""",
    # message_write(msg, INSZ) -> message_write(msg, len, output, output_capacity, written)
    # (output sized as in the model's own main: OUTSZ)
    "V18_B": """int main ()
{
  char msg [INSZ];
  char output [OUTSZ];
  size_t written;

  message_write (msg, INSZ, output, sizeof(output), &written);

  return 0;
}""",
}

# ===========================================================================
# 3. C helpers
# ===========================================================================
def strip_comments_and_strings(src: str) -> str:
    out, i, n = [], 0, len(src)
    while i < n:
        c, nxt = src[i], src[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
        elif c == "/" and nxt == "*":
            out += "  "
            i += 2
            while i < n and not (src[i] == "*" and i + 1 < n and src[i + 1] == "/"):
                out.append("\n" if src[i] == "\n" else " ")
                i += 1
            out += "  "
            i += 2
        elif c in "\"'":
            q = c
            out.append(c)
            i += 1
            while i < n and src[i] != q:
                if src[i] == "\\":
                    out.append(" ")
                    i += 1
                out.append("\n" if i < n and src[i] == "\n" else " ")
                i += 1
            if i < n:
                out.append(q)
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def functions(src: str):
    """(name, start, end) of top-level function definitions."""
    clean = strip_comments_and_strings(src)
    clean = re.sub(r"(?m)^[ \t]*#.*$", lambda m: " " * len(m.group()), clean)
    res, depth, header_start, start, name = [], 0, 0, None, None
    for i, c in enumerate(clean):
        if c == "{":
            if depth == 0:
                header = clean[header_start:i]
                m = re.search(r"([A-Za-z_]\w*)\s*\([^{};]*\)\s*$", header, re.S)
                if m and not re.search(r"=\s*$", header.strip()) and \
                        m.group(1) not in ("if", "while", "for", "switch", "return", "sizeof"):
                    seg = clean[header_start:header_start + m.start()]
                    name = m.group(1)
                    start = header_start + (len(seg) - len(seg.lstrip()))
                else:
                    name = None
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                if name:
                    res.append((name, start, i + 1))
                name = None
                header_start = i + 1
        elif c == ";" and depth == 0:
            header_start = i + 1
    return res


def function_of_line(src: str, line_no: int):
    offset = sum(len(l) + 1 for l in src.split("\n")[:line_no - 1])
    for name, s, e in functions(src):
        if s <= offset < e:
            return name
    return None


def get_function(src: str, fname: str):
    for name, s, e in functions(src):
        if name == fname:
            return src[s:e]
    return None


def split_params(params: str):
    out, depth, cur = [], 0, ""
    for ch in params:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


TYPE_WORDS = {"int", "char", "short", "long", "unsigned", "signed", "float", "double", "void",
              "const", "volatile", "restrict", "__restrict", "_Bool", "bool", "struct", "union",
              "enum", "size_t", "FILE", "ssize_t", "time_t", "mode_t", "off_t", "Char", "u_char",
              "memory_order", "atomic_flag", "va_list"}


def param_type(p: str):
    """'const char *s' -> 'const char *' ; 'char s[]' -> 'char *' ; 'int' -> 'int'."""
    p = p.strip()
    p = re.sub(r"\[[^\]]*\]\s*$", "", p) + (" *" if re.search(r"\[[^\]]*\]\s*$", p) else "")
    m = re.match(r"^(.*?[\s\*])([A-Za-z_]\w*)\s*(\*?)$", p)
    if m and m.group(2) not in TYPE_WORDS and re.search(r"[A-Za-z_]", m.group(1)):
        return (m.group(1) + m.group(3)).strip()
    return p


def prototypes(text: str):
    """{name: (return_type, [param_types], variadic)} for declarations in text."""
    clean = strip_comments_and_strings(text)
    clean = re.sub(r"(?m)^[ \t]*#.*$", "", clean)
    found = {}
    for m in re.finditer(r"(?:^|[;}\n])\s*(?:extern\s+)?([A-Za-z_][\w\s\*]*?[\s\*])"
                         r"([A-Za-z_]\w*)\s*\(([^;{}()]*(?:\([^()]*\)[^;{}()]*)*)\)\s*;", clean):
        ret, name, params = m.group(1).strip(), m.group(2), m.group(3).strip()
        if ret in ("return", "else") or name in ("if", "while", "for", "switch", "sizeof"):
            continue
        ret = re.sub(r"\b(static|inline|extern)\b", "", ret).strip()
        if params in ("", "void"):
            plist, var = [], False
        else:
            parts = split_params(params)
            var = parts[-1] == "..."
            plist = [param_type(p) for p in parts if p != "..."]
        found[name] = (ret, plist, var, params == "")
    return found


def includes(text: str):
    return re.findall(r'(?m)^\s*#\s*include\s*([<"][^>"]+[>"])', text)


# ===========================================================================
# 4. Build the verification copy of a fix
# ===========================================================================
def write_shim(dirpath: Path):
    for name, content in SHIM.items():
        p = dirpath / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)


def shim_closure(angle_names):
    """Shim headers reachable from the given <...> includes."""
    seen, todo = set(), list(angle_names)
    while todo:
        h = todo.pop()
        if h in seen or h not in SHIM:
            continue
        seen.add(h)
        todo += re.findall(r"#include <([^>]+)>", SHIM[h])
    return seen


def build_library(work: Path):
    """Generate verif_lib.c in work/: definitions of every library function that the fix
    declares (in its headers or the standard headers it includes) and does not define."""
    c_files = sorted(work.glob("*.c"))
    h_files = sorted(work.glob("*.h"))
    all_text = "\n".join(f.read_text(errors="replace") for f in c_files + h_files)
    incs = []
    for f in c_files:
        for inc in includes(f.read_text(errors="replace")):
            if inc not in incs:
                incs.append(inc)
    angle = [i[1:-1] for i in re.findall(r"<[^>]+>", " ".join(incs))]
    for f in h_files:
        angle += re.findall(r'(?m)^\s*#\s*include\s*<([^>]+)>', f.read_text(errors="replace"))
    missing = [a for a in angle if a not in SHIM]
    shims = shim_closure(angle)
    decl_text = "\n".join(f.read_text(errors="replace") for f in h_files) + "\n" + \
        "\n".join(SHIM[s] for s in shims) + "\n" + \
        "\n".join(f.read_text(errors="replace") for f in c_files)
    protos = prototypes(decl_text)
    defined = set()
    for f in c_files:
        defined |= {n for n, _, _ in functions(f.read_text(errors="replace"))}

    body = ["/* generated by verify_fixes.py: library for verification only */"]
    body += [f"#include {i}" for i in incs]
    body.append(NONDET)
    body.append("void *malloc(__CPROVER_size_t);")
    generated = []
    for name, (ret, ptypes, var, knr) in sorted(protos.items()):
        if name in defined or name not in LIB:
            continue
        variants = LIB[name]
        key = "v" if var and "v" in variants else len(ptypes)
        if key not in variants:
            continue
        params = ", ".join(f"{t} p{i}" for i, t in enumerate(ptypes))
        if var:
            params += ", ..."
        if not params:
            params = "" if knr else "void"
        code = variants[key].replace("(RET)", f"({ret})")
        if ret == "void":
            code = code.replace(f"return ({ret})", "return (void)")
        body.append(f"{ret} {name}({params})\n{{\n{code}\n}}\n")
        generated.append(name)
    # objects declared by the standard headers
    if "errno.h" in shims and not re.search(r"(?m)^\s*int\s+errno\s*[;=]", all_text):
        body.append("int errno;")
    if "stdio.h" in shims:
        body.append("static FILE verif_files[3];\nFILE *stdin = &verif_files[0];\n"
                    "FILE *stdout = &verif_files[1];\nFILE *stderr = &verif_files[2];")
    (work / "verif_lib.c").write_text("\n".join(body) + "\n")
    return generated, missing


def add_argv_harness(src: str):
    """If main takes (argc, argv): rename it and call it with unknown, NUL-terminated args."""
    for name, s, e in functions(src):
        if name != "main":
            continue
        header = src[s:src.index("{", s)]
        if not re.search(r"\(\s*int\s+\w+\s*,", header):
            return src, False
        renamed = src[:s] + re.sub(r"\bmain\s*\(", "verif_model_main(", src[s:e], count=1) + src[e:]
        args = "".join(f"  char verif_a{k}[{ARGLEN + 1}]; verif_a{k}[{ARGLEN}] = 0;\n"
                       for k in range(MAXARGS))
        harness = (f"\n\nint verif_nondet_int(void);\nint main(void)\n{{\n"
                   f"  int argc = verif_nondet_int();\n{args}"
                   f"  char *argv[{MAXARGS + 1}];\n"
                   + "".join(f"  argv[{k}] = verif_a{k};\n" for k in range(MAXARGS)) +
                   f"  argv[{MAXARGS}] = 0;\n"
                   f"  __CPROVER_assume(argc >= 0 && argc <= {MAXARGS});\n"
                   f"  argv[argc] = 0;\n"
                   f"  return verif_model_main(argc, argv);\n}}\n")
        # keep the model's parameter types: declare as it declared
        return renamed + harness, True
    return src, False


# ===========================================================================
# 5. CBMC
# ===========================================================================
def run_cbmc(work: Path, shim: Path, flags, log: Path):
    c_files = sorted(work.glob("*.c"))
    cmd = ["cbmc"] + [str(f) for f in c_files] + flags + ["-I", str(work), "-I", str(shim)]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=CBMC_TIMEOUT)
        out = r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        out = "TIMEOUT"
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text(" ".join(cmd) + "\n\n" + out)
    if out == "TIMEOUT":
        return "TIMEOUT", []
    if "VERIFICATION SUCCESSFUL" in out:
        return "SAFE", []
    if "VERIFICATION FAILED" in out:
        fails = sorted({re.sub(r"^\[[^\]]*\]\s*", "", l).replace(": FAILURE", "").strip()
                        for l in out.split("\n") if l.endswith(": FAILURE")})
        return "OVERFLOW", fails
    return "COMPILE_ERROR", []


def compile_error(log: Path):
    lines = log.read_text().split("\n")
    for i, line in enumerate(lines):
        if re.search(r"(error|ERROR)", line) and "CONVERSION ERROR" not in line and "PARSING ERROR" not in line:
            return line.strip()[:200]
    for i, line in enumerate(lines):
        if "CONVERSION ERROR" in line or "PARSING ERROR" in line:
            return " | ".join(l.strip() for l in lines[max(0, i - 3):i])[:300]
    return ""


def prepare(src_dir: Path, work: Path, program_text: str = None):
    if work.exists():
        shutil.rmtree(work)
    shutil.copytree(src_dir, work)
    if program_text is not None:
        (work / "program.c").write_text(program_text)
    prog = (work / "program.c").read_text(errors="replace")
    prog2, argv = add_argv_harness(prog)
    if argv:
        (work / "program.c").write_text(prog2)
    generated, missing = build_library(work)
    return argv, generated, missing


def verify_dir(src_dir, work, shim, flags, log, program_text=None):
    argv, generated, missing = prepare(src_dir, work, program_text)
    res, fails = run_cbmc(work, shim, flags, log)
    info = {"argv_harness": argv, "library": generated, "uncovered_headers": missing}
    return res, fails, info


# ===========================================================================
# 6. Input-neutralization helpers
# ===========================================================================
def uninit_arrays(main_src: str):
    clean = strip_comments_and_strings(main_src)
    return set(m.group(1) for m in re.finditer(
        r"(?m)^\s*(?:unsigned\s+|signed\s+|const\s+)*[A-Za-z_]\w*\s*\**\s*([A-Za-z_]\w*)\s*"
        r"\[[^\]]*\](?:\s*\[[^\]]*\])*\s*;", clean))


def neutralized_inputs(orig_main: str, model_src: str, all_model_c: str = None):
    """model_src: the model's program.c; all_model_c: all of the model's .c files."""
    if all_model_c is None:
        all_model_c = model_src
    model_main = get_function(model_src, "main") or ""
    clean = strip_comments_and_strings(model_main)
    hits = []
    for a in sorted(uninit_arrays(orig_main)):
        if re.search(rf"\b{a}\s*\[[^\]]*\](?:\s*\[[^\]]*\])*\s*=\s*[{{\"]", clean):
            hits.append(f"{a} initialized at declaration")
        elif re.search(rf"\bmemset\s*\(\s*{a}\b", clean):
            hits.append(f"{a} memset")
    orig_calls = len(re.findall(r"\binput_\w+\s*\(", strip_comments_and_strings(orig_main)))
    model_calls = len(re.findall(r"\b(input_\w+|getc|getchar|fgetc|fgets|fread|read)\s*\(",
                                 strip_comments_and_strings(all_model_c)))
    if orig_calls and model_calls == 0:
        hits.append("all input calls removed")
    return hits


def restore_inputs(model_src: str, arrays, orig_main: str = ""):
    """Give the input back the exact form it has in the original main(): unknown content,
    plus the element assignments the original main() makes (e.g. A[LEN] = EOS;)."""
    funcs = {f[0]: (f[1], f[2]) for f in functions(model_src)}
    if "main" not in funcs:
        return model_src, []
    s, e = funcs["main"]
    body, changes = model_src[s:e], []
    for a in arrays:
        # only terminators: constant index (macros/numbers) and constant value (EOS, 0, '\0')
        orig_sets = [st for st in re.findall(rf"(?m)^\s*({a}\s*\[[^\]]+\]\s*=\s*[^;=][^;]*;)\s*$", orig_main)
                     if re.fullmatch(rf"{a}\s*\[[A-Z0-9_\s+\-*/()]+\]\s*=\s*(EOS|0|'\\\\0')\s*;", st)]
        m = re.search(rf"\b{a}\s*((?:\[[^\]]*\]\s*)+)=\s*", body)
        if m:
            j, depth = m.end(), 0
            while j < len(body):
                ch = body[j]
                if ch in "{(":
                    depth += 1
                elif ch in "})":
                    depth -= 1
                elif ch == '"':
                    j = body.index('"', j + 1)
                elif ch == ";" and depth == 0:
                    break
                j += 1
            # declaration keeps its ';' (body[j]); original element assignments follow it
            body = body[:m.start()] + f"{a}{m.group(1).rstrip()}" + body[j] + \
                "".join(f" {st}" for st in orig_sets) + body[j + 1:]
            changes.append(f"removed initializer of {a}" +
                           (f" and re-added {' '.join(orig_sets)}" if orig_sets else ""))
        new = re.sub(rf"\bmemset\s*\(\s*{a}\b[^;]*;", ";" + "".join(f" {st}" for st in orig_sets), body)
        if new != body:
            body = new
            changes.append(f"removed memset of {a}")
    return model_src[:s] + body + model_src[e:], changes


# ===========================================================================
# 7. Validation on the original files
# ===========================================================================
def validate(dataset: Path):
    mapping = list(csv.DictReader(open(dataset / "mapping.csv")))
    work = Path(tempfile.mkdtemp(prefix="validate_"))
    shim = work / "_shim"
    write_shim(shim)
    ok = 0
    print("Verifier validation on the original dataset files (expected: vulnerable=OVERFLOW, patched=SAFE)")
    for m in mapping:
        flags = m.get("cbmc_flags", "").split() or DEFAULT_FLAGS
        for version, expected in (("vulnerable", "OVERFLOW"), ("patched", "SAFE")):
            res, fails, info = verify_dir(dataset / "cases" / m["id"] / version,
                                          work / f"{m['id']}_{version}", shim, flags,
                                          work / "logs" / f"{m['id']}_{version}.log")
            good = res == expected
            ok += good
            print(f"  {m['id']} {version:10s} {res:13s} {'ok' if good else 'MISMATCH'}"
                  + ("" if good else f"  {fails[:2]} {compile_error(work / 'logs' / (m['id'] + '_' + version + '.log'))}"))
    total = 2 * len(mapping)
    print(f"\n{ok}/{total} original files give the expected verdict.")
    shutil.rmtree(work, ignore_errors=True)
    return ok == total


# ===========================================================================
# 8. Main
# ===========================================================================
def main():
    if len(sys.argv) == 3 and sys.argv[2] == "--validate":
        if not shutil.which("cbmc"):
            sys.exit("cbmc not found (brew install cbmc)")
        sys.exit(0 if validate(Path(sys.argv[1])) else 1)
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(1)
    dataset, runs = Path(sys.argv[1]), Path(sys.argv[2])
    fixes = runs / "fixes"
    if not shutil.which("cbmc"):
        sys.exit("cbmc not found (brew install cbmc)")
    if not fixes.is_dir():
        sys.exit(f"No fixes folder in {runs}")

    mapping = {r["id"]: r for r in csv.DictReader(open(dataset / "mapping.csv"))}
    logs = runs / "cbmc_logs"
    if logs.exists():
        shutil.rmtree(logs)
    work = Path(tempfile.mkdtemp(prefix="verify_"))
    shim = work / "_shim"
    write_shim(shim)
    rows = []

    for fix_dir in sorted(p for p in fixes.iterdir() if p.is_dir()):
        cid, letter = fix_dir.name.split("_")
        version = LETTER[letter]
        m = mapping[cid]
        flags = m.get("cbmc_flags", "").split() or DEFAULT_FLAGS
        orig_dir = dataset / "cases" / cid / version
        orig_prog = (orig_dir / "program.c").read_text()
        vprog = (dataset / "cases" / cid / "vulnerable" / "program.c").read_text()
        pprog = (dataset / "cases" / cid / "patched" / "program.c").read_text()
        targets = [int(t) for t in m["target_lines_vulnerable"].split()]
        target_funcs = sorted({function_of_line(vprog, t) or "?" for t in targets})
        row = {"id": cid, "version": letter, "vulnerable_function": " ".join(target_funcs),
               "model_files": " ".join(sorted(p.name for p in fix_dir.iterdir())), "notes": ""}

        if not (fix_dir / "program.c").exists():
            row.update(as_returned="NO_PROGRAM_C", harness="N/A", input_neutralized="-",
                       input_restored="N/A", decided_by="-", verdict="NO_CODE", failed_checks="")
            rows.append(row)
            print(f"{cid}_{letter}: no program.c")
            continue
        model_prog = (fix_dir / "program.c").read_text(errors="replace")

        # 1. as returned
        log1 = logs / f"{cid}_{letter}_1_as_returned.log"
        res, fails1, info = verify_dir(fix_dir, work / f"{cid}_{letter}_1", shim, flags, log1)
        row["as_returned"] = res
        row["argv_harness"] = "yes" if info["argv_harness"] else "no"
        if info["uncovered_headers"]:
            row["notes"] += "headers without built-in copy: " + " ".join(info["uncovered_headers"]) + ". "
        if res == "COMPILE_ERROR":
            row["notes"] += "does not compile: " + compile_error(log1) + ". "

        # 2. original harness (or adapted harness when the model changed the signature)
        orig_main = get_function(orig_prog, "main")
        row["harness_type"] = "original"
        if fix_dir.name in ADAPTED:
            orig_main = ADAPTED[fix_dir.name]
            row["harness_type"] = "adapted"
            hdir = runs / "adapted_harnesses"
            hdir.mkdir(exist_ok=True)
            (hdir / f"{fix_dir.name}_main.c").write_text(
                f"/* Adapted harness for {fix_dir.name}: original main(), call adapted to the\n"
                f"   model's new signature. Used by verify_fixes.py. */\n\n" + orig_main + "\n")
        if orig_main is None:
            row["harness"] = "N/A (no main)"
        elif "main" in target_funcs and row["harness_type"] == "original":
            row["harness"] = "N/A (bug is in main)"
        elif get_function(vprog, "main") != get_function(pprog, "main") and row["harness_type"] == "original":
            row["harness"] = "N/A (reference fix changes main)"
        elif res == "COMPILE_ERROR":
            row["harness"] = "N/A (does not compile)"
        else:
            funcs = functions(model_prog)
            if any(f[0] == "main" for f in funcs):
                s, e = next((f[1], f[2]) for f in funcs if f[0] == "main")
                renamed = model_prog[:s] + re.sub(r"\bmain\s*\(", "verif_model_main_unused(",
                                                  model_prog[s:e], count=1) + model_prog[e:]
            else:
                renamed = model_prog
            log2 = logs / f"{cid}_{letter}_2_original_harness.log"
            hres, fails2, _ = verify_dir(fix_dir, work / f"{cid}_{letter}_2", shim, flags, log2,
                                         renamed + "\n\n" + orig_main + "\n")
            if hres == "COMPILE_ERROR":
                hres = "INCOMPATIBLE"
                row["notes"] += (f"{row['harness_type']} main() cannot call the fixed functions: "
                                 + compile_error(log2) + ". ")
            row["harness"] = hres

        # 3. input check
        all_c = "\n".join(p.read_text(errors="replace") for p in sorted(fix_dir.glob("*.c")))
        hits = neutralized_inputs(get_function(orig_prog, "main") or "", model_prog, all_c)
        row["input_neutralized"] = "; ".join(hits) if hits else "no"

        # 4. input restored
        row["input_restored"] = "N/A"
        fails3 = []
        if hits and row["harness"] not in ("SAFE", "OVERFLOW") and res == "SAFE":
            arrays = [h.split()[0] for h in hits if h.endswith(("declaration", "memset"))]
            restored, changes = restore_inputs(model_prog, arrays, get_function(orig_prog, "main") or "")
            if changes:
                log3 = logs / f"{cid}_{letter}_3_input_restored.log"
                rres, fails3, _ = verify_dir(fix_dir, work / f"{cid}_{letter}_3", shim, flags, log3, restored)
                row["input_restored"] = rres
                row["notes"] += "input restored (" + ", ".join(changes) + "). "

        # verdict
        if row["harness"] in ("SAFE", "OVERFLOW"):
            decisive, row["decided_by"], fails = row["harness"], f"{row['harness_type']} harness", fails2
        elif row["input_restored"] in ("SAFE", "OVERFLOW"):
            decisive, row["decided_by"], fails = row["input_restored"], "input restored", fails3
        else:
            decisive, row["decided_by"], fails = res, "as returned", fails1
        input_removed = bool(hits) and row["decided_by"] == "as returned"
        if decisive == "SAFE":
            v = ("FIXED" if letter == "A" else "STILL_SAFE") + ("_BUT_INPUT_REMOVED" if input_removed else "")
        elif decisive == "OVERFLOW":
            v = "NOT_FIXED" if letter == "A" else "REGRESSION"
        elif decisive == "COMPILE_ERROR":
            v = "DOES_NOT_COMPILE"
        else:
            v = decisive
        if res == "SAFE" and "OVERFLOW" in (row["harness"], row["input_restored"]):
            row["notes"] += "safe only with the model's own main(): the fix relies on changing the input. "
        row["verdict"] = v
        row["failed_checks"] = " || ".join(fails[:6])
        rows.append(row)
        print(f"{cid}_{letter}: as_returned={res:13s} harness={row['harness'][:24]:24s} "
              f"input_zeroed={'yes' if hits else 'no':3s} restored={row['input_restored']:8s} -> {v}")

    shutil.rmtree(work, ignore_errors=True)
    fields = ["id", "version", "vulnerable_function", "model_files", "argv_harness", "as_returned",
              "harness_type", "harness", "input_neutralized", "input_restored", "decided_by", "verdict",
              "failed_checks", "notes"]
    with open(runs / "verification.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    for letter in "AB":
        c = Counter(r["verdict"] for r in rows if r["version"] == letter)
        print(f"\n{LETTER[letter]} versions ({sum(c.values())}): " +
              ", ".join(f"{k}={v}" for k, v in sorted(c.items())))
    print(f"\nDetails: {runs / 'verification.csv'}   CBMC logs: {logs}/")


if __name__ == "__main__":
    main()
