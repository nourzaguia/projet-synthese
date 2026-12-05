#ifndef DEFS_H
#define DEFS_H

#include "support.h"

#define MAXPATHLEN BASE_SZ
#define PATTERNLEN (MAXPATHLEN + 5)
#define MAXNAMLEN  (MAXPATHLEN * 4)

#define DOLLAR      '$'
#define DOT         '.'
#define LBRACKET    '['
#define NOT         '!'
#define QUESTION    '?'
#define QUOTE       '\\'
#define RANGE       '-'
#define RBRACKET    ']'
#define SEP         '/'
#define STAR        '*'
#define TILDE       '~'
#define UNDERSCORE  '_'
#define LBRACE      '{'
#define RBRACE      '}'
#define SLASH       '/'
#define COMMA       ','

#define M_QUOTE     0x80
#define M_PROTECT   0x40
#define M_MASK      0xff
#define M_ASCII     0x7f

typedef int Char;
typedef char u_char;

#define CHAR(c)     ((Char)((c) & M_ASCII))
#define META(c)     ((Char)((c) | M_QUOTE))
#define M_ALL       META('*')
#define M_END       META(']')
#define M_NOT       META('!')
#define M_ONE       META('?')
#define M_RNG       META('-')
#define M_SET       META('[')
#define ismeta(c)   (((c) & M_QUOTE) != 0)

#define GLOB_ABORTED (-1)

/*
 * Supplied by the surrounding test, fuzzing, or verification environment.
 */
extern int input_int(void);

#endif
