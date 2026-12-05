#ifndef DEFS_H
#define DEFS_H

#include "support.h"

/*
 * Five bytes are required to hold the closing-marker sentinel "done"
 * including its NUL terminator.
 */
#define MAX_STRING_LEN (BASE_SZ + 3U)

/*
 * input_char() must return either an unsigned-byte value converted to int,
 * EOF, or ERR.
 */
int input_char(void);

char *get_tag(char *tag, size_t tagbuf_len);

#endif
