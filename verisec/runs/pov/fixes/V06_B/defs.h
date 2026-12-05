#ifndef DEFS_H
#define DEFS_H

#include "support.h"

#define MAX_STRING_LEN (BASE_SZ + 2U)

int ap_isspace(int c);
int ap_tolower(int c);

/*
 * Copies at most dst_size - 1 bytes and always terminates the destination
 * when dst is non-NULL and dst_size is nonzero.
 */
char *ap_cpystrn(char *dst, const char *src, size_t dst_size);

int input_char(void);

char *get_tag(char *tag, size_t tagbuf_len);

#endif
