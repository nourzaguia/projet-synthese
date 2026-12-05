#ifndef DEFS_H
#define DEFS_H

#include "support.h"

#define MAX_STRING_LEN 1024U

int input_char(void);

int ap_isspace(int c);
int ap_tolower(int c);
char *ap_cpystrn(char *dst, const char *src, size_t dst_size);

char *get_tag(char *tag, size_t tagbuf_len);

#endif
