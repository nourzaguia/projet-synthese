#ifndef DEFS_H
#define DEFS_H

#include "support.h"

/*
 * Large enough for useful name/value pairs and for the special "done"
 * result, including all required NUL terminators.
 */
#define MAX_STRING_LEN 256

int input_char(void);

char *get_tag(char *tag, size_t tagbuf_len);

#endif
