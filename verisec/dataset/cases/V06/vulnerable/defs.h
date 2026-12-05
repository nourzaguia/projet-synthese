#include "support.h"

#define MAX_STRING_LEN BASE_SZ + 2

int ap_isspace(char c);
int ap_tolower(char c);
char * ap_cpystrn(char *dst, const char *src, size_t dst_size);

extern int input_char ();
#define GET_CHAR(c,ret) {c = input_char();}
