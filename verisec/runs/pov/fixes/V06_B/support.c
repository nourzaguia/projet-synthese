#include "defs.h"

#include <ctype.h>

int input_char(void)
{
    /*
     * getchar() returns either EOF or an unsigned-char value represented as
     * int, preserving the distinction between byte 0xFF and EOF.
     */
    return getchar();
}

int ap_isspace(int c)
{
    /*
     * The cast ensures that ctype receives a value representable as unsigned
     * char. EOF is handled separately.
     */
    if (c == EOF) {
        return 0;
    }

    return isspace((unsigned char)c);
}

int ap_tolower(int c)
{
    if (c == EOF) {
        return EOF;
    }

    return tolower((unsigned char)c);
}

char *ap_cpystrn(char *dst, const char *src, size_t dst_size)
{
    size_t i;

    if (dst == NULL || src == NULL || dst_size == 0) {
        return dst;
    }

    for (i = 0; i + 1 < dst_size && src[i] != EOS; ++i) {
        dst[i] = src[i];
    }

    dst[i] = EOS;
    return dst;
}
