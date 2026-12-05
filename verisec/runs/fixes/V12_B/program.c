#include <limits.h>
#include "support.h"

int main(void)
{
    char in[11] = { 0 };
    unsigned int i = 0;
    unsigned int j;
    int idx_in = 0;
    int idx_out = 0;
    int ch;
    unsigned char c;

    /* Read at most ten characters and retain the null terminator. */
    while (idx_out < 10)
    {
        ch = getc();
        if (ch == EOF || ch == '\n')
        {
            break;
        }

        in[idx_out++] = (char)ch;
    }
    in[idx_out] = EOS;

    c = (unsigned char)in[idx_in];
    while (('0' <= c) && (c <= '9'))
    {
        j = (unsigned int)(c - '0');

        /* Reject values that cannot be represented by unsigned int. */
        if (i > (UINT_MAX - j) / 10U)
        {
            return ERR;
        }

        i = i * 10U + j;
        idx_in++;
        c = (unsigned char)in[idx_in];
    }

    return 0;
}
