#include <limits.h>
#include "support.h"

int main(void)
{
    char in[MAX_GETC + 1] = { 0 };
    unsigned int value = 0;
    int length = 0;
    int idx;

    /* Read at most MAX_GETC bytes and always leave room for EOS. */
    while (length < MAX_GETC)
    {
        int input = getc();

        if (input == EOF || input == '\n')
            break;

        if (input < 0 || input > UCHAR_MAX)
            return ERR;

        in[length++] = (char)(unsigned char)input;

        if (input == EOS)
            break;
    }

    in[length] = EOS;

    for (idx = 0; idx < length; ++idx)
    {
        unsigned char c = (unsigned char)in[idx];
        unsigned int digit;

        if (c < (unsigned char)'0' || c > (unsigned char)'9')
            break;

        digit = (unsigned int)(c - (unsigned char)'0');

        /* Reject a value that cannot be represented by unsigned int. */
        if (value > (UINT_MAX - digit) / 10U)
            return ERR;

        value = value * 10U + digit;
    }

    return 0;
}
