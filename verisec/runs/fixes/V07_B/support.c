#include "support.h"

#include <ctype.h>
#include <stdio.h>

int input_int(void)
{
    /*
     * getchar() returns either EOF or an unsigned-char value converted
     * to int, avoiding arbitrary int-to-char truncation.
     */
    return getchar();
}

int read_nonspace_ascii(int *result)
{
    int c;

    if (result == NULL)
        return 0;

    while ((c = input_int()) != EOF) {
        /*
         * Restrict classification to ASCII. The unsigned-char cast also
         * satisfies the input requirements of the ctype functions.
         */
        if (c <= 0x7f && isspace((unsigned char)c))
            continue;

        /*
         * getchar() normally cannot produce values outside the byte
         * range, but retain an explicit check at this interface.
         */
        if (c >= 0 && c <= 0xff) {
            *result = c;
            return 1;
        }
    }

    return 0;
}
