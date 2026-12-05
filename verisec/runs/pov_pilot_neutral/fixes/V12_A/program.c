#include "support.h"

#include <limits.h>
#include <stdio.h>

int main(void)
{
    char in[MAX_GETC + 1];
    int value = 0;
    size_t idx_in = 0;

    /*
     * fgets initializes the buffer and writes a terminating null byte.
     * It reads at most MAX_GETC characters.
     */
    if (fgets(in, (int)sizeof(in), stdin) == NULL) {
        return 0;
    }

    while (idx_in < MAX_GETC &&
           in[idx_in] >= '0' &&
           in[idx_in] <= '9') {
        int digit = in[idx_in] - '0';

        /* Prevent signed integer overflow. */
        if (value > (INT_MAX - digit) / 10) {
            fprintf(stderr, "Integer value is out of range\n");
            return 1;
        }

        value = value * 10 + digit;
        ++idx_in;
    }

    /* The parsed value is intentionally not otherwise used. */
    (void)value;

    return 0;
}
