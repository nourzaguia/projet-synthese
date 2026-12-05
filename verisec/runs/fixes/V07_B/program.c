#include "support.h"

#include <stddef.h>

#define MAXLINE BASE_SZ

/*
 * Safely appends one byte. If the buffer is full, it is terminated and
 * reset before the new byte is written.
 */
static void append_char(char *buffer, size_t capacity, size_t *used, int value)
{
    if (*used >= capacity) {
        buffer[capacity] = '\0';

        /*
         * This is where a complete buffer would be processed if the
         * application required it. The original program discarded it.
         */
        *used = 0;
    }

    buffer[*used] = (char)(unsigned char)value;
    ++(*used);
    buffer[*used] = '\0';
}

int main(void)
{
    char fbuf[MAXLINE + 1] = { '\0' };
    size_t fb = 0;
    int c1;
    int c2;
    int c3;

    while (read_nonspace_ascii(&c1)) {
        if (!read_nonspace_ascii(&c2))
            break;

        if (!read_nonspace_ascii(&c3))
            break;

        if (c1 == '=' || c2 == '=')
            continue;

        append_char(fbuf, MAXLINE, &fb, c1);
        append_char(fbuf, MAXLINE, &fb, c2);

        if (c3 != '=')
            append_char(fbuf, MAXLINE, &fb, c3);
    }

    /* Ensure that any partial final buffer is terminated. */
    fbuf[fb] = '\0';

    return 0;
}
