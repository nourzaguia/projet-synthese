#include "defs.h"

int input_char(void)
{
    return getchar();
}

int ap_isspace(int c)
{
    return isspace((unsigned char)c) != 0;
}

int ap_tolower(int c)
{
    return tolower((unsigned char)c);
}

char *ap_cpystrn(char *dst, const char *src, size_t dst_size)
{
    size_t i;

    if (dst == NULL || src == NULL) {
        return NULL;
    }

    if (dst_size == 0) {
        return dst;
    }

    for (i = 0; i + 1 < dst_size && src[i] != '\0'; ++i) {
        dst[i] = src[i];
    }

    dst[i] = '\0';
    return dst;
}

/*
 * Reads one byte while preserving EOF and rejecting values that cannot
 * represent a byte. The read limit prevents unbounded parsing loops.
 */
static bool read_input_byte(unsigned char *result, size_t *read_count)
{
    int value;

    if (result == NULL || read_count == NULL) {
        return false;
    }

    if (*read_count >= MAX_GETC) {
        return false;
    }

    value = input_char();
    ++(*read_count);

    if (value == EOF || value < 0 || value > UCHAR_MAX) {
        return false;
    }

    *result = (unsigned char)value;
    return true;
}

char *get_tag(char *tag, size_t tagbuf_len)
{
    unsigned char c;
    unsigned char term;
    size_t used = 0;
    size_t read_count = 0;

    if (tag == NULL || tagbuf_len == 0) {
        return NULL;
    }

    /* Ensure that failure never exposes unterminated partial output. */
    tag[0] = '\0';

    do {
        if (!read_input_byte(&c, &read_count)) {
            goto fail;
        }
    } while (ap_isspace(c));

    if (c == '-') {
        if (!read_input_byte(&c, &read_count)) {
            goto fail;
        }

        if (c != '-') {
            goto fail;
        }

        do {
            if (!read_input_byte(&c, &read_count)) {
                goto fail;
            }
        } while (ap_isspace(c));

        if (c != '>') {
            goto fail;
        }

        if (tagbuf_len < sizeof("done")) {
            goto fail;
        }

        if (ap_cpystrn(tag, "done", tagbuf_len) == NULL) {
            goto fail;
        }

        return tag;
    }

    /*
     * Read the name. At least one byte is always reserved for its
     * terminating NUL.
     */
    while (c != '=' && !ap_isspace(c)) {
        if (used + 1 >= tagbuf_len) {
            goto fail;
        }

        tag[used++] = (char)ap_tolower(c);

        if (!read_input_byte(&c, &read_count)) {
            goto fail;
        }
    }

    /* Reject an empty attribute name. */
    if (used == 0) {
        goto fail;
    }

    tag[used++] = '\0';

    while (ap_isspace(c)) {
        if (!read_input_byte(&c, &read_count)) {
            goto fail;
        }
    }

    if (c != '=') {
        goto fail;
    }

    do {
        if (!read_input_byte(&c, &read_count)) {
            goto fail;
        }
    } while (ap_isspace(c));

    if (c != '"' && c != '\'') {
        goto fail;
    }

    term = c;

    for (;;) {
        if (!read_input_byte(&c, &read_count)) {
            goto fail;
        }

        if (c == term) {
            break;
        }

        if (c == '\\') {
            unsigned char escaped;

            /*
             * Reserve space for the backslash, the escaped byte, and
             * the final NUL terminator.
             */
            if (tagbuf_len - used < 3) {
                goto fail;
            }

            if (!read_input_byte(&escaped, &read_count)) {
                goto fail;
            }

            tag[used++] = '\\';
            tag[used++] = (char)escaped;
        } else {
            /* Reserve space for this byte and the final NUL. */
            if (tagbuf_len - used < 2) {
                goto fail;
            }

            tag[used++] = (char)c;
        }
    }

    tag[used] = '\0';
    return tag;

fail:
    tag[0] = '\0';
    return NULL;
}

int main(void)
{
    char tag[MAX_STRING_LEN];

    if (get_tag(tag, sizeof(tag)) == NULL) {
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}
