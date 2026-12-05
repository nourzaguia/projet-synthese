#include "defs.h"

#include <ctype.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

/*
 * Read one byte while preserving EOF/error information. Embedded NUL bytes
 * are rejected because the result is represented as C strings.
 */
static bool read_char(int *result)
{
    int c;

    if (result == NULL) {
        return false;
    }

    c = input_char();

    if (c == EOF || c == ERR || c < 0 || c > UCHAR_MAX || c == EOS) {
        return false;
    }

    *result = c;
    return true;
}

/*
 * Skip a bounded number of whitespace characters. Bounding whitespace runs
 * prevents an unterminated or malicious input stream from occupying the
 * parser indefinitely.
 */
static bool skip_spaces(int *c)
{
    size_t count = 0;

    if (c == NULL) {
        return false;
    }

    while (isspace((unsigned char)*c)) {
        if (++count > MAX_GETC) {
            return false;
        }

        if (!read_char(c)) {
            return false;
        }
    }

    return true;
}

static bool read_nonspace(int *c)
{
    if (!read_char(c)) {
        return false;
    }

    return skip_spaces(c);
}

/*
 * On successful attribute parsing, tag contains two adjacent strings:
 *
 *     name\0value\0
 *
 * The function also recognizes "-->" (with optional whitespace before '>')
 * and returns the string "done".
 */
char *get_tag(char *tag, size_t tagbuf_len)
{
    size_t t = 0;
    int c;
    int term;

    if (tag == NULL || tagbuf_len < 3) {
        return NULL;
    }

    /* Ensure failure never exposes stale or partially parsed data. */
    tag[0] = EOS;

    if (!read_nonspace(&c)) {
        goto fail;
    }

    if (c == '-') {
        if (!read_char(&c) || c != '-') {
            goto fail;
        }

        if (!read_nonspace(&c) || c != '>') {
            goto fail;
        }

        if (tagbuf_len < sizeof("done")) {
            goto fail;
        }

        memcpy(tag, "done", sizeof("done"));
        return tag;
    }

    /*
     * Parse the name. Reserve space for the name terminator and the value
     * terminator.
     */
    while (c != '=' && !isspace((unsigned char)c)) {
        if (t >= tagbuf_len - 2) {
            goto fail;
        }

        tag[t++] = (char)tolower((unsigned char)c);

        if (!read_char(&c)) {
            goto fail;
        }
    }

    /* Reject empty attribute names. */
    if (t == 0) {
        goto fail;
    }

    tag[t++] = EOS;

    if (!skip_spaces(&c) || c != '=') {
        goto fail;
    }

    if (!read_nonspace(&c) || (c != '"' && c != '\'')) {
        goto fail;
    }

    term = c;

    for (;;) {
        if (!read_char(&c)) {
            goto fail;
        }

        /*
         * Check for the terminator before checking output capacity. This
         * allows exact-fit values where only the final NUL remains.
         */
        if (c == term) {
            if (t >= tagbuf_len) {
                goto fail;
            }

            tag[t] = EOS;
            return tag;
        }

        if (c == '\\') {
            if (!read_char(&c)) {
                goto fail;
            }

            if (c != term) {
                if (t >= tagbuf_len - 1) {
                    goto fail;
                }

                tag[t++] = '\\';
            }
        }

        /* Always reserve one byte for the final NUL terminator. */
        if (t >= tagbuf_len - 1) {
            goto fail;
        }

        tag[t++] = (char)c;
    }

fail:
    tag[0] = EOS;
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
