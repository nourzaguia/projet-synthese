#include "defs.h"

static char *parse_failure(char *tag, size_t tagbuf_len)
{
    if (tag != NULL && tagbuf_len > 0) {
        tag[0] = EOS;
    }

    return NULL;
}

/*
 * Reads one character while enforcing a maximum amount of input consumed by
 * one call to get_tag(). Returns false on EOF, input error, or limit reached.
 */
static bool next_char(int *result, size_t *read_count)
{
    int value;

    if (result == NULL || read_count == NULL || *read_count >= MAX_GETC) {
        return false;
    }

    value = input_char();
    ++(*read_count);

    if (value == EOF) {
        return false;
    }

    *result = value;
    return true;
}

char *get_tag(char *tag, size_t tagbuf_len)
{
    size_t t = 0;
    size_t read_count = 0;
    int c;
    int term;

    if (tag == NULL || tagbuf_len == 0) {
        return NULL;
    }

    tag[0] = EOS;

    /* Skip bounded leading whitespace. */
    do {
        if (!next_char(&c, &read_count)) {
            return parse_failure(tag, tagbuf_len);
        }
    } while (ap_isspace(c));

    /* Recognize the closing marker "-->". */
    if (c == '-') {
        if (!next_char(&c, &read_count) || c != '-') {
            return parse_failure(tag, tagbuf_len);
        }

        do {
            if (!next_char(&c, &read_count)) {
                return parse_failure(tag, tagbuf_len);
            }
        } while (ap_isspace(c));

        if (c != '>') {
            return parse_failure(tag, tagbuf_len);
        }

        if (tagbuf_len < sizeof("done")) {
            return parse_failure(tag, tagbuf_len);
        }

        ap_cpystrn(tag, "done", tagbuf_len);
        return tag;
    }

    /*
     * Read the attribute name. Reserve space for its terminator and at least
     * one terminator for the value.
     */
    while (c != '=' && !ap_isspace(c)) {
        if (t + 2 >= tagbuf_len) {
            return parse_failure(tag, tagbuf_len);
        }

        tag[t++] = (char)ap_tolower(c);

        if (!next_char(&c, &read_count)) {
            return parse_failure(tag, tagbuf_len);
        }
    }

    /* Empty attribute names are invalid. */
    if (t == 0) {
        return parse_failure(tag, tagbuf_len);
    }

    tag[t++] = EOS;

    while (ap_isspace(c)) {
        if (!next_char(&c, &read_count)) {
            return parse_failure(tag, tagbuf_len);
        }
    }

    if (c != '=') {
        return parse_failure(tag, tagbuf_len);
    }

    do {
        if (!next_char(&c, &read_count)) {
            return parse_failure(tag, tagbuf_len);
        }
    } while (ap_isspace(c));

    if (c != '"' && c != '\'') {
        return parse_failure(tag, tagbuf_len);
    }

    term = c;

    for (;;) {
        if (!next_char(&c, &read_count)) {
            return parse_failure(tag, tagbuf_len);
        }

        /*
         * Check for the closing quote before checking value capacity. This
         * allows an exactly fitting value whose last available byte is its
         * NUL terminator.
         */
        if (c == term) {
            break;
        }

        if (c == '\\') {
            if (!next_char(&c, &read_count)) {
                return parse_failure(tag, tagbuf_len);
            }

            if (c != term) {
                if (t + 1 >= tagbuf_len) {
                    return parse_failure(tag, tagbuf_len);
                }
                tag[t++] = '\\';
            }
        }

        if (t + 1 >= tagbuf_len) {
            return parse_failure(tag, tagbuf_len);
        }

        tag[t++] = (char)(unsigned char)c;
    }

    tag[t] = EOS;
    return tag;
}

int main(void)
{
    char tag[MAX_STRING_LEN];

    if (get_tag(tag, sizeof(tag)) == NULL) {
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}
