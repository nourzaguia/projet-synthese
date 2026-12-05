#include "defs.h"

/*
 * Destructively splits an absolute LDAP URI at '?' delimiters.
 *
 * The returned token pointers refer to locations inside uri. Therefore, uri
 * must point to writable storage and must remain valid while the tokens are
 * used. The function returns zero if the input is invalid or not terminated
 * within uri_capacity.
 */
static size_t
escape_absolute_uri(char *uri,
                    size_t uri_capacity,
                    char *tokens[],
                    size_t token_capacity)
{
    size_t length = 0;
    size_t cp;
    size_t token_count;

    if (uri == NULL ||
        uri_capacity == 0 ||
        tokens == NULL ||
        token_capacity == 0) {
        return 0;
    }

    /*
     * Find the terminator without reading beyond the supplied buffer.
     * This avoids an unbounded strlen() call.
     */
    while (length < uri_capacity && uri[length] != '\0') {
        ++length;
    }

    if (length == uri_capacity) {
        /* The input is not NUL-terminated within its buffer. */
        return 0;
    }

    /* Validate the complete "ldap://" prefix. */
    if (length < LDAP_PREFIX_SZ ||
        strncmp(uri, LDAP_PREFIX, LDAP_PREFIX_SZ) != 0) {
        return 0;
    }

    /*
     * Locate the slash separating the authority from the LDAP path.
     * LDAP_PREFIX_SZ points to the first character of the authority.
     */
    cp = LDAP_PREFIX_SZ;
    while (cp < length && uri[cp] != '/') {
        ++cp;
    }

    /* Require both the separating slash and a nonempty path. */
    if (cp == length || cp + 1 >= length) {
        return 0;
    }

    ++cp;

    tokens[0] = uri;
    token_count = 1;

    /*
     * Split at as many '?' delimiters as the output array can represent.
     * cp is always less than length, so every write remains within uri.
     */
    while (cp < length && token_count < token_capacity) {
        if (uri[cp] == '?') {
            uri[cp] = '\0';
            tokens[token_count] = &uri[cp + 1];
            ++token_count;
        }
        ++cp;
    }

    return token_count;
}

int
main(void)
{
    /*
     * Fully initialize the buffer. This example string occupies exactly
     * URI_SZ bytes, including its terminating NUL.
     */
    char uri[URI_SZ] = "ldap://a/b";
    char *tokens[TOKEN_SZ];
    size_t token_count;

    token_count = escape_absolute_uri(
        uri, sizeof(uri), tokens, TOKEN_SZ);

    /*
     * This example has no further processing to perform. Referencing the
     * result prevents it from being treated as an accidentally unused value.
     */
    (void)token_count;

    return 0;
}
