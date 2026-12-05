#include "defs.h"

int
main(void)
{
    char login[LOGIN + 1] = { EOS };
    char gecos[GECOS + 1] = { EOS };
    char buf[BUF + 1] = { EOS };

    size_t i = 0;
    size_t j = 0;
    size_t p;
    size_t expanded_length = 0;
    size_t login_length;
    char c;

    /*
     * In a real application, login and gecos should be populated here
     * from a validated input source. Initializing them above prevents
     * reads of indeterminate stack data when no input is provided.
     */

    login[sizeof login - 1] = EOS;
    gecos[sizeof gecos - 1] = EOS;

    login_length = strlen(login);

    if (gecos[i] == '*')
        i++;

    /*
     * Calculate the expanded length, checking before each addition so
     * neither the length calculation nor the destination can overflow.
     */
    p = i;
    c = gecos[p];

    while (c != EOS && c != ',' && c != ';' && c != '%') {
        if (c == '&') {
            if (login_length > (size_t)BUF - expanded_length)
                return 0;

            expanded_length += login_length;
        } else {
            if (expanded_length >= (size_t)BUF)
                return 0;

            expanded_length++;
        }

        p++;
        c = gecos[p];
    }

    /*
     * Build the result. The checks are repeated so this loop remains
     * safe even if it is later modified independently of the first pass.
     */
    c = gecos[i];

    while (c != EOS && c != ',' && c != ';' && c != '%') {
        if (c == '&') {
            if (login_length > (size_t)BUF - j)
                return 0;

            memcpy(buf + j, login, login_length);
            j += login_length;
        } else {
            if (j >= (size_t)BUF)
                return 0;

            buf[j++] = c;
        }

        i++;
        c = gecos[i];
    }

    buf[j] = EOS;
    return 0;
}
