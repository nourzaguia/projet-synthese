#include <stddef.h>
#include <stdio.h>

#include "support.h"

int main(void)
{
    char buffer[BASE_SZ + 1];
    char input[BASE_SZ + 70];
    size_t used = 0;
    size_t i;
    int anglelev = 0;

    /*
     * Read at most sizeof(input) - 1 bytes. fgets() always adds a null
     * terminator when it succeeds.
     */
    if (fgets(input, sizeof(input), stdin) == NULL)
        input[0] = EOS;

    for (i = 0; input[i] != EOS; ++i)
    {
        if (input[i] == '<')
        {
            /*
             * Reserve two bytes: one for the closing '>' and one for
             * the null terminator.
             */
            if (used < sizeof(buffer) - 2)
            {
                buffer[used++] = input[i];
                anglelev = 1;
            }
        }
    }

    if (anglelev > 0 && used < sizeof(buffer) - 1)
        buffer[used++] = '>';

    buffer[used] = EOS;

    return 0;
}
