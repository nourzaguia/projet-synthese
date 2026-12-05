#include "support.h"

int main(void)
{
    char buffer[BASE_SZ + 1];
    char input[BASE_SZ + 70] = { EOS };
    char *buf = buffer;
    char *const copy_limit = buffer + sizeof(buffer) - 2;
    char *const buffer_end = buffer + sizeof(buffer);
    const char *in = input;
    const char *const input_end = input + sizeof(input);
    int anglelev = 0;

    /*
     * input is initialized above. If an input source is added, it must write
     * no more than sizeof(input) - 1 bytes and append EOS.
     */
    while (in < input_end && *in != EOS)
    {
        if (*in == '<' && buf < copy_limit)
        {
            anglelev = 1;
            *buf++ = *in;
        }

        ++in;
    }

    if (anglelev > 0 && buf < buffer_end - 1)
        *buf++ = '>';

    *buf = EOS;

    return 0;
}
