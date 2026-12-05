#include "support.h"

int main(int argc, char *argv[])
{
    char buffer[BASE_SZ + 1];
    char input[BASE_SZ + 70];
    size_t input_len = 0;
    size_t output_len = 0;
    bool angle_found = false;

    /*
     * Use the first command-line argument as input. Copy it with an explicit
     * bound and always terminate the local input buffer.
     */
    if (argc > 1 && argv[1] != NULL) {
        while (input_len < sizeof(input) - 1 &&
               argv[1][input_len] != EOS) {
            input[input_len] = argv[1][input_len];
            input_len++;
        }
    }
    input[input_len] = EOS;

    /*
     * Keep space for a possible closing '>' and the terminating NUL.
     * input_len bounds every read from input.
     */
    for (size_t i = 0; i < input_len; i++) {
        if (input[i] == '<' && output_len < sizeof(buffer) - 2) {
            buffer[output_len++] = input[i];
            angle_found = true;
        }
    }

    if (angle_found && output_len < sizeof(buffer) - 1) {
        buffer[output_len++] = '>';
    }

    buffer[output_len] = EOS;

    return 0;
}
