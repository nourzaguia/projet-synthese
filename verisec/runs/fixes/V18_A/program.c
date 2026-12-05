#include "defs.h"

static int write_buffer(const char *buffer, size_t length)
{
    if (length == 0) {
        return 0;
    }

    return fwrite(buffer, 1, length, stdout) == length ? 0 : -1;
}

/*
 * Writes msg while replacing each "\n." sequence with "\n..".
 *
 * msg_size states the number of bytes available at msg, allowing len to be
 * validated before the input is accessed.
 */
int message_write(const char *msg, size_t msg_size, size_t len)
{
    char buffer[BUFSZ];
    size_t used = 0;
    size_t i = 0;

    if (len > msg_size || (msg == NULL && len != 0)) {
        return -1;
    }

    _Static_assert(BUFSZ >= 3, "BUFSZ must hold a dot-stuffed sequence");

    while (i < len) {
        int dot_stuff =
            i + 1 < len && msg[i] == '\n' && msg[i + 1] == '.';
        size_t required = dot_stuff ? 3u : 1u;

        /*
         * Flush before writing if the complete output sequence will not fit.
         * This prevents a partial sequence and an out-of-bounds write.
         */
        if (BUFSZ - used < required) {
            if (write_buffer(buffer, used) != 0) {
                return -1;
            }
            used = 0;
        }

        if (dot_stuff) {
            buffer[used++] = msg[i++];
            buffer[used++] = msg[i++];
            buffer[used++] = '.';
        } else {
            buffer[used++] = msg[i++];
        }
    }

    return write_buffer(buffer, used);
}

int main(void)
{
    char msg[INSZ];
    size_t length;

    /*
     * Only the bytes successfully read are passed to message_write, so no
     * uninitialized elements of msg are accessed.
     */
    length = fread(msg, 1, sizeof(msg), stdin);
    if (ferror(stdin)) {
        return 1;
    }

    if (message_write(msg, sizeof(msg), length) != 0) {
        return 1;
    }

    if (fflush(stdout) == EOF) {
        return 1;
    }

    return 0;
}
