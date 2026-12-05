#include "defs.h"

extern int input_int(void);

static void ftpls(const char *line, size_t line_len)
{
    size_t j = 0;

    while (j < line_len && line[j] == '-')
        ++j;

    if (j == J && j < line_len && line[j] == ' ') {
        char user[USERSZ + 1];
        size_t source_pos = j + 1;
        size_t copy_len = 0;

        if (source_pos < line_len)
            copy_len = line_len - source_pos;

        if (copy_len > USERSZ)
            copy_len = USERSZ;

        if (copy_len != 0)
            memcpy(user, line + source_pos, copy_len);

        user[copy_len] = EOS;

        /*
         * The original code did not use the extracted value.
         * Processing of "user" can be added here if required.
         */
        (void)user;
    }
}

static void process_line(char *line, int line_len, bool *dirmode)
{
    static const char npf[] = NPF;
    const int npfsize = NPFSZ;

    /* The caller reserves one byte for this terminator. */
    line[line_len] = EOS;

    if (*dirmode) {
        ftpls(line, (size_t)line_len);
        return;
    }

    if (line_len == 0)
        return;

    if (line_len >= npfsize &&
        strcmp(line + line_len - npfsize, npf) == 0) {
        *dirmode = true;
    }
}

int main(void)
{
    char out[INSZ];
    int out_l = 0;
    bool dirmode = false;
    int c;

    while ((c = input_int()) != EOF) {
        if (c == '\r')
            c = '\n';

        if (c == '\n') {
            process_line(out, out_l, &dirmode);
            out_l = 0;
            continue;
        }

        /*
         * Keep one byte available for the terminating EOS character.
         */
        if (out_l >= INSZ - 1)
            return ERR;

        out[out_l++] = (char)c;
    }

    /* Process a final line even if it does not end with a newline. */
    if (out_l != 0)
        process_line(out, out_l, &dirmode);

    return 0;
}
