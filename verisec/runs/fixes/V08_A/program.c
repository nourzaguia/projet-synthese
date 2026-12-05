#include "defs.h"

extern int input_int(void);

static void ftpls(const char *line)
{
    int j;
    const char *value;
    unsigned value_len;

    /* Skip leading '-' characters. */
    for (j = 0; line[j] != EOS && line[j] == '-'; ++j)
        ;

    /* Accept lines beginning with exactly J hyphens followed by a space. */
    if (j != J || line[j] != ' ')
        return;

    /* Skip the separating space. */
    value = line + j + 1;
    value_len = strlen(value);

    /* USERSZ includes space for the terminating null byte. */
    if (value_len >= USERSZ)
        return;

    {
        char user[USERSZ];

        strcpy(user, value);

        /*
         * Process "user" here as required by the application.
         * It is currently copied only to preserve the original behavior.
         */
        (void)user;
    }
}

int main(void)
{
    char out[INSZ];
    int out_l;
    bool dirmode;
    static const char npf[] = NPF;
    const int npfsize = (int)(sizeof(npf) - 1);
    int c;

    dirmode = false;
    out_l = 0;
    out[0] = EOS;

    while ((c = input_int()) != EOF) {
        if (c == '\r')
            c = '\n';

        if (c == '\n') {
            /* Terminate the current line at its actual length. */
            out[out_l] = EOS;

            if (dirmode) {
                ftpls(out);
            } else if (out_l >= npfsize &&
                       strcmp(out + out_l - npfsize, npf) == 0) {
                dirmode = true;
            }

            /* Reset all line state, including after a mode transition. */
            out_l = 0;
            out[0] = EOS;
        } else {
            /*
             * Leave one byte available for the terminating null byte.
             * Check the bound before writing.
             */
            if (out_l >= INSZ - 1)
                return ERR;

            out[out_l++] = (char)c;
            out[out_l] = EOS;
        }
    }

    return 0;
}
