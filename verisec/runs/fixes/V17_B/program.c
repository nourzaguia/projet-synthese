#include "defs.h"

static NSS_STATUS
_nss_winbind_ipnodes_getbyname(const char *name)
{
    char winsreq[FSTRING_LEN + 1];
    size_t i = 0;

    if (name == NULL) {
        return ERR;
    }

    /* Copy at most FSTRING_LEN characters and always terminate. */
    while (i < FSTRING_LEN && name[i] != EOS) {
        winsreq[i] = name[i];
        ++i;
    }
    winsreq[i] = EOS;

    /* winsreq would be used to perform the requested lookup here. */
    return 0;
}

int
main(void)
{
    /* Initialize the entire buffer as a valid empty string. */
    char in[INSZ] = { EOS };

    (void)_nss_winbind_ipnodes_getbyname(in);

    return 0;
}
