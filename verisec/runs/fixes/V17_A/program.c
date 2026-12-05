#include "defs.h"

static NSS_STATUS
_nss_winbind_ipnodes_getbyname(const char *name)
{
  char winsreq[FSTRING_LEN];

  /* Reserve space for and explicitly add the null terminator. */
  strncpy(winsreq, name, sizeof(winsreq) - 1);
  winsreq[sizeof(winsreq) - 1] = EOS;

  return 0;
}

int
main(void)
{
  /* Initialize the entire array so it is always a valid empty string. */
  char in[INSZ] = { EOS };

  _nss_winbind_ipnodes_getbyname(in);

  return 0;
}
