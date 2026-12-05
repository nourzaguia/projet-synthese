#include "defs.h"

int
main (void)
{
  char login[LOGIN + 1];
  char gecos[GECOS + 1];

  char buf[BUF + 1];
  char c;
  int i, j;
  int p, l;

  login[(int) (sizeof login - 1)] = EOS;
  gecos[(int) (sizeof gecos - 1)] = EOS;

  i = 0;
  if (gecos[i] == '*')
    i++;

  l = 0;
  p = i;
  c = gecos[p];
  while (c != EOS && c != ',' && c != ';' && c != '%')
  {
    if (c == '&')
      l += strlen(login);
    else
      l++;
    p++;
    c = gecos[p];
  }

  if (l > BUF)
    return 0;

  c = gecos[i];
  j = 0;
  while (c != EOS && c != ',' && c != ';' && c != '%')
  {
    if (c == '&')
    {
      (void) strncpy (buf + j, login, sizeof (buf) - j);
      buf[sizeof(buf)-1] = EOS;
      while (buf[j] != EOS)
	j++;
    }
    else
    {
      buf[j] = c;
      j++;
    }
    i++;
    c = gecos[i];
  }
  buf[j] = EOS;
  return 0;
}
