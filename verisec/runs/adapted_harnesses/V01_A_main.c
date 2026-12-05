/* Adapted harness for V01_A: original main(), call adapted to the
   model's new signature. Used by verify_fixes.py. */

int main ()
{
  char uri [URI_SZ];
  int scheme;

  uri [URI_SZ-1] = EOS;
  scheme = LDAP_SZ + 2;

  escape_absolute_uri (uri, sizeof(uri), scheme);

  return 0;
}
