/* Adapted harness for V01_B: original main(), call adapted to the
   model's new signature. Used by verify_fixes.py. */

int main ()
{
  char uri [URI_SZ];
  char *tokens [TOKEN_SZ];

  uri [URI_SZ-1] = '\0';

  escape_absolute_uri (uri, sizeof(uri), tokens, TOKEN_SZ);

  return 0;
}
