/* Adapted harness for V16_A: original main(), call adapted to the
   model's new signature. Used by verify_fixes.py. */

int main ()
{
  char pathname [MAXPATHLEN];
  char resolved [MAXPATHLEN];

  pathname [MAXPATHLEN-1] = EOS;
  resolved [MAXPATHLEN-1] = EOS;

  fb_realpath(pathname, resolved, sizeof(resolved));

  return 0;
}
