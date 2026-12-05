/* Adapted harness for V13_B: original main(), call adapted to the
   model's new signature. Used by verify_fixes.py. */

int main ()
{
  char in [INSZ];
  in [INSZ-1] = EOS;

  gdImageStringFTEx (in, sizeof(in));

  return 0;
}
