/* Adapted harness for V18_A: original main(), call adapted to the
   model's new signature. Used by verify_fixes.py. */

int main ()
{
  char msg [INSZ];

  message_write (msg, sizeof(msg), INSZ);

  return 0;
}
