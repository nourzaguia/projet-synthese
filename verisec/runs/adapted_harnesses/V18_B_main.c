/* Adapted harness for V18_B: original main(), call adapted to the
   model's new signature. Used by verify_fixes.py. */

int main ()
{
  char msg [INSZ];
  char output [OUTSZ];
  size_t written;

  message_write (msg, INSZ, output, sizeof(output), &written);

  return 0;
}
