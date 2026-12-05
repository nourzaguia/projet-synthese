/* Adapted harness for V02_B: original main(), call adapted to the
   model's new signature. Used by verify_fixes.py. */

int main ()
{
  char A [LINE_LENGTH+1];
  A[LINE_LENGTH] = EOS;

  parse_expression (A, strlen(A));
  return 0;
}
