/* Adapted harness for V10_A: original main(), call adapted to the
   model's new signature. Used by verify_fixes.py. */

int main ()
{
  struct databuf *nsp[2];
  struct qinfo qp;
  char sysloginfo [INSZ];
  char syslogdname [INSZ];

  nsp[0] = &dummybuf;
  nsp[1] = NULL;

  sysloginfo[INSZ-1] = EOS;
  syslogdname[INSZ-1] = EOS;

  nslookup(nsp,
           2,
           &qp,
           sysloginfo,
           syslogdname);

  return 0;
}
