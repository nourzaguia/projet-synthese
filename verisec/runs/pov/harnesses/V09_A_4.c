#include "defs.h"

char *
realpath(const char *pathname, char *result, char* chroot_path)
{
  char curpath[MAXPATHLEN],
    workpath[MAXPATHLEN],
    namebuf[MAXPATHLEN];  __CPROVER_array_set(workpath, 0); __CPROVER_array_set(curpath, 0); __CPROVER_array_set(namebuf, 0); if (0 < (int)(sizeof(workpath)/sizeof(workpath[0]))) workpath[0] = (__typeof__(workpath[0]))(65); if (1 < (int)(sizeof(workpath)/sizeof(workpath[0]))) workpath[1] = (__typeof__(workpath[0]))(66); if (2 < (int)(sizeof(workpath)/sizeof(workpath[0]))) workpath[2] = (__typeof__(workpath[0]))(67); if (3 < (int)(sizeof(workpath)/sizeof(workpath[0]))) workpath[3] = (__typeof__(workpath[0]))(68); 

  if (result == NULL)
    return(NULL);

  if(pathname == NULL){
    *result = EOS;
    return(NULL);
  }

  workpath[MAXPATHLEN-1] = EOS;
  strcpy(curpath, pathname);
  strcpy(namebuf, workpath);

  strcat(namebuf, curpath);

  return result;
}

int main ()
{
  char pathname [MAXPATHLEN];  __CPROVER_array_set(pathname, 0); if (0 < (int)(sizeof(pathname)/sizeof(pathname[0]))) pathname[0] = (__typeof__(pathname[0]))(69); if (1 < (int)(sizeof(pathname)/sizeof(pathname[0]))) pathname[1] = (__typeof__(pathname[0]))(70); if (2 < (int)(sizeof(pathname)/sizeof(pathname[0]))) pathname[2] = (__typeof__(pathname[0]))(71); if (3 < (int)(sizeof(pathname)/sizeof(pathname[0]))) pathname[3] = (__typeof__(pathname[0]))(72); 
  char result [MAXPATHLEN];  __CPROVER_array_set(result, 0);
  char chroot_path [MAXPATHLEN];  __CPROVER_array_set(chroot_path, 0);

  pathname [MAXPATHLEN-1] = EOS;
  result [MAXPATHLEN-1] = EOS;
  chroot_path [MAXPATHLEN-1] = EOS;

  realpath(pathname, result, chroot_path);

  return 0;
}
