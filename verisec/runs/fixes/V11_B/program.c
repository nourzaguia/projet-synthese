#include "defs.h"

int main(void)
{
    struct sockaddr_un serv_adr = {{EOS}};
    char filename[FILENAME_SZ] = {EOS};

    strncpy(serv_adr.sun_path, filename, SUN_PATH_SZ - 1);
    serv_adr.sun_path[SUN_PATH_SZ - 1] = EOS;

    return 0;
}
