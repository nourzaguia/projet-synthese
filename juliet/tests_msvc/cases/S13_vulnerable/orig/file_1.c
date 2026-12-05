#include "common.h"
#include <windows.h>
#include <wincrypt.h>
#pragma comment(lib, "advapi32.lib")
void S13_entry()
{
    {
        int data = rand();
        printIntLine(data);
    }
}
