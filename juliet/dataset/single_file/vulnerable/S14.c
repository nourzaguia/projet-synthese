#include "common.h"
#include <windows.h>
#include <wincrypt.h>
#pragma comment(lib, "advapi32.lib")
static int staticFive = 5;
void S14_entry()
{
    if(staticFive==5)
    {
        {
            int data = rand();
            printIntLine(data);
        }
    }
}
