#include "common.h"
#include <windows.h>
#include <wincrypt.h>
#pragma comment(lib, "advapi32.lib")
void S15_entry()
{
    if(globalFive==5)
    {
        {
            int data = rand();
            printIntLine(data);
        }
    }
}
