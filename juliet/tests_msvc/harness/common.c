#include "common.h"
#include <time.h>
void printLine(const char *line){ if(line!=NULL) printf("%s\n", line); }
void printWLine(const wchar_t *line){ if(line!=NULL) wprintf(L"%ls\n", line); }
void printIntLine(int intNumber){ printf("%d\n", intNumber); }
void printUnsignedLine(unsigned unsignedNumber){ printf("%u\n", unsignedNumber); }
void printLongLine(long longNumber){ printf("%ld\n", longNumber); }
void printSizeTLine(size_t sizeTNumber){ printf("%zu\n", sizeTNumber); }
void printHexCharLine(char charHex){ printf("%02x\n", (unsigned char)charHex); }
void printBytesLine(const unsigned char *bytes, size_t numBytes){ size_t i; for(i=0;i<numBytes;++i) printf("%02X", bytes[i]); puts(""); }
int globalReturnsTrue(void){ return 1; }
int globalReturnsFalse(void){ return 0; }
/* Deterministic for testing: always takes the "true" branch. */
int globalReturnsTrueOrFalse(void){ return 1; }
const int GLOBAL_CONST_TRUE = 1;
const int GLOBAL_CONST_FALSE = 0;
const int GLOBAL_CONST_FIVE = 5;
int globalTrue = 1;
int globalFalse = 0;
int globalFive = 5;
