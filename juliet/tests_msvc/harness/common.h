#ifndef COMMON_H
#define COMMON_H
/* Test harness replacement for the project's common.h (Juliet-style helpers). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
void printLine(const char *line);
void printWLine(const wchar_t *line);
void printIntLine(int intNumber);
void printUnsignedLine(unsigned unsignedNumber);
void printLongLine(long longNumber);
void printSizeTLine(size_t sizeTNumber);
void printHexCharLine(char charHex);
void printBytesLine(const unsigned char *bytes, size_t numBytes);
int globalReturnsTrue(void);
int globalReturnsFalse(void);
int globalReturnsTrueOrFalse(void);
extern const int GLOBAL_CONST_TRUE;
extern const int GLOBAL_CONST_FALSE;
extern const int GLOBAL_CONST_FIVE;
extern int globalTrue;
extern int globalFalse;
extern int globalFive;
#endif
