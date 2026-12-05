#ifndef PROJECT_DEFS_H
#define PROJECT_DEFS_H

#include "support.h"

#define EXPRESSION_LENGTH BASE_SZ

#define NEEDLE "EX"
#define NEEDLE_SZ (sizeof(NEEDLE) - 1U)

#define LINE_LENGTH (EXPRESSION_LENGTH + NEEDLE_SZ + 4U)

#endif
