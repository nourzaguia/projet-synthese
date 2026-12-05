#ifndef SUPPORT_H
#define SUPPORT_H

#include <stddef.h>
#include <stdbool.h>

/*
 * Large enough for the diagnostic strings used by this project.
 * The original value of 2 made the logging buffer incapable of
 * holding ordinary strings safely.
 */
#define BASE_SZ 256U
#define MAX_GETC 10

#define EOS '\0'
#define ERR (-1)

#endif
