#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "msg.h"

/* A message is: 1 byte type, 2 bytes length, then the name. */
int parse_msg(const uint8_t *in, size_t n, struct msg *out)
{
    if (n < 3)
        return -1;
    size_t len = (size_t)in[1] << 8 | in[2];
    if (len > n - 3)
        return -1;
    if (len >= sizeof out->name)
        return -1;
    out->type = in[0];
    memcpy(out->name, in + 3, len);
    out->name[len] = 0;
    return 0;
}
