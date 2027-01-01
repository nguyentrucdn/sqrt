#include <stddef.h>
#include <stdint.h>

struct msg {
    uint8_t type;
    char name[64];
};

int parse_msg(const uint8_t *in, size_t n, struct msg *out);
