#include <sys/socket.h>
#include "msg.h"

void serve(int fd)
{
    uint8_t buf[2048];
    struct msg m;
    for (;;) {
        ssize_t n = recv(fd, buf, sizeof buf, 0);
        if (n <= 0)
            return;
        if (parse_msg(buf, (size_t)n, &m) == 0)
            send(fd, m.name, 1, 0);
    }
}
