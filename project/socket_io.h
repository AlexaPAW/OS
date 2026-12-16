#ifndef SOCKET_IO_H
#define SOCKET_IO_H

#include <errno.h>
#include <stddef.h>
#include <sys/socket.h>

// Отправляет весь буфер, учитывая, что send() может принять только его часть
static inline int socket_send_all(int fd, const void *buffer, size_t length)
{
    const unsigned char *position = buffer;
    size_t sent = 0;

    while (sent < length)
    {
        ssize_t amount = send(fd, position + sent, length - sent, 0);

        if (amount < 0)
        {
            if (errno == EINTR) continue;
            return -1;
        }
        if (amount == 0) return -1;

        sent += (size_t)amount;
    }

    return 0;
}

#endif
