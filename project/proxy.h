#ifndef PROXY_H
#define PROXY_H

#include <signal.h>
#define PROXY_LISTEN_PORT "80"

int proxy_run(volatile sig_atomic_t *stop_requested);

#endif
