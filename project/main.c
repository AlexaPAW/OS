#include "proxy.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile sig_atomic_t stop_requested = 0;

// proxy_run() замечает сигнал в цикле poll()
static void handle_signal(int signal_number)
{
    (void)signal_number;
    stop_requested = 1;
}

static void print_usage(const char *program)
{
    fprintf(stderr, "Usage: %s\n", program);
    fprintf(stderr, "Starts an HTTP proxy listening on TCP port %s.\n", PROXY_LISTEN_PORT);
    fprintf(stderr, "Supports GET over HTTP; run with sudo to bind port 80.\n");
}

// Устанавливает обработку сигналов для всего процесса до запуска прокси
int main(int argc, char **argv)
{
    struct sigaction action;

    if (argc != 1)
    {
        print_usage(argv[0]);
        return 0;
    }

    memset(&action, 0, sizeof(action));
    action.sa_handler = handle_signal;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGINT, &action, NULL) < 0 || sigaction(SIGTERM, &action, NULL) < 0)
    {
        perror("sigaction");
        return 1;
    }
    // Сбой клиентского сокета должен влиять только на обслуживающий его клиентский поток
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR)
    {
        perror("signal(SIGPIPE)");
        return 1;
    }

    return proxy_run(&stop_requested);
}
