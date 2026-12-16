#define _POSIX_C_SOURCE 200809L

#include "proxy.h"
#include "cache.h"
#include "http.h"
#include "socket_io.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#define BACKLOG          128            // максимальное число соединений, ожидающих принятия в очереди ядра
#define MAX_RESPONSE_HDR (32 * 1024)    // ограничение размера заголовков ответа исходного сервера, чтобы они не занимали неограниченный объём стека или памяти.
#define IO_SIZE          8192           // оазмер одного фрагмента передачи
#define CONNECT_TIMEOUT  10             // разрешение DNS при этом выполняется синхронно и этим таймаутом не ограничивается
#define SOCKET_TIMEOUT   30

// считает detached потоки, чтобы proxy_run() мог безопасно освободить кэщ в конце выполнения
typedef struct WorkerTracker {
    pthread_mutex_t mutex;
    pthread_cond_t changed; // получает уведомление при выходе рабочего потока; основной поток ждёт на этой переменной
    size_t active;
} WorkerTracker;

// HTTP-ответ с ошибкой непосредственно клиенту через его сокет
static void send_error(int fd, int code, const char *reason, const char *message)
{
    char response[1024];
    int body_length = (int)strlen(message);
    // записывает форматированную строку в буфер с ограничением размера
    int length = snprintf(response, sizeof(response),
                          "HTTP/1.0 %d %s\r\n"
                          "Content-Type: text/plain; charset=utf-8\r\n"
                          "Content-Length: %d\r\n"
                          "Connection: close\r\n\r\n%s",
                          code, reason, body_length, message);

    if (length <= 0 || (size_t)length >= sizeof(response)) // ошибка или строка не поместилась в буффер
    {
        return;
    }

    (void)socket_send_all(fd, response, (size_t)length);
}

static void set_socket_timeouts(int fd)
{
    struct timeval timeout;

    timeout.tv_sec = SOCKET_TIMEOUT;
    timeout.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
}

// Инициализирует mutex и condition variable до создания первого рабочего потока
static int worker_tracker_init(WorkerTracker *group)
{
    int result = pthread_mutex_init(&group->mutex, NULL);
    if (result != 0) return result;

    result = pthread_cond_init(&group->changed, NULL);
    if (result != 0)
    {
        pthread_mutex_destroy(&group->mutex);
        return result;
    }

    group->active = 0;
    return 0;
}

// вызывается только после worker_tracker_wait()
static void worker_tracker_destroy(WorkerTracker *group)
{
    pthread_cond_destroy(&group->changed);
    pthread_mutex_destroy(&group->mutex);
}

// вызывается перед pthread_create(), чтобы очень быстрый поток не успел завершиться до включения в счётчик активных потоков
static void worker_tracker_started(WorkerTracker *group)
{
    pthread_mutex_lock(&group->mutex);
    ++group->active;
    pthread_mutex_unlock(&group->mutex);
}

static void worker_tracker_finished(WorkerTracker *group)
{
    pthread_mutex_lock(&group->mutex);
    if (group->active > 0) --group->active;
    pthread_cond_broadcast(&group->changed);
    pthread_mutex_unlock(&group->mutex);
}

static void worker_tracker_wait(WorkerTracker *group)
{
    pthread_mutex_lock(&group->mutex);
    while (group->active != 0) pthread_cond_wait(&group->changed, &group->mutex);
    pthread_mutex_unlock(&group->mutex);
}

// структура, которая помогает удобно читать данные из уже существующего сокета
struct SocketReader {
    int fd;
    unsigned char buffer[IO_SIZE];
    size_t position;    // индекс следующего непрочитанного байта в буфере
    size_t length;      //количество байтов в буфере
};

typedef struct FetchTask {
    CacheEntry *entry;
    char host[1025];
    char port[6];
    char *request;
    WorkerTracker *threads; // счетчик количества потоков
} FetchTask;

// Разрешает имя исходного сервера и последовательно пробует каждый полученный IPv4/IPv6-адрес для подключения прокси к серверу
// Готовность сокета к записи ещё не означает, что подключение успешно, поэтому перед возвратом в блокирующий режим проверяется SO_ERROR
static int connect_upstream(const char *host, const char *port)
{
    struct addrinfo hints;
    struct addrinfo *addresses = NULL;
    struct addrinfo *address;
    int result = -1;
    int gai;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM; // TCP

    gai = getaddrinfo(host, port, &hints, &addresses);
    if (gai != 0)
    {
        fprintf(stderr, "DNS error for %s: %s\n", host, gai_strerror(gai));
        return -1;
    }

    for (address = addresses; address != NULL; address = address->ai_next)
    {
        int fd = socket(address->ai_family, address->ai_socktype, address->ai_protocol);
        int flags;
        struct pollfd poll_fd;
        int connect_result;

        if (fd < 0) continue;
        flags = fcntl(fd, F_GETFL, 0);
        if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) // неблокирующий режим: connect = -1 -> подключение началось но не завершилось
        {
            close(fd);
            continue;
        }

        connect_result = connect(fd, address->ai_addr, address->ai_addrlen);
        if (connect_result < 0 && errno != EINPROGRESS)
        {
            close(fd);
            continue;
        }
        if (connect_result < 0)
        {
            poll_fd.fd = fd;
            poll_fd.events = POLLOUT;
            poll_fd.revents = 0;
            int poll_result;

            while (1)
            {
                // ждем готовности сокета к записи с таймаутом (попытка подключения завершилась)
                poll_result = poll(&poll_fd, 1, CONNECT_TIMEOUT * 1000);
                if (poll_result < 0 && errno == EINTR) continue;

                break;
            }

            if (poll_result <= 0) // ошибка ожидания или таймаут
            {
                close(fd);
                continue;
            }

            int socket_error = 0;
            socklen_t error_length = sizeof(socket_error);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &socket_error, &error_length) < 0 || socket_error != 0) // проверка без ошибок ли подключение
            {
                close(fd);
                continue;
            }
        }

        if (fcntl(fd, F_SETFL, flags) < 0) // возврат в блокирующий режим
        {
            close(fd);
            continue;
        }
        set_socket_timeouts(fd);
        result = fd;
        break;
    }

    freeaddrinfo(addresses);
    return result;
}

// возвращает не более wanted байтов из буферизованного читателя
static ssize_t reader_read(struct SocketReader *reader, void *output, size_t wanted)
{
    size_t amount;

    while (reader->position == reader->length) // буфер полностью прочитан и его нужно заполнить заново
    {
        ssize_t received = recv(reader->fd, reader->buffer, sizeof(reader->buffer), 0);
        if (received < 0)
        {
            if (errno == EINTR) continue;
            return -1;
        }

        if (received == 0) return 0;
        reader->position = 0;
        reader->length = (size_t)received;
    }

    amount = reader->length - reader->position;
    if (amount > wanted) amount = wanted;
    memcpy(output, reader->buffer + reader->position, amount);
    reader->position += amount;
    return (ssize_t)amount;
}

// считывает ровно length байтов, повторяя чтение при коротких результатах
// если поток закончился раньше, возвращается ошибка
static int reader_exact(struct SocketReader *reader, void *output, size_t length)
{
    unsigned char *position = output;
    size_t completed = 0;

    while (completed < length)
    {
        ssize_t amount = reader_read(reader, position + completed, length - completed);
        if (amount <= 0) return -1;
        completed += (size_t)amount;
    }
    return 0;
}

// Считывает одну строку протокола из сокета до "\r\n"
static int reader_line(struct SocketReader *reader, char *line, size_t capacity)
{
    size_t used = 0;
    unsigned char character;

    while (used + 1 < capacity) // учитывание '\0'
    {
        if (reader_exact(reader, &character, 1) < 0) return -1;

        // "\r\n" в строку не попадает
        if (character == '\r')
        {
            if (reader_exact(reader, &character, 1) < 0 || character != '\n') return -1;
            line[used] = '\0';
            return 0;
        }
        line[used++] = (char)character;
    }
    return -1;
}

// Считывает весь блок заголовков исходного сервера из сокета до "\r\n\r\n" - конец HTTP заголовков
static int read_response_header(struct SocketReader *reader, char *header, size_t capacity)
{
    size_t used = 0;
    unsigned char character;

    while (used + 1 < capacity) // учитывание '\0'
    {
        if (reader_exact(reader, &character, 1) < 0) return -1;

        // "\r\n\r\n" в строку попадает
        header[used++] = (char)character;
        if (used >= 4 && memcmp(header + used - 4, "\r\n\r\n", 4) == 0)
        {
            header[used] = '\0';
            return 0;
        }
    }
    return -1;
}

// заголовки, которые клиенту не нужны от прокси
static int is_hop_by_hop_response_header(const char *name)
{
    return strcasecmp(name, "Connection") == 0 ||
           strcasecmp(name, "Proxy-Connection") == 0 ||
           strcasecmp(name, "Keep-Alive") == 0 ||
           strcasecmp(name, "Transfer-Encoding") == 0 ||
           strcasecmp(name, "Trailer") == 0 ||
           strcasecmp(name, "Upgrade") == 0;
}

//  разбирает заголовок ответа исходного сервера и формирует заголовок HTTP/1.0 для клиента
//  также извлекаются сведения о способе определения границ тела (chunked, Content-Length или завершение соединения), чтобы fetch_thread() знал, как читать тело
//  заголовки hop-by-hop удаляются
static int process_response_header(char *raw_header, char *output_header, size_t output_capacity, size_t *output_length,
                                   int *status_out, int *chunked_out, int *has_length_out, uint64_t *body_length_out, int *response_cacheable)
{
    char *status_line_end;
    char *header_line;
    char *version_separator;
    char *reason_phrase = NULL;

    size_t output_used = 0; // сколько байтов занято в выходном буфере
    size_t output_remaining;

    int status = 0;
    int chunked = 0;
    int has_length = 0;
    int formatted_length = 0; // сколько байтов сформировал snprintf

    uint64_t content_length = 0;
    int cacheable = 1;

    // первая строка HTTP-ответа - status line: пример - HTTP/1.1 200 OK
    status_line_end = strstr(raw_header, "\r\n");
    if (status_line_end == NULL) return -1;
    *status_line_end = '\0'; // временно отделяем строку статуса от остальных заголовков

    if (sscanf(raw_header, "HTTP/%*s %d", &status) != 1 || status < 100 || status > 599) return -1; // HTTP-статус

    // код и текстовое описание статуса
    version_separator = strchr(raw_header, ' ');
    if (version_separator != NULL) reason_phrase = strchr(version_separator + 1, ' ');
    if (reason_phrase == NULL) reason_phrase = "";

    // первая строка ответа: HTTP/1.0 status line
    formatted_length = snprintf(output_header, output_capacity, "HTTP/1.0 %d%s\r\n", status, reason_phrase);
    if (formatted_length < 0 || (size_t)formatted_length >= output_capacity) return -1;
    output_used = (size_t)formatted_length;

    // формат HTTP заголовков - Something: something
    // Первая строка HTTP-заголовков; +2 из-за "\r\n".
    header_line = status_line_end + 2;
    while (*header_line != '\0')
    {
        char *header_line_end = strstr(header_line, "\r\n");
        char *colon;
        char *header_value;

        if (header_line_end == NULL)
            return -1;

        // Пустая строка означает конец блока заголовков.
        if (header_line_end == header_line) break;
        *header_line_end = '\0';

        colon = strchr(header_line, ':');
        if (colon == NULL) return -1;
        *colon = '\0';

        header_value = trim_whitespaces(colon + 1);

        // способ передачи тела ответа:
        if (strcasecmp(header_line, "Transfer-Encoding") == 0)
        {
            // поддерживается только chunked
            if (strcasecmp(header_value, "chunked") == 0)
                chunked = 1;
            else
                return -1;
        }
        else if (strcasecmp(header_line, "Content-Length") == 0)
        {
            uint64_t parsed_length;

            if (http_parse_content_length(header_value, &parsed_length) < 0) return -1;

            // если Content-Length указан повторно, значения должны совпадать
            if (has_length && content_length != parsed_length) return -1;

            has_length = 1;
            content_length = parsed_length;
        }
        else if (strcasecmp(header_line, "Set-Cookie") == 0 || strcasecmp(header_line, "Vary") == 0)
        {
            cacheable = 0;
        }
        else if (strcasecmp(header_line, "Cache-Control") == 0 &&
                (http_value_has_directive(header_value, "no-store") ||
                http_value_has_directive(header_value, "no-cache") ||
                http_value_has_directive(header_value, "private") ||
                http_value_has_directive(header_value, "max-age=0") ||
                http_value_has_directive(header_value, "s-maxage=0")))
        {
            cacheable = 0;
        }
        else if (strcasecmp(header_line, "Pragma") == 0 && http_value_has_directive(header_value, "no-cache"))
        {
            cacheable = 0;
        }

        // не копируется исходный Content-Length: окончательное решение о его наличии принимается после разбора всех заголовков
        if (!is_hop_by_hop_response_header(header_line) && strcasecmp(header_line, "Content-Length") != 0)
        {
            output_remaining = output_capacity - output_used;

            formatted_length = snprintf(
                output_header + output_used,
                output_remaining,
                "%s: %s\r\n",
                header_line,
                header_value
            );

            if (formatted_length < 0 || (size_t)formatted_length >= output_remaining)
            {
                return -1;
            }

            output_used += (size_t)formatted_length;
        }

        header_line = header_line_end + 2;
    }

    // определяем, какой способ передачи тела будет использовать прокси:
    // Transfer-Encoding >> Content-Lenght; оба определяют границы тела
    if (chunked)
    {
        has_length = 0;
        content_length = 0;
    }
    else if (has_length)
    {
        output_remaining = output_capacity - output_used;

        formatted_length = snprintf(
            output_header + output_used,
            output_remaining,
            "Content-Length: %llu\r\n",
            (unsigned long long)content_length
        );

        if (formatted_length < 0 || (size_t)formatted_length >= output_remaining)
        {
            return -1;
        }

        output_used += (size_t)formatted_length;
    }

    // добавляем собственный заголовок соединения прокси
    output_remaining = output_capacity - output_used;
    formatted_length = snprintf(
        output_header + output_used,
        output_remaining,
        "Connection: close\r\n\r\n"
    );

    if (formatted_length < 0 ||
        (size_t)formatted_length >= output_remaining)
    {
        return -1;
    }

    output_used += (size_t)formatted_length;

    // кэшируются только успешные ответы
    if (status != 200) cacheable = 0;

    *output_length = output_used;
    *status_out = status;
    *chunked_out = chunked;
    *has_length_out = has_length;
    *body_length_out = content_length;
    *response_cacheable = cacheable;

    return 0;
}

// копирует в общий кэш ровно Content-Length байтов, полученных от исходного сервера
// после добавления каждого фрагмента ожидающие клиенты пробуждаются и могут переслать его, не дожидаясь окончания загрузки.
static int stream_fixed_body(struct SocketReader *reader, CacheEntry *entry, uint64_t length)
{
    unsigned char buffer[IO_SIZE];

    while (length > 0)
    {
        size_t wanted = length > sizeof(buffer) ? sizeof(buffer) : (size_t)length;
        ssize_t amount = reader_read(reader, buffer, wanted);
        if (amount <= 0 || cache_entry_append(entry, buffer, (size_t)amount) < 0) return -1;
        length -= (uint64_t)amount;
    }
    return 0;
}

// используется, если длина тела явно не указана: границей ответа считается EOF на соединении с исходным сервером
// конец тела определяется завершением соединения: прокси просит сервер закрыть соединение
static int stream_until_eof(struct SocketReader *reader, CacheEntry *entry)
{
    unsigned char buffer[IO_SIZE];

    while(1)
    {
        ssize_t amount = reader_read(reader, buffer, sizeof(buffer));
        if (amount == 0) return 0;
        if (amount < 0 || cache_entry_append(entry, buffer, (size_t)amount) < 0) return -1;
    }
}

//  тело передается частями chunks, перед каждой частью указан ее размер; размер '0' значит, что больше частей нет
static int stream_chunked_body(struct SocketReader *reader, CacheEntry *entry)
{
    char line[256];
    unsigned char buffer[IO_SIZE];

    while(1)
    {
        char *end = NULL;
        unsigned long long chunk_size;

        if (reader_line(reader, line, sizeof(line)) < 0) return -1;

        errno = 0;
        chunk_size = strtoull(line, &end, 16); // число из 16ричной системы счисления в десятиричную
        if (errno != 0 || end == line || (end != NULL && *end != '\0' && *end != ';')) return -1;

        if (chunk_size == 0)
        {
            if (reader_line(reader, line, sizeof(line)) < 0) return -1;

            while (line[0] != '\0') // trailer-поля пропускаются (пример: 0\r\n      X-Checksum: abc123\r\n      \r\n)
            {
                if (reader_line(reader, line, sizeof(line)) < 0) return -1;
            }

            return 0;
        }

        while (chunk_size > 0)
        {
            size_t wanted; // количество байтов, которое нужно прочитать за один вызов reader_read
            if (chunk_size > sizeof(buffer)) wanted = sizeof(buffer);
            else wanted = (size_t)chunk_size;

            ssize_t amount = reader_read(reader, buffer, wanted);
            if (amount <= 0 || cache_entry_append(entry, buffer, (size_t)amount) < 0) return -1;
            chunk_size -= (unsigned long long)amount;
        }

        unsigned char crlf[2]; // "\r\n"
        if (reader_exact(reader, crlf, 2) < 0 || crlf[0] != '\r' || crlf[1] != '\n') return -1;
    }
}

// DNS, подключение или отправка запроса завершились ошибкой до получения ответа от исходного сервера
static void append_bad_gateway(CacheEntry *entry)
{
    static const char response[] =
        "HTTP/1.0 502 Bad Gateway\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "Content-Length: 11\r\n"
        "Connection: close\r\n\r\n"
        "Bad Gateway";
    (void)cache_entry_append(entry, response, sizeof(response) - 1);
}

//  fetch поток для одной записи кэша:
//  1. Подключается к исходному серверу и отправляет запрос, сформированный в http.c
//  2. Считывает и нормализует заголовок ответа; отклоняет некорректное или неподдерживаемое обрамление тела
//  3. Если заголовки ответа запрещают кэширование, удаляет запись из индекса поиска
//  4. Добавляет нормализованный заголовок, затем передаёт тело в соответствии с его способом обрамления
//  5. Помечает запись завершённой, закрывает сокет исходного сервера, освобождает ссылку Fetch-потока и принадлежащую задаче память, уменьшает общий счётчик рабочих потоков
//  На шагах 2–4 client потоки уже могут читать ту же запись
static void *fetch_thread(void *argument)
{
    FetchTask *task = argument;
    CacheEntry *entry = task->entry;
    WorkerTracker *threads = task->threads;
    int upstream_fd = -1;
    int failed = 0;
    char raw_header[MAX_RESPONSE_HDR + 1];          // заголовок ответ к прокси от сервера
    char output_header[MAX_RESPONSE_HDR + 1024];    // заголовок для клиента от прокси
    size_t output_header_length = 0;
    int status = 0;
    int chunked = 0;
    int has_length = 0;
    uint64_t body_length = 0;
    int response_cacheable = 0;
    struct SocketReader reader = {0};

    fprintf(stderr, "[fetch] %s:%s (origin request)\n", task->host, task->port);
    upstream_fd = connect_upstream(task->host, task->port);
    if (upstream_fd < 0)
    {
        append_bad_gateway(entry);
        failed = 1;
        goto finished;
    }

    if (socket_send_all(upstream_fd, task->request, strlen(task->request)) < 0)
    {
        append_bad_gateway(entry);
        failed = 1;
        goto finished;
    }

    reader.fd = upstream_fd;
    int header_ok = 0;
    for (int interim = 0; interim < 6; ++interim)
    {
        if (read_response_header(&reader, raw_header, sizeof(raw_header)) < 0 ||
            process_response_header(raw_header, output_header, sizeof(output_header), &output_header_length, &status, &chunked, &has_length, &body_length, &response_cacheable) < 0)
            break;

        if (status >= 100 && status < 200 && status != 101) continue; // промежуточный ответ ?
        header_ok = status != 101; // 101 Switching Protocols - поддержки на переключение протокола у прокси нет
        break;
    }
    if (!header_ok)
    {
        append_bad_gateway(entry);
        failed = 1;
        goto finished;
    }

    // записи, которые нельзя кэшировать по условиям клиентского запроса, изначально не попадали в индекс: например если в запросе есть личные данные типа cookie
    // этот вызов удаляет из индекса запись, которая была добавлена, если заголовки ответа исходного сервера запрещают её повторное использование
    if (!response_cacheable) cache_entry_disable_caching(entry);

    // публикует переделанный прокси для клиента заголовок до чтения тела
    // клиенты могут начать получать строку статуса и заголовки, пока тело ответа ещ загружается
    if (cache_entry_append(entry, output_header, output_header_length) < 0)
    {
        failed = 1;
        goto finished;
    }

    if (status == 204 || status == 304 || (status >= 100 && status < 200))
    {
        // эти ответы не содержат тела (по протоколу)
    }
    else if (chunked)
    {
        if (stream_chunked_body(&reader, entry) < 0) failed = 1;
    }
    else if (has_length)
    {
        if (stream_fixed_body(&reader, entry, body_length) < 0) failed = 1;
    }
    else if (stream_until_eof(&reader, entry) < 0) failed = 1;

finished: // освобождение ресурсов
    if (upstream_fd >= 0) close(upstream_fd);
    cache_entry_finish(entry, failed); // если failed == 1, удаляет запись из индекса кэша; будит client потоки
    free(task->request);
    free(task);
    cache_entry_release(entry); // ссылка, принадлежащая fetch потоку
    worker_tracker_finished(threads);
    return NULL;
}

// вызывается client потоком. Передает новому detached fetch потоку владение ссылкой Fetch и буфером запроса
static int start_fetch(CacheEntry *entry, const HttpTarget *target, char *upstream_request, WorkerTracker *threads)
{
    FetchTask *task = calloc(1, sizeof(*task));
    pthread_t thread;
    int create_result;

    if (task == NULL)
    {
        append_bad_gateway(entry);
        cache_entry_finish(entry, 1);
        cache_entry_release(entry);
        free(upstream_request);
        return -1;
    }

    task->entry = entry;
    // snprintf() ограничивает количество записываемых байтов размером целевого буфера и гарантирует завершающий '\0', если размер буфера больше нуля
    // fetch поток работает независимо и может продолжить работу после завершения клиентской функции, поэтому нужно копирование
    snprintf(task->host, sizeof(task->host), "%s", target->host);
    snprintf(task->port, sizeof(task->port), "%s", target->port);
    task->request = upstream_request;
    task->threads = threads;

    worker_tracker_started(threads);
    create_result = pthread_create(&thread, NULL, fetch_thread, task);
    if (create_result != 0)
    {
        worker_tracker_finished(threads);
        fprintf(stderr, "pthread_create(fetch): %s\n", strerror(create_result));
        append_bad_gateway(entry);
        cache_entry_finish(entry, 1);
        cache_entry_release(entry);
        free(task->request);
        free(task);
        return -1;
    }

    (void)pthread_detach(thread);
    return 0;
}


// ---------- Клиентские подключения и HTTP-прокси -----------------------------------------------------------------------------------

typedef struct ProxyServer {
    Cache *cache;
    WorkerTracker threads;
} ProxyServer;

// временный контейнер с параметрами, необходимыми для запуска detached client потока
typedef struct ClientTask {
    ProxyServer *server;
    int client_fd;
} ClientTask;

//  обрабатывает одно принятое клиентское соединение: от разбора запроса до окончания передачи ответа
//  поиск или создание записи кэша выполняется атомарно. Только один вызов запускает Fetch-поток; остальные клиенты присоединяются к той же записи для одного и того же кэшируемого URL
//  буфер запроса передаётся новому Fetch-потоку только при создании записи. При попадании в кэш буфер освобождается в клиентском потоке
//  перед выходом каждый клиент освобождает собственную ссылку на запись кэша
static void handle_client(ProxyServer *server, int client_fd)
{
    HttpTarget target;              // хранит адрес исходного сервера и путь запрашиваемого ресурса
    HttpError error;
    char *upstream_request = NULL;  // указатель на готовый HTTP-запрос для исходного сервера
    int request_cacheable = 0;
    char cache_key[12000];
    CacheEntry *entry;
    int created_entry = 0;

    if (http_prepare_request(client_fd, &target, &upstream_request, &request_cacheable, &error) < 0)
    {
        send_error(client_fd, error.status, error.reason, error.message);
        return;
    }

    if (http_build_cache_key(&target, cache_key, sizeof(cache_key)) < 0)
    {
        free(upstream_request);
        send_error(client_fd, 400, "Bad Request", "Request URL is too long\n");
        return;
    }

    entry = cache_get_or_create(server->cache, cache_key, request_cacheable, &created_entry);
    if (entry == NULL)
    {
        free(upstream_request);
        send_error(client_fd, 503, "Service Unavailable", "Proxy is out of memory\n");
        return;
    }

    fprintf(stderr, "[client] %s:%s%s\n", target.host, target.port, target.path);

    if (created_entry)
    {
        (void)start_fetch(entry, &target, upstream_request, &server->threads);
        upstream_request = NULL; // буффер HTTP-запроса теперь принадлежит fetch потоку
    }

    free(upstream_request); // free(NULL) безопасен и ничего не делает
    cache_entry_serve(entry, client_fd);
    cache_entry_release(entry); // ссылка на кэш запись client потоку больше не нужна
}

static void *client_thread(void *argument)
{
    ClientTask *task = argument;
    ProxyServer *server = task->server;
    int client_fd = task->client_fd;

    free(task);
    set_socket_timeouts(client_fd);
    handle_client(server, client_fd);
    close(client_fd);
    worker_tracker_finished(&server->threads);
    return NULL;
}

// Создаёт IPv4-слушающий сокет
static int create_listener(void)
{
    int fd;
    int reuse = 1;
    struct sockaddr_in address;

    fd = socket(AF_INET, SOCK_STREAM, 0); // TCP
    if (fd < 0) return -1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) < 0) // разрешает быстро повторно запустить прокси после остановки
    {
        close(fd);
        return -1;
    }

    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_ANY); // все локальные IPv4-интерфейсы компьютера
    address.sin_port = htons((uint16_t)atoi(PROXY_LISTEN_PORT));

    // Функция listen() сообщает операционной системе, что этот TCP-сокет должен принимать входящие подключения
    // BACKLOG задаёт размер очереди ожидающих принятия подключений, которую использует ядро операционной системы
    if (bind(fd, (struct sockaddr *)&address, sizeof(address)) < 0 || listen(fd, BACKLOG) < 0)
    {
        close(fd);
        return -1;
    }
    return fd;
}

// Основной цикл accept.
// poll() позволяет периодически проверять флаг завершения вместо бесконечной блокировки в accept().
// Каждый принятый сокет передаётся отдельному отсоединённому клиентскому потоку.
// Счётчик рабочих потоков увеличивается до pthread_create() и уменьшается обратно, если создать поток не удалось.
static void accept_clients(ProxyServer *server, int listener, volatile sig_atomic_t *stop_requested)
{
    while (!*stop_requested)
    {
        struct pollfd poll_fd;
        int ready;                  // показывает количество дескрипторов, на которых обнаружены события (здесь: err, 0, 1)

        poll_fd.fd = listener;      // отслеживаем состояние слушающего сокета
        poll_fd.events = POLLIN;    // появилось ожидающее подключение, которое можно принять через accept()
        poll_fd.revents = 0;        // результат проверки

        ready = poll(&poll_fd, 1, CONNECT_TIMEOUT * 100); // воемя ожидания 1 секунда
        if (ready < 0)
        {
            if (errno == EINTR) continue;
            fprintf(stderr, "poll: %s\n", strerror(errno));
            break;
        }

        if (ready == 0 || !(poll_fd.revents & POLLIN)) continue;

        int client_fd = accept(listener, NULL, NULL);
        if (client_fd < 0)
        {
            if (errno == EINTR || *stop_requested || errno == ECONNABORTED) continue;
            fprintf(stderr, "accept: %s\n", strerror(errno));
            continue;
        }

        ClientTask *task = malloc(sizeof(*task));
        if (task == NULL)
        {
            close(client_fd);
            continue;
        }
        task->server = server;
        task->client_fd = client_fd;

        pthread_t thread;
        // Увеличиваем счётчик до создания потока: новый поток может начать работу и завершиться ещё до того, как pthread_create() вернёт управление этому потоку
        worker_tracker_started(&server->threads);
        int create_result = pthread_create(&thread, NULL, client_thread, task);
        if (create_result != 0)
        {
            worker_tracker_finished(&server->threads);
            close(client_fd);
            free(task);
            fprintf(stderr, "pthread_create(client): %s\n", strerror(create_result));
            continue;
        }
        (void)pthread_detach(thread);
    }
}

// порядок инициализации: кэш → группа потоков → слушающий сокет
// завершение выполняется в обратном порядке зависимостей: прекращается прием новых соединений, закрывается слушающий сокет,
// ожидание всех detached клиентских и Fetch-потоков, затем уничтожение кэша и объектов синхронизации
int proxy_run(volatile sig_atomic_t *stop_requested)
{
    ProxyServer server;
    int listener;
    int group_result;

    server.cache = cache_create();
    if (server.cache == NULL)
    {
        fprintf(stderr, "Could not initialize cache\n");
        return 1;
    }

    // worker_tracker_init() инициализирует все поля server.threads
    group_result = worker_tracker_init(&server.threads);
    if (group_result != 0)
    {
        fprintf(stderr, "Could not initialize thread group: %s\n", strerror(group_result));
        cache_destroy(server.cache);
        return 1;
    }

    listener = create_listener();
    if (listener < 0)
    {
        perror("create_listener");
        worker_tracker_destroy(&server.threads);
        cache_destroy(server.cache);
        return 1;
    }

    fprintf(stderr, "HTTP proxy listening on 0.0.0.0:%s\n", PROXY_LISTEN_PORT);
    accept_clients(&server, listener, stop_requested);

    // после выхода из цикла accept новые клиентские задачи больше не создаются
    close(listener);

    fprintf(stderr, "Stopping: waiting for active threads...\n");
    worker_tracker_wait(&server.threads);

    // все активные клиентские потоки и Fetch-потоки уже освободили принадлежащие им ссылки на кэш
    cache_destroy(server.cache);
    worker_tracker_destroy(&server.threads);
    fprintf(stderr, "Proxy stopped\n");
    return 0;
}
