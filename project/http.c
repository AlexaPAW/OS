#define _POSIX_C_SOURCE 200809L
// модуль принимает один GET-запрос в proxy-форме (absolute-URI) или origin-форме, проверяет адрес назначения, удаляет hop-by-hop-заголовки и формирует HTTP/1.0-запрос для исходного сервера
// помимо чтения блока заголовков клиентского запроса, этот модуль не управляет сокетамт
#include "http.h"

#define MAX_REQUEST (32 * 1024)

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>


char *trim_whitespaces(char *value)
{
    char *end;

    while (*value == ' ' || *value == '\t') ++value; // в начале
    end = value + strlen(value);
    while (end > value && (end[-1] == ' ' || end[-1] == '\t')) --end; // в конце

    *end = '\0';
    return value;
}

// Преобразует уже очищенное от пробелов значение Content-Length в uint64_t
int http_parse_content_length(const char *header_value, uint64_t *length)
{
    char *number_end = NULL;
    unsigned long long parsed;

    if (header_value == NULL || length == NULL || *header_value == '\0') return -1;
    for (const char *p = header_value; *p != '\0'; ++p)
    {
        if (*p < '0' || *p > '9') return -1;
    }

    errno = 0;
    parsed = strtoull(header_value, &number_end, 10); // в 10тичную систему счисления
    if (errno == ERANGE || parsed > UINT64_MAX) return -1;

    *length = (uint64_t)parsed;
    return 0;
}

// читает HTTP-запрос, который клиент отправил прокси, пока не получит все его заголовки целиком
// если заголовок слишком большой или неполный, вызывающий код возвращает HTTP 400
// тела клиентских запросов не поддерживаются
static int read_client_headers(int fd, char *buffer, size_t capacity)
{
    size_t used = 0;

    while (used + 1 < capacity)  // учитывание '\0'
    {
        ssize_t amount = recv(fd, buffer + used, capacity - used - 1, 0);
        if (amount < 0)
        {
            if (errno == EINTR) continue;
            return -1;
        }
        if (amount == 0) return -1;
        used += (size_t)amount;
        buffer[used] = '\0';
        // Блок заголовков считается завершённым только после пустой строки, следующей за всеми полями заголовка
        if (used >= 4 && strstr(buffer, "\r\n\r\n") != NULL) return 0;
    }
    return -2; // заголовки слишком большие для выделенного буфера либо их конец не был получен в пределах допустимого capacity
}

static int parse_port(const char *text, char output[6])
{
    char *end = NULL;
    unsigned long value;

    if (*text == '\0') return -1;
    for (const unsigned char *p = (const unsigned char *)text; *p; ++p)
    {
        if (*p < '0' || *p > '9') return -1;
    }

    errno = 0;
    value = strtoul(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || value == 0 || value > 65535) return -1;

    (void)snprintf(output, 6, "%lu", value);
    return 0;
}

// разбирает host[:port] и заполняет поля, используемые для DNS, ключа кэша и заголовка Host
// у IPv6-адресов снимаются квадратные скобки для getaddrinfo(); при формировании authority они добавляются обратно
// user-info, символы пути и query отклоняются, чтобы их нельзя было перепутать с частью authority в абсолютном URL
static int parse_authority(const char *authority, HttpTarget *target)
{
    char host[1025];
    const char *port_text = "80"; // определяет порт исходного сервера, если пользователь не указал его в URL
    size_t host_length;

    // @ - символ user-info
    if (authority == NULL || *authority == '\0' || strlen(authority) >= sizeof(target->authority) || strchr(authority, '@') != NULL) return -1;

    if (authority[0] == '[')
    {
        const char *close = strchr(authority, ']');
        if (close == NULL) return -1;

        host_length = (size_t)(close - authority - 1); // -1 т.к. '[' не считается
        if (host_length == 0 || host_length >= sizeof(host)) return -1;

        memcpy(host, authority + 1, host_length);

        host[host_length] = '\0';
        if (close[1] == ':') port_text = close + 2; // close - символ сразу после ']'
        else if (close[1] != '\0') return -1;
    }
    else
    {
        const char *colon = strrchr(authority, ':');
        if (colon != NULL)
        {
            if (strchr(authority, ':') != colon) // только одно двоеточие для IPv4
                return -1;
            host_length = (size_t)(colon - authority);
            port_text = colon + 1;
        }
        else
        {
            host_length = strlen(authority);
        }

        if (host_length == 0 || host_length >= sizeof(host)) return -1;
        memcpy(host, authority, host_length);
        host[host_length] = '\0';
    }

    if (parse_port(port_text, target->port) < 0) return -1;

    for (const unsigned char *p = (const unsigned char *)host; *p; ++p)
    {
        if (*p <= 32 || *p == 127 || *p == '/' || *p == '?' || *p == '#' || *p == '\\')
            return -1;
    }
    strcpy(target->host, host);

    // формирование authority
    if (strchr(host, ':') != NULL)
    {
        if (strcmp(target->port, "80") == 0) (void)snprintf(target->authority, sizeof(target->authority), "[%s]", host); // IPv6 со стандартным портом
        else (void)snprintf(target->authority, sizeof(target->authority), "[%s]:%s", host, target->port); // IPv6 с нестандартным портом
    }
    else if (strcmp(target->port, "80") == 0)
    {
        (void)snprintf(target->authority, sizeof(target->authority), "%s", host); // Обычный домен или IPv4 со стандартным портом
    }
    else
    {
        (void)snprintf(target->authority, sizeof(target->authority), "%s:%s", host, target->port); // Обычный домен или IPv4 с нестандартным портом
    }
    return 0;
}

// преобразует target клиентского запроса в origin-форму.
// фрагмент URL удаляется: браузеры не передают его HTTP-серверу.
static int parse_target(const char *uri, const char *host_header, HttpTarget *target)
{
    const char *path;
    char authority[1100];
    size_t authority_length;
    size_t path_length;

    // при ошибке вызывающий код отбрасывает частично заполненную структуру HttpTarget, поэтому предварительно обнулять её целиком не требуется
    if (strncasecmp(uri, "http://", 7) == 0) // в запросе указан полный URI
    {
        const char *authority_start = uri + 7;
        const char *authority_end = strpbrk(authority_start, "/?#");

        if (authority_end == NULL) authority_end = uri + strlen(uri);
        authority_length = (size_t)(authority_end - authority_start);
        if (authority_length == 0 || authority_length >= sizeof(authority)) return -1;

        memcpy(authority, authority_start, authority_length);
        authority[authority_length] = '\0';
        path = authority_end;
    }
    else if (uri[0] == '/') // в запросе указан только путь ресурса (используется заголовок Host)
    {
        if (host_header == NULL || *host_header == '\0' || strlen(host_header) >= sizeof(authority)) return -1;
        strcpy(authority, host_header);
        path = uri;
    }
    else
    {
        return -1; // HTTPS, CONNECT, и т.д.
    }

    if (parse_authority(authority, target) < 0) return -1;

    if (*path == '\0' || *path == '#')
    {
        strcpy(target->path, "/");
        return 0;
    }
    if (*path == '?')
    {
        // фрагмент URL, начинающийся с #, никогда не передаётся в request-target HTTP-запроса
        path_length = strcspn(path, "#");
        if (path_length + 1 >= sizeof(target->path)) return -1;

        target->path[0] = '/';
        memcpy(target->path + 1, path, path_length);
        target->path[path_length + 1] = '\0';
        return 0;
    }

    path_length = strcspn(path, "#");
    if (path_length >= sizeof(target->path)) return -1;
    memcpy(target->path, path, path_length);
    target->path[path_length] = '\0';

    if (target->path[0] != '/') return -1;
    return 0;
}

// заголовки, которые серверу не нужны от прокси
static int is_hop_by_hop_request_header(const char *name)
{
    return strcasecmp(name, "Host") == 0 ||
           strcasecmp(name, "Connection") == 0 ||
           strcasecmp(name, "Proxy-Connection") == 0 ||
           strcasecmp(name, "Keep-Alive") == 0 ||
           strcasecmp(name, "TE") == 0 ||
           strcasecmp(name, "Trailer") == 0 ||
           strcasecmp(name, "Transfer-Encoding") == 0 ||
           strcasecmp(name, "Upgrade") == 0 ||
           strcasecmp(name, "Proxy-Authorization") == 0;
}

// поиск подстроки без учета регистра; используется парсером списка директив ниже
static const char *find_case_insensitive(const char *text, const char *needle)
{
    size_t needle_length = strlen(needle);

    if (needle_length == 0) return text;

    for (const char *p = text; *p != '\0'; ++p)
    {
        if (strncasecmp(p, needle, needle_length) == 0) return p;
    }
    return NULL;
}

// проверяет наличие целой директивы, разделённой запятой или точкой с запятой, а не простого совпадения подстроки
// например, no-cache не должна совпадать с x-no-cache-extra
int http_value_has_directive(const char *header_value, const char *directive)
{
    size_t directive_length = strlen(directive);
    const char *match_position = header_value;

    while ((match_position = find_case_insensitive(match_position, directive)) != NULL)
    {
        int left_ok = match_position == header_value || match_position[-1] == ',' ||
                      match_position[-1] == ' ' || match_position[-1] == '\t' || match_position[-1] == ';' ;

        int right_ok = match_position[directive_length] == '\0' || match_position[directive_length] == ',' ||
                       match_position[directive_length] == '=' || match_position[directive_length] == ';' ||
                       match_position[directive_length] == ' ' || match_position[directive_length] == '\t';

        if (left_ok && right_ok) return 1;
        match_position += directive_length; // eсли найденная подстрока не прошла проверку границ, поиск продолжается после неe
    }
    return 0;
}

// добавляет строку в конец буфера, проверяет свободное место и обновляет позицию записи
static int append_text(char *buffer, size_t capacity, size_t *used, const char *text)
{
    size_t remaining;
    int written;
    if (buffer == NULL || used == NULL || text == NULL || *used >= capacity) return -1;

    remaining = capacity - *used; // '\0' учитывается
    written = snprintf(
        buffer + *used,
        remaining,
        "%s",
        text
    );

    if (written < 0 || (size_t)written >= remaining) return -1;
    *used += (size_t)written;
    return 0;
}

// формирует новый запрос в оперативной памяти. Его отправит fetch поток к исходному серверу, если ответа еще нет в кэше
// выделенный в куче буфер запроса принадлежит handle_client()
// исходный сервер получает строку вида GET /path HTTP/1.0, заголовок Host из проверенного адреса, сквозные заголовки и Connection: close
// непустой Content-Length или любой Transfer-Encoding отклоняется, поскольку прокси поддерживает только GET-запросы от клиента без тела (либо с телом нулевой длины)
static int build_upstream_request(const char *request_line_end, const HttpTarget *target, char **output, int *request_cacheable)
{
    const size_t capacity = MAX_REQUEST + 2048;
    size_t request_length = 0;
    char *buffer = malloc(capacity);
    const char *request_header_line;

    if (buffer == NULL) return -1;

    // формирует начальную строку запроса и заголовок Host
    if (append_text(buffer, capacity, &request_length, "GET ") < 0 ||
        append_text(buffer, capacity, &request_length, target->path) < 0 ||
        append_text(buffer, capacity, &request_length, " HTTP/1.0\r\nHost: ") < 0 ||
        append_text(buffer, capacity, &request_length, target->authority) < 0 ||
        append_text(buffer, capacity, &request_length, "\r\n") < 0)
    {
        free(buffer);
        return -1;
    }
    *request_cacheable = 1;

    request_header_line = request_line_end + 2; // +2 из-за "\r\n"
    while (*request_header_line != '\0')
    {
        const char *request_header_line_end = strstr(request_header_line, "\r\n"); // Указатель становится на символ \r
        size_t line_length;
        char header_line[MAX_REQUEST];
        char *colon;
        char *header_value;

        if (request_header_line_end == NULL) break;

        line_length = (size_t)(request_header_line_end - request_header_line);
        if (line_length == 0) break;
        if (line_length >= sizeof(header_line))
        {
            free(buffer);
            return -1;
        }

        memcpy(header_line, request_header_line, line_length);
        header_line[line_length] = '\0';

        colon = strchr(header_line, ':');
        if (colon == NULL)
        {
            free(buffer);
            return -1;
        }

        *colon = '\0';
        header_value = trim_whitespaces(colon + 1);

        // проверка разрешено ли использовать ответ для общего кэша
        if (strcasecmp(header_line, "Cookie") == 0 ||
            strcasecmp(header_line, "Authorization") == 0 ||
            strcasecmp(header_line, "Range") == 0 ||
            strncasecmp(header_line, "If-", 3) == 0)
        {
            *request_cacheable = 0;
        }
        if ((strcasecmp(header_line, "Cache-Control") == 0 &&
             (http_value_has_directive(header_value, "no-cache") ||
              http_value_has_directive(header_value, "no-store") ||
              http_value_has_directive(header_value, "max-age=0"))) ||
            (strcasecmp(header_line, "Pragma") == 0 &&
             http_value_has_directive(header_value, "no-cache")))
        {
            *request_cacheable = 0;
        }
        if (strcasecmp(header_line, "Content-Length") == 0) //Тело клиентского запроса не поддерживается.
        {
            uint64_t body_size;

            if (http_parse_content_length(header_value, &body_size) < 0 || body_size != 0)
            {
                free(buffer);
                return -2;
            }
        }
        if (strcasecmp(header_line, "Transfer-Encoding") == 0)
        {
            free(buffer);
            return -2;
        }
        if (!is_hop_by_hop_request_header(header_line)) // добавляем разрешенные заголовки в новый запрос
        {
            if (append_text(buffer, capacity, &request_length, header_line) < 0 ||
                append_text(buffer, capacity, &request_length, ": ") < 0 ||
                append_text(buffer, capacity, &request_length, header_value) < 0 ||
                append_text(buffer, capacity, &request_length, "\r\n") < 0)
            {
                free(buffer);
                return -1;
            }
        }

        request_header_line = request_header_line_end + 2;
    }
    if (append_text(buffer, capacity, &request_length, "Connection: close\r\nVia: 1.0 simple-c-proxy\r\n\r\n") < 0)
    {
        free(buffer);
        return -1;
    }

    *output = buffer;
    return 0;
}

static int prepare_error(HttpError *error, int status, const char *reason, const char *message)
{
    error->status = status;
    error->reason = reason;
    error->message = message;
    return -1;
}

// обработка клиентского запроса:
// 1. Считывает блок заголовков с ограничением размера и находит границы строки запроса и заголовков
// 2. Требует ровно три элемента в строке запроса, метод GET и версию HTTP/1.0 или HTTP/1.1
// 3. Находит не более одного заголовка Host, не изменяя исходный буфер: его байты понадобятся build_upstream_request() для копирования остальных заголовков
// 4. Разбирает адрес назначения в absolute-URI или origin-форме и формирует запрос к исходному серверу
// При ошибке возвращает -1 и заполняет HttpError. При успехе владение выделенным буфером запроса переходит вызывающему коду handle_client(), который должен освободить его или передать Fetch-потоку
int http_prepare_request(int client_fd, HttpTarget *target, char **upstream_request, int *request_cacheable, HttpError *error)
{
    char request[MAX_REQUEST + 1];  // весь полученный HTTP-заголовок
    char method[16];                // HTTP метод (GET)
    char uri[8192];
    char version[16];
    char extra_token;               // для отлавливания лишних элементов в строках
    char host_header[1100] = "";
    int host_seen = 0;
    char *request_line_end;
    char *headers_end;
    char *request_header_line;
    int build_result;

    *upstream_request = NULL;
    if (read_client_headers(client_fd, request, sizeof(request)) < 0)
        return prepare_error(error, 400, "Bad Request", "Invalid or oversized request headers\n");

    request_line_end = strstr(request, "\r\n");
    headers_end = strstr(request, "\r\n\r\n");
    if (request_line_end == NULL || headers_end == NULL)
        return prepare_error(error, 400, "Bad Request", "Malformed HTTP request\n");

    *request_line_end = '\0';
    if (sscanf(request, "%15s %8191s %15s %c", method, uri, version, &extra_token) != 3)
        return prepare_error(error, 400, "Bad Request", "Malformed request line\n");
    if (strcasecmp(method, "GET") != 0)
        return prepare_error(error, 501, "Not Implemented", "Only GET requests are supported\n");
    if (strcmp(version, "HTTP/1.0") != 0 && strcmp(version, "HTTP/1.1") != 0)
        return prepare_error(error, 400, "Bad Request", "Only HTTP/1.0 and HTTP/1.1 requests are accepted\n");

    request_header_line = request_line_end + 2; // +2 из-за "\r\n"
    while (request_header_line < headers_end) // ищет заголовок Host
    {
        char *request_header_line_end = strstr(request_header_line, "\r\n");
        char *colon;

        if (request_header_line_end == NULL || request_header_line_end > headers_end || request_header_line_end == request_header_line) break;

        // проверяет имя заголовка, не изменяя исходный request
        // исходные байты понадобятся build_upstream_request() при копировании остальных заголовков
        // memchr() ищет определённый символ в области памяти заданной длины
        colon = memchr(request_header_line, ':', (size_t)(request_header_line_end - request_header_line));

        if (colon != NULL && (size_t)(colon - request_header_line) == 4 && strncasecmp(request_header_line, "Host", 4) == 0)
        {
            const char *host_value_start = colon + 1;
            const char *host_value_end = request_header_line_end;
            size_t host_value_length;

            if (host_seen) return prepare_error(error, 400, "Bad Request", "Duplicate Host header\n");
            host_seen = 1;

            // Host находится внутри ограниченной строки запроса, поэтому trim_whitespaces() здесь неприменима: она ожидает строку с '\0'
            while (host_value_start < host_value_end && (*host_value_start == ' ' || *host_value_start == '\t'))
                ++host_value_start;
            while (host_value_end > host_value_start && (host_value_end[-1] == ' ' || host_value_end[-1] == '\t'))
                --host_value_end;

            host_value_length = (size_t)(host_value_end - host_value_start);
            if (host_value_length == 0 || host_value_length >= sizeof(host_header))
                return prepare_error(error, 400, "Bad Request", "Host header is too long or empty\n");

            memcpy(host_header, host_value_start, host_value_length);
            host_header[host_value_length] = '\0';
        }
        request_header_line = request_header_line_end + 2;
    }

    const char *host_header_value = NULL;
    if (host_header[0] != '\0') host_header_value = host_header;

    if (parse_target(uri, host_header_value, target) < 0)
        return prepare_error(error, 400, "Bad Request", "Invalid URL or Host header; only http:// URLs are supported\n");

    build_result = build_upstream_request(request_line_end, target, upstream_request, request_cacheable);
    if (build_result == -2)
        return prepare_error(error, 400, "Bad Request", "GET request bodies are not supported\n");
    if (build_result < 0)
        return prepare_error(error, 400, "Bad Request", "Could not construct upstream request\n");
    return 0;
}

// создает идентификатор записи кэша из обработанных host, port, path и query
int http_build_cache_key(const HttpTarget *target, char *key, size_t key_capacity)
{
    char normalized_host[sizeof(target->host)];
    size_t host_length = strlen(target->host);

    if (host_length >= sizeof(normalized_host)) return -1;
    for (size_t i = 0; i <= host_length; ++i) normalized_host[i] = (char)tolower((unsigned char)target->host[i]);

    // Порт включается в ключ явно, чтобы host:80 и host:8080 не совпадали
    int length = snprintf(key, key_capacity, "%s:%s%s", normalized_host, target->port, target->path);

    if (length < 0 || (size_t)length >= key_capacity) return -1;
    return 0;
}
