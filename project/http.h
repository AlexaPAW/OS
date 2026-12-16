#ifndef HTTP_H
#define HTTP_H

#include <stddef.h>
#include <stdint.h>

// разобранный адрес назначения запроса
// host      — имя или адрес для DNS и сокета; у IPv6 удалены квадратные скобки для getaddrinfo()
// port      — десятичный TCP-порт с завершающим '\0' (1–65535)
// authority — значение заголовка Host; IPv6 заключён в квадратные скобки, стандартный порт 80 не пишется
// path      — путь в origin-форме вместе с query, но без клиентского URL-фрагмента     (пример: http://example.com/catalog/books?page=2 ->    path = /catalog/books?page=2)
typedef struct HttpTarget {
    char host[1025];
    char port[6];
    char authority[1100];
    char path[8192];
} HttpTarget;

// ошибка при обработке клиентскомго запроса
typedef struct HttpError {
    int status;          // Код HTTP-статуса, который отправляется клиенту
    const char *reason;
    const char *message;
} HttpError;

char *trim_whitespaces(char *value);

// Преобразует очищенное от пробелов значение Content-Length в число и проверяет отсутствие лишних символов
int http_parse_content_length(const char *header_value, uint64_t *length);

// читает и проверяет один GET-запрос, затем выделяет HTTP/1.0-запрос для исходного сервера
// client поток, вызывающий код владеет *upstream_request и должен освободить этот буфер или передать его Fetch-потоку
// request_cacheable сообщает об ограничениях кэширования со стороны запроса клиента
int http_prepare_request(int client_fd, HttpTarget *target, char **upstream_request, int *request_cacheable, HttpError *error);

// проверяет наличие токена в списке HTTP-директив без учёта регистра
int http_value_has_directive(const char *value, const char *directive);

// ключ кэша host:port:path.
// имя хоста переводится в нижний регистр, поскольку DNS-имена нечувствительны к регистру
// регистр символов пути и query сохраняется, поскольку исходный сервер может различать такие URL
int http_build_cache_key(const HttpTarget *target, char *key, size_t key_capacity);

#endif
