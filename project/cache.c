// один mutex объекта Cache защищает индекс, метаданные записей, счётчики ссылок и буферы данных
// у каждой CacheEntry есть собственная condition variable: она будит клиентов, ожидающих данные именно для этого URL, когда ответ пополняется
#define _POSIX_C_SOURCE 200809L

#include "cache.h"
#include "socket_io.h"

#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define IO_SIZE 8192

// Один HTTP-ответ, который еще загружается или уже находится в кэше
// owner      — указатель на кэш, mutex которого защищает эту запись. Он нужен операциям API, поскольку структура записи скрыта от других модулей
// key        — канонический ключ URL; используется для поиска, пока запись находится в индексе, и освобождается вместе с ней
// data       — бинарные байты ответа: сначала заголовки, затем тело. Буфер не считается C-строкой, поэтому нулевые байты внутри него допустимы
// length     — число инициализированных байтов, уже доступных читателям
// capacity   — размер выделенного буфера; он увеличивается геометрически, чтобы не вызывать realloc() при каждом небольшом фрагменте
// references — число владельцев записи: индекс кэша, каждый клиент и зарезервированная ссылка Fetch-потока
// in_map     — показывает, существует ли ссылка со стороны индекса; не позволяет удалить её повторно
// done       — производитель больше не добавляет данные; читатели могут выйти после отправки оставшихся байтов
// changed    — будит клиентов при появлении новых данных или завершении производителя
// next       — указатель на следующую запись односвязного списка кэша
struct CacheEntry {
    Cache *owner;
    char *key;
    unsigned char *data;
    size_t length;
    size_t capacity;
    size_t references;
    int in_map;
    int done;
    pthread_cond_t changed;
    struct CacheEntry *next;
};

// mutex защищает односвязный список и все изменяемые поля CacheEntry
// head указывает на первую запись индексв
struct Cache {
    pthread_mutex_t mutex;
    CacheEntry *head;
};

// вызывающий код обязан удерживать mutex из entry->owner.
static void free_entry(CacheEntry *entry)
{
    free(entry->key);
    free(entry->data);
    pthread_cond_destroy(&entry->changed);
    free(entry);
}

// уменьшает число ссылок на запись, пока mutex кэша уже захвачен
static void entry_unref_locked(CacheEntry *entry)
{
    if (entry->references > 0) --entry->references;
    if (entry->references == 0) free_entry(entry);
}

// удаляет запись из списка поиска и освобождает ссылку, принадлежащую индексу
// in_map не позволяет повторному вызову второй раз уменьшить счётчик ссылки индекса
// функция может физически освободить запись только при отсутствии ссылок клиентов и Fetch-потоков. Поэтому вызывающий код, который продолжает работать с записью, обязан владеть отдельной ссылкой
static void unlink_entry_locked(CacheEntry *entry)
{
    CacheEntry **cursor;
    Cache *cache = entry->owner;

    if (!entry->in_map) return;

    cursor = &cache->head;
    while (*cursor != NULL && *cursor != entry) cursor = &(*cursor)->next;

    if (*cursor == entry)
    {
        *cursor = entry->next;
        entry->next = NULL;
        entry->in_map = 0;
        entry_unref_locked(entry);
    }
}

// выделяет объект кэша и инициализирует mutex до того, как объект станет доступен другим потокам
Cache *cache_create(void)
{
    Cache *cache = calloc(1, sizeof(*cache));
    if (cache == NULL) return NULL;

    if (pthread_mutex_init(&cache->mutex, NULL) != 0)
    {
        free(cache);
        return NULL;
    }
    return cache;
}

// атомарный поиск записи с возможностью её создания
// mutex защищает одновременно поиск и вставку: два клиента, запрашивающие один ключ, не смогут оба обнаружить промах и создать два Fetch-потока
// при промахе создаётся запись со ссылкой клиента и зарезервированной ссылкой Fetch-потока. Ссылка индекса добавляется только при allow_cache == true.
// вызывающий код запускает Fetch-поток, только если установлен created; новый fetch поток использует зарезервированную для него ссылку
CacheEntry *cache_get_or_create(Cache *cache, const char *key, int allow_cache, int *created)
{
    CacheEntry *entry;

    if (cache == NULL || key == NULL || created == NULL) return NULL;

    *created = 0;
    pthread_mutex_lock(&cache->mutex);

    if (allow_cache)
    {
        for (entry = cache->head; entry != NULL; entry = entry->next)
        {
            if (strcmp(entry->key, key) == 0)
            {
                ++entry->references; // ссылка, принадлежащая этому клиенту
                pthread_mutex_unlock(&cache->mutex);
                return entry;
            }
        }
    }

    entry = calloc(1, sizeof(*entry));
    if (entry == NULL)
    {
        pthread_mutex_unlock(&cache->mutex);
        return NULL;
    }

    entry->owner = cache;
    if (allow_cache)
    {
        entry->key = strdup(key);
        if (entry->key == NULL)
        {
            free(entry);
            pthread_mutex_unlock(&cache->mutex);
            return NULL;
        }
    }

    if (pthread_cond_init(&entry->changed, NULL) != 0)
    {
        free(entry->key);
        free(entry);
        pthread_mutex_unlock(&cache->mutex);
        return NULL;
    }

    // новая запись: одна ссылка клиента и одна заранее зарезервированная ссылка Fetch-потока
    entry->references = 2;
    if (allow_cache)
    {
        ++entry->references; // ссылка индекса кэша
        entry->in_map = 1;
        entry->next = cache->head;
        cache->head = entry;
    }

    *created = 1;
    pthread_mutex_unlock(&cache->mutex);
    return entry;
}

// добавляет следующий бинарный фрагмент, полученный от исходного сервера fetch потоком
// mutex не позволяет читателям увидеть перемещающийся при realloc() буфер или частично обновлённую длину
// емкость удваивается, пока буфер не сможет вместить все данные
// при ошибке fetch поток получает -1 и обязан вызвать finish(..., failed=1): эта функция разбудит ожидающих клиентов и удалит неудачную запись из индекса
int cache_entry_append(CacheEntry *entry, const void *data, size_t length)
{
    size_t required;
    size_t new_capacity;
    unsigned char *new_data;
    Cache *cache;

    if (entry == NULL || (data == NULL && length != 0)) return -1;
    cache = entry->owner;

    pthread_mutex_lock(&cache->mutex);
    if (entry->done || length > SIZE_MAX - entry->length)
    {
        pthread_mutex_unlock(&cache->mutex);
        return -1;
    }

    required = entry->length + length;
    if (required > entry->capacity)
    {
        new_capacity = entry->capacity;
        if (new_capacity == 0)
        {
            new_capacity = 16384; // 16 КБ
        }

        while (new_capacity < required)
        {
            if (new_capacity > SIZE_MAX / 2)
            {
                new_capacity = required;
                break;
            }
            new_capacity *= 2;
        }
        new_data = realloc(entry->data, new_capacity);
        if (new_data == NULL)
        {
            pthread_mutex_unlock(&cache->mutex);
            return -1;
        }
        entry->data = new_data;
        entry->capacity = new_capacity;
    }

    if (length != 0) memcpy(entry->data + entry->length, data, length); // копирование данных в буффер кэша
    entry->length += length;
    pthread_cond_broadcast(&entry->changed);
    pthread_mutex_unlock(&cache->mutex);
    return 0;
}

// запись нельзя повторно использовать:
//     Set-Cookie
//     Vary
//     Cache-Control: no-store
//     Cache-Control: no-cache
//     Cache-Control: private
//     Cache-Control: max-age=0
//     Cache-Control: s-maxage=0
//     Pragma: no-cache
//     любой статус, кроме 200 OK
// освобождается только ссылка индекса. Уже подключившиеся клиенты и Fetch-поток могут продолжить работу с записью.
void cache_entry_disable_caching(CacheEntry *entry)
{
    Cache *cache;

    if (entry == NULL) return;
    cache = entry->owner;

    pthread_mutex_lock(&cache->mutex);
    unlink_entry_locked(entry);
    pthread_mutex_unlock(&cache->mutex);
}

// помечает завершение fetch потока и будит всех ожидающих клиентов
// при ошибке загрузки запись удаляется из индекса, чтобы после неудачной загрузки следующий запрос не использовал неполный ответ, а запустил новую загрузку с исходного сервера
// fetch-поток продолжает владеть своей ссылкой, пока не вызовет cache_entry_release()
void cache_entry_finish(CacheEntry *entry, int failed)
{
    Cache *cache;

    if (entry == NULL) return;
    cache = entry->owner;

    pthread_mutex_lock(&cache->mutex);
    entry->done = 1;
    if (failed) unlink_entry_locked(entry);
    pthread_cond_broadcast(&entry->changed);
    pthread_mutex_unlock(&cache->mutex);
}

// передаёт одну общую запись одному клиенту через его TCP-соединение
// position принадлежит конкретному клиенту: разные читатели могут продвигаться с разной скоростью
// под mutex функция ждёт появления данных и копирует не более IO_SIZE байтов в локальный буфер на стеке
// перед send() mutex освобождается: медленный клиент не должен блокировать fetch поток или других клиентов
void cache_entry_serve(CacheEntry *entry, int client_fd)
{
    unsigned char local[IO_SIZE];
    size_t position = 0;
    Cache *cache = entry->owner;

    while(1)
    {
        size_t available; // сколько байтов ещё можно прочитать из общего буфера
        size_t amount;
        int finished;

        pthread_mutex_lock(&cache->mutex);
        while (position == entry->length && !entry->done) pthread_cond_wait(&entry->changed, &cache->mutex); // на время сна освобождает cache->mutex

        available = entry->length - position;
        finished = entry->done;
        amount = available < sizeof(local) ? available : sizeof(local);
        if (amount != 0)
        {
            memcpy(local, entry->data + position, amount);
            position += amount;
        }
        pthread_mutex_unlock(&cache->mutex);

        if (amount != 0)
        {
            if (socket_send_all(client_fd, local, amount) < 0) break;
            continue;
        }
        if (finished) break;
    }
}

// эту функцию по одному разу вызывают каждый клиентский поток и Fetch-поток. Ссылка индекса освобождается только при удалении записи из индекса или уничтожении кэша
void cache_entry_release(CacheEntry *entry)
{
    Cache *cache;

    if (entry == NULL) return;
    cache = entry->owner;
    pthread_mutex_lock(&cache->mutex);
    entry_unref_locked(entry);
    pthread_mutex_unlock(&cache->mutex);
}

//  уничтожает весь кэш после того, как proxy.c дождался завершения всех клиентских потоков и Fetch-потоков и пришел сигнал о завершении программы
void cache_destroy(Cache *cache)
{
    CacheEntry *entry;

    if (cache == NULL)
        return;

    pthread_mutex_lock(&cache->mutex);
    entry = cache->head;
    cache->head = NULL;
    while (entry != NULL)
    {
        CacheEntry *next = entry->next;
        entry->in_map = 0;
        entry->next = NULL;
        entry_unref_locked(entry); // все fetch и client потоки уже завершили работу
        entry = next;
    }
    pthread_mutex_unlock(&cache->mutex);

    pthread_mutex_destroy(&cache->mutex);
    free(cache);
}
