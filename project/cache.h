// Cache и CacheEntry — непрозрачные типы: их поля известны только в cache.c
// это не позволяет proxy.c и http.c случайно изменять счётчики ссылок, размеры буферов, связи списка или объекты синхронизации
#ifndef CACHE_H
#define CACHE_H

#include <stddef.h>

typedef struct Cache Cache;
typedef struct CacheEntry CacheEntry;

// сздает пустой кэш в оперативной памяти, созданный объект владеет своим mutex и всеми индексированными записями
Cache *cache_create(void);
void cache_destroy(Cache *cache);

// атомарно ищет запись по ключу и при отсутствии создаёт её, чтобы два клиента не могли одновременно увидеть промах и запустить дублирующие Fetch-потоки
// вызывающий код всегда получает одну ссылку
// при промахе вторая ссылка резервируется для Fetch-потока, а created становится равным 1
// кэшируемые записи добавляются в индекс; частные и некэшируемые записи в индекс не попадают и не могут быть использованы последующими клиентами
CacheEntry *cache_get_or_create(Cache *cache, const char *key, int allow_cache, int *created);

// их вызывает единственный fetch поток, назначенный записи
// disable_caching() удаляет запись из индекса, если заголовки ответа запрещают повторное использование
// finish() будит читателей и помечает поток данных как завершённый
int cache_entry_append(CacheEntry *entry, const void *data, size_t length);
void cache_entry_disable_caching(CacheEntry *entry);
void cache_entry_finish(CacheEntry *entry, int failed);

// отправляет уже имеющиеся байты, client поток ждёт на condition variable, если дошёл до конца доступных данных, и
// завершается после окончания работы fetch потока или при отказе клиентского сокета принимать данные
void cache_entry_serve(CacheEntry *entry, int client_fd);

void cache_entry_release(CacheEntry *entry);

#endif
