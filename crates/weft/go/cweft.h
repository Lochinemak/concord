#ifndef CONCORD_WEFT_H
#define CONCORD_WEFT_H

#include <stddef.h>
#include <stdint.h>

#define CW_ABI_VERSION 1

#define CW_IO_AGAIN (-1)
#define CW_IO_FAILED (-2)
#define CW_IO_CLOSED (-3)

#define CW_EVENT_READ 1
#define CW_EVENT_WRITE 2
#define CW_EVENT_CLOSE 4

#define CW_IP_DUAL 0
#define CW_IP_V4 1
#define CW_IP_V6 2
#define CW_IP_V4_PREFER 3
#define CW_IP_V6_PREFER 4

#define CW_LOG_DEBUG 0
#define CW_LOG_INFO 1
#define CW_LOG_WARN 2

typedef int64_t (*cw_resolve_fn)(
    const void *user,
    const char *host,
    size_t host_len,
    int32_t ip_version,
    char *out_buf,
    size_t out_cap
);

typedef int32_t (*cw_prepare_socket_fn)(
    const void *user,
    int64_t fd,
    int32_t ipv6,
    const char *dest,
    size_t dest_len
);

typedef void (*cw_log_fn)(
    const void *user,
    int32_t level,
    const char *msg,
    size_t msg_len
);

typedef void (*cw_ready_fn)(const void *user, int32_t events);

typedef struct cw_callbacks {
    const void *user;
    cw_resolve_fn resolve;
    cw_prepare_socket_fn prepare_socket;
    cw_log_fn log;
} cw_callbacks;

static inline int64_t cw_call_resolve(
    cw_callbacks cb,
    const char *host,
    size_t host_len,
    int32_t ip_version,
    char *out_buf,
    size_t out_cap
) {
    if (!cb.resolve) {
        return -1;
    }
    return cb.resolve(cb.user, host, host_len, ip_version, out_buf, out_cap);
}

static inline int32_t cw_call_prepare_socket(
    cw_callbacks cb,
    int64_t fd,
    int32_t ipv6,
    const char *dest,
    size_t dest_len
) {
    if (!cb.prepare_socket) {
        return 1;
    }
    return cb.prepare_socket(cb.user, fd, ipv6, dest, dest_len);
}

static inline void cw_call_log(
    cw_callbacks cb,
    int32_t level,
    const char *msg,
    size_t msg_len
) {
    if (cb.log) {
        cb.log(cb.user, level, msg, msg_len);
    }
}

static inline void cw_call_ready(cw_ready_fn fn, const void *user, int32_t events) {
    if (fn) {
        fn(user, events);
    }
}

#endif
