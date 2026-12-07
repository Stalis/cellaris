/*
 * Cellaris Native Kernel Module ABI v1 (C99, freestanding-safe).
 *
 * Allows native modules written in C, C++, Rust, or Zig to run inside the
 * Cellaris Kernel under the exact same declarative manifest, named-port,
 * and capability security contract as sandboxed WebAssembly services.
 *
 * A dynamically loadable `.cmod` module exports a single C symbol:
 *   const CellarisModuleDesc *cellaris_module_v1(void);
 * and optionally places the same UTF-8 TOML manifest in section `.cellaris.manifest`
 * (or `__DATA,__clrs_man` on Mach-O) so `svc inspect` can read it without loading code.
 */
#ifndef CELLARIS_KMOD_H
#define CELLARIS_KMOD_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CELLARIS_KMOD_ABI_VERSION 1u

/* Negative status codes from CellarisHostApi calls (matching exec/host.zig AbiStatus). */
#define CELLARIS_ABI_OK                  0
#define CELLARIS_ABI_INVALID_CAP        -1
#define CELLARIS_ABI_INVALID_MEMORY     -2
#define CELLARIS_ABI_PAYLOAD_TOO_LARGE  -3
#define CELLARIS_ABI_TOO_MANY_OPS       -4
#define CELLARIS_ABI_DISCONNECTED       -5
#define CELLARIS_ABI_TIMEOUT            -6
#define CELLARIS_ABI_CANCELED           -7
#define CELLARIS_ABI_UNKNOWN_OP         -8
#define CELLARIS_ABI_BUFFER_TOO_SMALL   -9
#define CELLARIS_ABI_NO_OPERATIONS     -10
#define CELLARIS_ABI_LOG_DISABLED      -11
#define CELLARIS_ABI_INTERNAL_ERROR    -12
#define CELLARIS_ABI_PENDING           -13

/* CellarisReply.status values */
#define CELLARIS_REPLY_OK                0

/* Outcome kinds returned by host->try_wait */
#define CELLARIS_OUTCOME_COMPLETED       0u
#define CELLARIS_OUTCOME_FAILED          1u
#define CELLARIS_OUTCOME_UNKNOWN         2u

/* Canonical InterfaceId values */
#define CELLARIS_IFACE_AUTH              0u
#define CELLARIS_IFACE_UFSI              1u
#define CELLARIS_IFACE_UTI               2u
#define CELLARIS_IFACE_UMI               3u
#define CELLARIS_IFACE_UNI               4u
#define CELLARIS_IFACE_UCI               5u
#define CELLARIS_IFACE_UPI               6u
#define CELLARIS_IFACE_UCONI             7u
#define CELLARIS_IFACE_USVC              8u

/* Canonical auth.Rights bit flags (packed u16) */
#define CELLARIS_RIGHT_READ        (1u << 0)
#define CELLARIS_RIGHT_WRITE       (1u << 1)
#define CELLARIS_RIGHT_DELETE      (1u << 2)
#define CELLARIS_RIGHT_LIST        (1u << 3)
#define CELLARIS_RIGHT_ADMIN       (1u << 4)
#define CELLARIS_RIGHT_APPEND      (1u << 5)
#define CELLARIS_RIGHT_SERVE       (1u << 6)
#define CELLARIS_RIGHT_CONNECT     (1u << 7)

/* Canonical wire.ErrorCode values */
#define CELLARIS_ERR_MALFORMED           1u
#define CELLARIS_ERR_UNKNOWN_OP          5u
#define CELLARIS_ERR_BUSY                7u
#define CELLARIS_ERR_UNAVAILABLE         8u
#define CELLARIS_ERR_UNAUTHENTICATED     9u
#define CELLARIS_ERR_NOT_FOUND          16u
#define CELLARIS_ERR_PERMISSION_DENIED  17u
#define CELLARIS_ERR_INVALID_HANDLE     18u
#define CELLARIS_ERR_INVALID_OFFSET     19u
#define CELLARIS_ERR_UNSUPPORTED_OP     20u
#define CELLARIS_ERR_RESOURCE_EXHAUSTED 21u
#define CELLARIS_ERR_INTERNAL           22u
#define CELLARIS_ERR_INVALID_ARG        23u

typedef struct CellarisHostApi {
    void *ctx;

    /* Per-service quota-enforced allocator (backed by Kernel QuotaAllocator) */
    void *(*alloc)(void *ctx, size_t len, size_t align);
    void  (*free)(void *ctx, void *ptr, size_t len, size_t align);

    /* Diagnostics and monotonic clock */
    void     (*log)(void *ctx, const char *ptr, size_t len);
    uint64_t (*now_ms)(void *ctx);

    /* Capability-based IPC to bound [[depends]] ports (zero ambient authority) */
    int32_t (*cap_count)(void *ctx);
    int32_t (*cap_info)(void *ctx, int32_t cap_id, uint16_t *out_iface, uint16_t *out_ver);
    int32_t (*cap_port)(void *ctx, int32_t cap_id, char *out_buf, int32_t out_cap);

    int32_t (*submit)(void *ctx, int32_t cap_id, uint16_t opcode,
                      const uint8_t *req_ptr, uint32_t req_len, uint64_t *out_op_id);
    int32_t (*poll)(void *ctx, int32_t cap_id, uint64_t op_id);
    int32_t (*try_wait)(void *ctx, int32_t cap_id, uint64_t op_id,
                        uint8_t *out_buf, uint32_t out_cap,
                        uint32_t *out_kind, uint32_t *out_val);
    int32_t (*abandon)(void *ctx, int32_t cap_id, uint64_t op_id);
} CellarisHostApi;

typedef struct CellarisReqContext {
    const char    *port_name;
    size_t         port_name_len;
    uint16_t       opcode;
    uint16_t       rights;
    const char    *scope;
    size_t         scope_len;
    uint64_t       session_id;
    const uint8_t *payload;
    uint32_t       payload_len;
} CellarisReqContext;

typedef struct CellarisReply {
    /* 0 = success (out_len bytes written to out_buf); >0 = wire.ErrorCode failure */
    int32_t  status;
    uint32_t out_len;
} CellarisReply;

typedef struct CellarisModuleDesc {
    uint32_t    abi_version;
    uint32_t    _reserved;
    const char *manifest_toml;
    size_t      manifest_len;

    void *(*create)(const CellarisHostApi *host);
    void  (*destroy)(void *instance);

    /* Optional per-consumer session lifecycle hooks (NULL if stateless) */
    void (*on_session_open)(void *instance, uint64_t session_id, uint16_t rights,
                            const char *scope, size_t scope_len);
    void (*on_session_close)(void *instance, uint64_t session_id);

    /* Synchronous request handler for [[provides]] ports (zero-copy into kernel scratch) */
    CellarisReply (*handle_request)(void *instance, const CellarisReqContext *req,
                                    uint8_t *out_buf, uint32_t out_cap);

    /* Optional cooperative tick called from Kernel.step(). Returns 1 if progressed, 0 if idle. */
    int32_t (*step)(void *instance);
} CellarisModuleDesc;

typedef const CellarisModuleDesc *(*CellarisModuleEntryFn)(void);

/* Cross-platform helper to embed the manifest in an inspectable binary section */
#if defined(__APPLE__)
#define CELLARIS_MANIFEST_SECTION __attribute__((used, section("__DATA,__clrs_man")))
#else
#define CELLARIS_MANIFEST_SECTION __attribute__((used, section(".cellaris.manifest")))
#endif

#define CELLARIS_EXPORT __attribute__((visibility("default")))

#ifdef __cplusplus
}
#endif

#endif /* CELLARIS_KMOD_H */
