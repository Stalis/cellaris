/*
 * Cellaris Native C99 Kernel Module Example (`c-memfs`).
 *
 * Self-contained freestanding C99 module (ZERO libc dependencies!) that compiles
 * identically as:
 *   1. A static kernel module (`kmod://c-memfs`) linked into host & bare-metal aarch64
 *   2. A dynamically loadable `.cmod` binary (`.dylib`/`.so` on host, PIC ELF64 on aarch64)
 *
 * Implements a zero-copy native read-only UFSI v1 proxy:
 *   * `[[provides]] port = "output"` (`ufsi/v1`: Read, Traverse)
 *   * `[[depends.required]]` (`port = "default"`, `ufsi/v1`: Read, Traverse)
 *
 * Demonstrates calling bound Cellaris capabilities directly from C via
 * `CellarisHostApi` (`cap_count`, `cap_info`, `cap_port`, `submit`, `try_wait`),
 * enforcing read-only access at native speed, and cleaning up 100% of allocations
 * through the service's `QuotaAllocator`.
 */
#include "cellaris_kmod.h"

/* UFSI v1 opcodes */
#define UFSI_OP_OPEN    1u
#define UFSI_OP_READ    2u
#define UFSI_OP_WRITE   3u
#define UFSI_OP_CLOSE   4u
#define UFSI_OP_STAT    5u
#define UFSI_OP_LIST    6u
#define UFSI_OP_REMOVE  7u
#define UFSI_OP_RENAME  8u

/* UFSI AccessMode values */
#define UFSI_MODE_READ  1u

static const char g_manifest_toml[] CELLARIS_MANIFEST_SECTION =
    "id = \"c-memfs\"\n"
    "description = \"Native C99 read-only UFSI v1 proxy module\"\n"
    "kind = \"daemon\"\n"
    "\n"
    "[[provides]]\n"
    "port = \"output\"\n"
    "\n"
    "  [provides.protocol]\n"
    "  id = \"ufsi\"\n"
    "  version = \"v1\"\n"
    "  capabilities = [\"ufsi:Read\", \"ufsi:Traverse\"]\n"
    "\n"
    "[[depends.required]]\n"
    "  [depends.required.protocol]\n"
    "  id = \"ufsi\"\n"
    "  version = \"v1\"\n"
    "  capabilities = [\"ufsi:Read\", \"ufsi:Traverse\"]\n";

static int str_eq(const char *a, size_t alen, const char *b, size_t blen) {
    if (alen != blen) return 0;
    for (size_t i = 0; i < alen; i++) {
        if (a[i] != b[i]) return 0;
    }
    return 1;
}

typedef struct CMemFsInstance {
    CellarisHostApi host;
    int32_t         backing_cap;
    uint64_t        req_count;
} CMemFsInstance;

static int32_t find_ufsi_port(const CellarisHostApi *host, const char *port, size_t port_len) {
    int32_t count = host->cap_count(host->ctx);
    char pbuf[64];
    for (int32_t id = 1; id <= count; id++) {
        uint16_t iface = 0, ver = 0;
        if (host->cap_info(host->ctx, id, &iface, &ver) != CELLARIS_ABI_OK) continue;
        if (iface != CELLARIS_IFACE_UFSI || ver != 1u) continue;
        int32_t plen = host->cap_port(host->ctx, id, pbuf, (int32_t)sizeof(pbuf));
        if (plen < 0) continue;
        if (str_eq(pbuf, (size_t)plen, port, port_len)) return id;
    }
    return -1;
}

static void *cmemfs_create(const CellarisHostApi *host) {
    int32_t backing = find_ufsi_port(host, "default", 7);
    if (backing < 0) {
        static const char err_msg[] = "c-memfs: missing required UFSI port 'default'";
        host->log(host->ctx, err_msg, sizeof(err_msg) - 1);
        return NULL;
    }

    CMemFsInstance *inst = (CMemFsInstance *)host->alloc(
        host->ctx, sizeof(CMemFsInstance), _Alignof(CMemFsInstance)
    );
    if (!inst) return NULL;

    inst->host = *host;
    inst->backing_cap = backing;
    inst->req_count = 0;

    static const char ok_msg[] = "c-memfs (native C99) ready on port 'output'";
    inst->host.log(inst->host.ctx, ok_msg, sizeof(ok_msg) - 1);
    return inst;
}

static void cmemfs_destroy(void *raw) {
    CMemFsInstance *inst = (CMemFsInstance *)raw;
    if (!inst) return;
    CellarisHostApi h = inst->host;
    h.free(h.ctx, inst, sizeof(CMemFsInstance), _Alignof(CMemFsInstance));
}

static CellarisReply cmemfs_handle_request(
    void *raw,
    const CellarisReqContext *req,
    uint8_t *out_buf,
    uint32_t out_cap
) {
    CMemFsInstance *inst = (CMemFsInstance *)raw;
    CellarisReply rep = { .status = CELLARIS_ERR_INTERNAL, .out_len = 0 };
    if (!inst) return rep;

    inst->req_count++;

    /* Strictly enforce read-only UFSI semantics */
    switch (req->opcode) {
        case UFSI_OP_WRITE:
        case UFSI_OP_REMOVE:
        case UFSI_OP_RENAME:
            rep.status = (int32_t)CELLARIS_ERR_PERMISSION_DENIED;
            return rep;

        case UFSI_OP_OPEN: {
            /* UFSI OPEN payload layout: mode u8 | flags u8 | path_len u16 | path */
            if (req->payload_len < 4u) {
                rep.status = (int32_t)CELLARIS_ERR_MALFORMED;
                return rep;
            }
            uint8_t mode  = req->payload[0];
            uint8_t flags = req->payload[1];
            if (mode != UFSI_MODE_READ || flags != 0u) {
                rep.status = (int32_t)CELLARIS_ERR_PERMISSION_DENIED;
                return rep;
            }
            if ((req->rights & (CELLARIS_RIGHT_READ | CELLARIS_RIGHT_ADMIN)) == 0u) {
                rep.status = (int32_t)CELLARIS_ERR_PERMISSION_DENIED;
                return rep;
            }
            break;
        }

        case UFSI_OP_READ:
            if ((req->rights & (CELLARIS_RIGHT_READ | CELLARIS_RIGHT_ADMIN)) == 0u) {
                rep.status = (int32_t)CELLARIS_ERR_PERMISSION_DENIED;
                return rep;
            }
            break;

        case UFSI_OP_STAT:
            if ((req->rights & (CELLARIS_RIGHT_READ | CELLARIS_RIGHT_LIST | CELLARIS_RIGHT_ADMIN)) == 0u) {
                rep.status = (int32_t)CELLARIS_ERR_PERMISSION_DENIED;
                return rep;
            }
            break;

        case UFSI_OP_LIST:
            if ((req->rights & (CELLARIS_RIGHT_LIST | CELLARIS_RIGHT_ADMIN)) == 0u) {
                rep.status = (int32_t)CELLARIS_ERR_PERMISSION_DENIED;
                return rep;
            }
            break;

        case UFSI_OP_CLOSE:
            break;

        default:
            rep.status = (int32_t)CELLARIS_ERR_UNKNOWN_OP;
            return rep;
    }

    /* Forward request zero-copy to backing UFSI capability via CellarisHostApi */
    uint64_t op_id = 0;
    int32_t rc = inst->host.submit(
        inst->host.ctx,
        inst->backing_cap,
        req->opcode,
        req->payload,
        req->payload_len,
        &op_id
    );
    if (rc != CELLARIS_ABI_OK) {
        rep.status = (int32_t)CELLARIS_ERR_UNAVAILABLE;
        return rep;
    }

    uint32_t kind = 0, val = 0;
    rc = inst->host.try_wait(inst->host.ctx, inst->backing_cap, op_id, out_buf, out_cap, &kind, &val);
    if (rc != CELLARIS_ABI_OK) {
        inst->host.abandon(inst->host.ctx, inst->backing_cap, op_id);
        rep.status = (int32_t)CELLARIS_ERR_UNAVAILABLE;
        return rep;
    }

    if (kind == CELLARIS_OUTCOME_COMPLETED) {
        rep.status = CELLARIS_REPLY_OK;
        rep.out_len = val;
        return rep;
    }
    if (kind == CELLARIS_OUTCOME_FAILED) {
        rep.status = (int32_t)val;
        return rep;
    }
    rep.status = (int32_t)CELLARIS_ERR_INTERNAL;
    return rep;
}

static const CellarisModuleDesc g_desc = {
    .abi_version      = CELLARIS_KMOD_ABI_VERSION,
    ._reserved        = 0,
    .manifest_toml    = g_manifest_toml,
    .manifest_len     = sizeof(g_manifest_toml) - 1,
    .create           = cmemfs_create,
    .destroy          = cmemfs_destroy,
    .on_session_open  = NULL,
    .on_session_close = NULL,
    .handle_request   = cmemfs_handle_request,
    .step             = NULL,
};

#ifndef CELLARIS_KMOD_STATIC_ONLY
CELLARIS_EXPORT const CellarisModuleDesc *cellaris_module_v1(void) {
    return &g_desc;
}
#endif

/* Static-link entry symbol used when linked into the kernel as `kmod://c-memfs` */
CELLARIS_EXPORT const CellarisModuleDesc *cellaris_static_c_memfs_v1(void) {
    return &g_desc;
}
