#include "backend.h"
#include "pf.h"

#include <cstring>
#include <string>

extern "C" {
struct pf_ctx;
pf_ctx * pf_raw_load(const char *, const char *, int);
int pf_raw_classify(pf_ctx *, const char *, size_t, float, pf_entity **, size_t *);
const char * pf_raw_device_vendor(const pf_ctx *);
const char * pf_raw_device_id(const pf_ctx *);
const char * pf_raw_last_error(const pf_ctx *);
void pf_raw_clear_error(pf_ctx *);
int pf_backend_set_dir(const char * path) {
    return path && pf::set_native_lib_dir(path) ? 1 : 0;
}
pf_ctx * pf_load(const char * path, const char * device, int threads) {
    return pf_raw_load(path, device, threads);
}
int pf_classify(pf_ctx * ctx, const char * text, size_t len, float, pf_entity ** out, size_t * n) {
    return pf_raw_classify(ctx, text, len, -1.0f, out, n);
}
const char * pf_entity_label(const pf_entity * entity) {
    return entity ? entity->label : nullptr;
}
const char * pf_last_error(const pf_ctx * ctx) {
    thread_local std::string message;
    const char * raw = pf_raw_last_error(ctx);
    if (!raw) return nullptr;
    message.assign(raw);
    pf_raw_clear_error(const_cast<pf_ctx *>(ctx));
    return message.c_str();
}
const char * pf_device_vendor(const pf_ctx * ctx) {
    return pf_raw_device_vendor(ctx);
}
const char * pf_device_id(const pf_ctx * ctx) {
    return pf_raw_device_id(ctx);
}
}
