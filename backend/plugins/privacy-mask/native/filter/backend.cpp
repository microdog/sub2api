#include "backend.h"

#include <ggml-backend.h>
#include <ggml-cpu.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>

namespace pf {
namespace {
unsigned default_cpu_threads() {
    unsigned logical = std::max(1u, std::thread::hardware_concurrency());
    std::ifstream smt("/sys/devices/system/cpu/smt/active");
    int on = 0;
    if (smt >> on && on == 1) return std::max(1u, logical / 2);
    return logical;
}
std::string lower(std::string s) {
    for (char & c : s) c = (char) std::tolower((unsigned char) c);
    return s;
}
bool pci_identity(ggml_backend_dev_t dev, unsigned & vendor, unsigned & device) {
    ggml_backend_dev_props props{};
    ggml_backend_dev_get_props(dev, &props);
    if (!props.device_id) return false;
    const std::string base = std::string("/sys/bus/pci/devices/") + props.device_id + "/";
    std::ifstream vendor_in(base + "vendor"), device_in(base + "device");
    std::string vendor_value, device_value;
    if (!(vendor_in >> vendor_value) || !(device_in >> device_value) ||
        vendor_value.size() != 6 || device_value.size() != 6 ||
        vendor_value[0] != '0' || vendor_value[1] != 'x' ||
        device_value[0] != '0' || device_value[1] != 'x') return false;
    try {
        vendor = (unsigned) std::stoul(vendor_value, nullptr, 16);
        device = (unsigned) std::stoul(device_value, nullptr, 16);
        return true;
    } catch (...) { return false; }
}
bool matches_vendor(ggml_backend_dev_t dev, const std::string & want) {
    unsigned vendor = 0, device = 0;
    if (!pci_identity(dev, vendor, device) || device == 0) return false;
    return (want == "intel" && vendor == 0x8086) || (want == "nvidia" && vendor == 0x10de);
}
std::mutex backend_init_mutex;
std::string native_lib_dir;
bool backends_loaded = false;
bool load_backends_once() {
    std::lock_guard<std::mutex> lock(backend_init_mutex);
    if (native_lib_dir.empty()) return false;
    if (!backends_loaded) {
        ggml_backend_load_all_from_path(native_lib_dir.c_str());
        backends_loaded = true;
    }
    return true;
}
void set_cpu_threads(ggml_backend_t be, int n_threads) {
    ggml_backend_reg_t reg = ggml_backend_dev_backend_reg(ggml_backend_get_device(be));
    auto set_fn = (ggml_backend_set_n_threads_t)
        ggml_backend_reg_get_proc_address(reg, "ggml_backend_set_n_threads");
    if (set_fn) set_fn(be, n_threads);
}
} // namespace

bool set_native_lib_dir(const std::string & dir) {
    std::lock_guard<std::mutex> lock(backend_init_mutex);
    if (native_lib_dir.empty()) native_lib_dir = dir;
    return native_lib_dir == dir;
}

bool engine_backend::init(const std::string & device_req, int n_threads) {
    release(); error.clear();
    if (!load_backends_once()) { error = "trusted native backend path was not configured"; return false; }
    if (device_req == "cpu") {
        be = ggml_backend_init_by_type(GGML_BACKEND_DEVICE_TYPE_CPU, nullptr);
        if (!be) { error = "CPU backend init failed"; return false; }
        vendor.clear();
        if (n_threads <= 0) n_threads = (int) default_cpu_threads();
        set_cpu_threads(be, n_threads);
    } else if (device_req == "nvidia" || device_req == "intel") {
        ggml_backend_dev_t chosen = nullptr;
        for (size_t i = 0; i < ggml_backend_dev_count(); ++i) {
            ggml_backend_dev_t d = ggml_backend_dev_get(i);
            const char * reg = ggml_backend_reg_name(ggml_backend_dev_backend_reg(d));
            if (!reg || lower(reg) != "vulkan") continue;
            const auto type = ggml_backend_dev_type(d);
            if (device_req == "intel" && type != GGML_BACKEND_DEVICE_TYPE_IGPU) continue;
            if (device_req == "nvidia" && type != GGML_BACKEND_DEVICE_TYPE_GPU) continue;
            if (matches_vendor(d, device_req)) { chosen = d; break; }
        }
        if (!chosen) { error = "requested " + device_req + " Vulkan GPU not found"; return false; }
        be = ggml_backend_dev_init(chosen, nullptr);
        if (!be) { error = "requested " + device_req + " Vulkan GPU initialization failed"; return false; }
        unsigned vendor_id = 0, device_id_value = 0;
        if (!pci_identity(chosen, vendor_id, device_id_value) || !matches_vendor(chosen, device_req)) {
            ggml_backend_free(be); be = nullptr;
            error = "requested Vulkan GPU identity could not be verified"; return false;
        }
        vendor = device_req;
        device_id = std::to_string(device_id_value);
    } else { error = "unknown device (want cpu, nvidia, or intel)"; return false; }
    galloc = ggml_gallocr_new(ggml_backend_get_default_buffer_type(be));
    if (!galloc) { error = "gallocr init failed"; release(); return false; }
    return true;
}
void engine_backend::release() {
    if (galloc) { ggml_gallocr_free(galloc); galloc = nullptr; }
    if (be) { ggml_backend_free(be); be = nullptr; }
    vendor.clear();
    device_id.clear();
}
bool engine_backend::is_cpu() const {
    return be && ggml_backend_dev_type(ggml_backend_get_device(be)) == GGML_BACKEND_DEVICE_TYPE_CPU;
}

} // namespace pf
