#ifndef LSPRIVILEGE_CVE2026_99235_TARGET_HPP
#define LSPRIVILEGE_CVE2026_99235_TARGET_HPP

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace lsprivilege::session::backend::cve99235 {
    struct Target final {
        const char *name;
        const char *release;
        uint64_t worker_link;
        uint64_t selinux_link;
        uint64_t raw_event_synth;
        uint64_t clock_zero;
        uint64_t global_trace;
        uint64_t init_task;
        uint64_t kaslr_idx;
        uint64_t uhid_waitq_self;
        uint64_t uhid_serial_read_base_off;
        uint64_t uhid_input_buf_data_off;
        uint64_t ts_off_tasks;
        uint64_t ts_off_pid;
        uint64_t ts_off_real_cred;
        uint64_t ts_off_cred;
        uint64_t ts_off_comm;
        uint64_t l_te_reg;
        uint64_t l_global;
        uint64_t l_named;
        uint64_t l_dyn_event_list;
        uint64_t l_thcmd;
        uint64_t l_init_task;
        uint64_t l_init_cred;
        uint64_t l_selinux;
        uint64_t l_oktf;
        uint64_t t_cred;
        uint64_t t_real_cred;
        uint64_t t_tasks;
        uint64_t t_pid;
        uint64_t cred_off;
        uint64_t capfull;
        const uint8_t *guard_ko;
        size_t guard_ko_size;
    };

    [[nodiscard]] const Target *find_target(std::string_view release);
} // namespace lsprivilege::session::backend::cve99235

#endif
