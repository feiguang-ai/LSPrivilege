#ifndef LSPRIVILEGE_CVE2026_99235_BACKEND_HPP
#define LSPRIVILEGE_CVE2026_99235_BACKEND_HPP

#include <concepts>

#include "profile/model.h"
#include "route/backend_contract.hpp"
#include "route/component_catalog.hpp"
#include "route/route_policy.hpp"
#include "session/exploit_session.hpp"
#include "session/stage_types.hpp"

namespace lsprivilege::session::backend {
    /* CVE-2026-99235 backend: tracefs histogram UAF -> guard-backed write ->
     * fake cred -> guard cleanup -> KernelSU late-load. build.py compiles the
     * helper from source for each exact profile release and stages it as
     * libcve99235-<release>.so next to liblsprivilege.so; this backend runs it
     * only from the shell domain (uid 2000, via Shizuku/CLI), verifies the
     * profile release, owns the step status and maps the driver's exit
     * contract onto LSPrivilege's clean codes. It needs no PI middleware and
     * returns Done on success, so the frontend handoff is never entered;
     * NoMiddlewarePolicy is the only valid middleware tag. */
    struct Cve2026_99235Policy final {
        static constexpr runtime::BackendKind kind = runtime::BackendKind::Cve2026_99235;

        template <class Middleware>
            requires route::NoMiddleware<Middleware>
        [[nodiscard]] static StageResult run(ExploitSession &session,
                                             const profile::kernel_offsets &decoded,
                                             const char *debug_dir, bool force_attack,
                                             VictimChain &chain);
    };

    static_assert(Cve2026_99235Policy::kind == runtime::backend::Cve2026_99235::kind);
    static_assert(runtime::backend_available(Cve2026_99235Policy::kind));
    static_assert(runtime::BackendIdentity<Cve2026_99235Policy>);
    static_assert(runtime::BackendExecution<Cve2026_99235Policy, route::NoMiddlewarePolicy>);
    static_assert(!runtime::BackendExecution<Cve2026_99235Policy, route::SelectPolicy>);
    static_assert(!runtime::BackendExecution<Cve2026_99235Policy, route::TcpPolicy>);
    static_assert(!runtime::BackendExecution<Cve2026_99235Policy, route::MulticastPolicy>);
} // namespace lsprivilege::session::backend

#endif
