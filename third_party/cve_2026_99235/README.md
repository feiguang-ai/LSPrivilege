# CVE-2026-99235 backend assets

Target profiles and kernel-module source for the exact-profile
`cve_2026_99235` LSPrivilege backend (tracefs histogram field-var UAF ->
guard-backed 8-byte write -> fake credentials -> guard cleanup -> KernelSU
late-load).

## Status

The exploit logic is implemented in native C++/C under
`userspace/core/session/backend/cve_2026_99235/` and linked into
`liblsprivilege.so`. No independent exploit helper binary is built or shipped.

Remaining non-architectural gap: the native implementation is derived from the
MPL-2.0 projects listed in `NOTICE`, not a clean-room rewrite yet.

## Layout

| Path | Purpose |
| --- | --- |
| `profiles/*.profile` | Exact target authority. Each file carries the target `release` (`uname -r`), Wacom KASLR anchors, kernel symbol addresses and task/cred constants. `build.py` discovers every profile automatically. |
| `tools/guard-cleanup/{guard_cleanup.c,guard_cleanup.S}` | Source for the one-shot guard tracepoint cleanup kernel module, built with the profile release as `vermagic`. |
| `tools/w61821t/W61821T_plant.c` | Standalone reference copy of the CVE-2026-98499 Wacom serial OOB-read oracle. The in-process native copy lives in `userspace/core/session/backend/cve_2026_99235/cve_98499_oracle.c`. |
| `driver/` | Historical Rust driver retained as a reference/spec for comparison only; it is not built, staged or shipped in the APK. |

No prebuilt binaries or generated kernel modules are committed. `build.py`
compiles everything used by the app from source.

## Build integration

`python3 build.py userspace` and `python3 build.py apk` invoke
`generate_cve99235_native_targets()` before compiling the native core:

1. Validate every `profiles/*.profile` field.
2. Compile `guard_cleanup.ko` from source for each profile release.
3. Generate `build/generated/cve_99235_targets.generated.hpp`, embedding all
   target values and the source-built guard module bytes.
4. Compile the native C++ exploit, target table and in-process Wacom oracle into
   `liblsprivilege.so`.

Adding a verified target means adding one `profiles/<name>.profile` (plus its
App strategy/profile entry); no C++ source edit is required. The backend
selects the target from the PRIV1 profile release and verifies it against the
running `uname`.

## Runtime contract

- Entry requires shell uid 2000 (Shizuku or adb CLI); the tracefs trigger and
  synthetic-event files and `/dev/uhid` must be writable.
- Full read-back verification before firing is unconditional.
- Exit `0` maps to `StageResult::Done`; preflight/leak/read and manager errors
  map to `CleanSkip`; other failures map to `Failed` and the app's dirty-boot
  lock requires a reboot before another try.
- Success clears kprobe events/triggers, guard synthetic events, the guard
  cleanup module and tracefs triggers; KernelSU late-load restores SELinux
  Enforcing. Only one attempt per boot is supported; post-UAF failures require a
  reboot.
- Only memory is modified. No partition writes, bootloader changes or OTA
  operations are performed.
- A KernelSU-compatible `libksud.so` manager is required; APatch `libapd` is
  rejected with a clean skip.

## Provenance and licensing

See `NOTICE` and `LICENSE` (MPL-2.0). The native implementation and oracle
derive from Yunnijian/CVE-2026-99235 and Aoki-Shinshi/CVE-2026-99235; the guard
cleanup module and Wacom oracle derive from the same reference work. The
persistent kprobe read technique is adapted from
wmdhs12138/CVE-2026-99235-vivo-5.15.197. Nothing in this directory should be
submitted upstream as a clean-room implementation without resolving that
provenance first.
