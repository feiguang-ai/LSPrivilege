#ifndef LSPRIVILEGE_CVE2026_99235_CVE98499_ORACLE_H
#define LSPRIVILEGE_CVE2026_99235_CVE98499_ORACLE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* In-process CVE-2026-98499 Wacom serial OOB-read KASLR oracle.
 * Returns 0 on success and writes the KASLR slide to *slide_out. */
int cve99235_oracle_leak(uint64_t kaslr_idx, uint64_t worker_link, uint64_t *slide_out);

#ifdef __cplusplus
}
#endif

#endif
