package org.lsposed.lsprivilege.data.profile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.lsposed.lsprivilege.data.component.BackendKind
import org.lsposed.lsprivilege.data.component.FrontendKind
import org.lsposed.lsprivilege.data.valueMapOf

class Cve2026_99235ProfileCoreTest {
    private fun validProfile(): Map<String, Any?> = valueMapOf(
        "schema_version" to 2,
        "id" to "cve-2026-99235-g805aa6",
        "title" to "CVE-2026-99235 (Xiaomi 18 / 18 Pro, g805aa6)",
        "pipeline" to valueMapOf(
            "frontend" to FrontendKind.RootChild.token,
            "backend" to BackendKind.Cve2026_99235.token,
        ),
        "match" to valueMapOf(
            "uname_exact" to "6.18.21-android17-5-g805aa6adea19-abogki576585092-4k",
        ),
        "strategy" to valueMapOf(
            "tier" to "exact_verified",
            "priority" to 150L,
            "auto_probe" to true,
            "stop_chain_on_dirty" to true,
            "recommend_shizuku" to true,
        ),
        "execution" to valueMapOf(
            "handoff" to valueMapOf(
                "module_poll_attempts" to 20L,
            ),
        ),
    )

    @Test
    fun `Cve2026_99235Spec metadata mirrors the native catalog`() {
        val spec = BackendRegistry.specFor(BackendKind.Cve2026_99235)
        assertSame(Cve2026_99235Spec, spec)
        assertEquals(BackendKind.Cve2026_99235, spec.kind)
        assertEquals(FrontendKind.RootChild, spec.defaultFrontend)
        assertEquals(setOf(FrontendKind.RootChild), spec.allowedFrontends)
        assertTrue(spec.allowedRoutes.isEmpty())
        assertEquals(
            BackendCapabilities(
                needsCpuPair = false,
                supportsFallbackRoute = false,
                supportsOfflineImageExtract = false,
                supportsLegacyV1Import = false,
                supportsAutoProbe = true,
            ),
            spec.capabilities,
        )
        assertEquals(listOf("preflight", "exploit", "handoff"), spec.runSteps)
        assertEquals(BackendRegistry.CommonV2TopLevelKeys, spec.allowedTopLevelKeys)
        assertEquals(BackendRegistry.CommonHandoffExecutionPaths, spec.generalExecutionPaths)
    }

    @Test
    fun `Cve2026_99235Spec accepts exact-verified strategy profiles`() {
        val profile = validProfile()
        assertEquals(emptyList<ConfigError>(), Cve2026_99235Spec.validate(profile, null, null))
        assertEquals(emptyList<ConfigError>(), ProfileResolver.validateMerged(profile, null, null))
    }

    @Test
    fun `Cve2026_99235Spec rejects wrong frontend route fallback and unknown keys`() {
        val wrongFrontend = validProfile().toMutableMap().apply {
            this["pipeline"] = valueMapOf(
                "frontend" to FrontendKind.UmhForward.token,
                "backend" to BackendKind.Cve2026_99235.token,
            )
        }
        assertTrue(
            Cve2026_99235Spec.validate(wrongFrontend, null, null)
                .any { it.fieldPath == "pipeline.frontend" },
        )

        val withRoute = validProfile().toMutableMap().apply { this["route"] = "tcp_zerocopy" }
        assertTrue(
            Cve2026_99235Spec.validate(withRoute, "tcp_zerocopy", null)
                .any { it.fieldPath == "route" },
        )

        val withFallback = validProfile().toMutableMap().apply {
            this["fallback"] = valueMapOf("to" to "tcp_zerocopy")
        }
        assertTrue(
            Cve2026_99235Spec.validate(withFallback, null, null)
                .any { it.fieldPath == "fallback.to" },
        )

        val unknown = validProfile().toMutableMap().apply { this["unexpected"] = 1L }
        assertTrue(
            Cve2026_99235Spec.validate(unknown, null, null)
                .any { it.fieldPath == "unexpected" },
        )
        assertFalse(
            Cve2026_99235Spec.validate(validProfile(), null, null).isNotEmpty(),
        )
    }
}
