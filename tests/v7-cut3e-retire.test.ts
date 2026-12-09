/**
 * Cut 3e: Retirement of legacy non-http_chain VMs from replay-verifier.ts.
 *
 * Verifies bare `browser_chain` fails closed (`retired_legacy_spec_kind`) with zero browser execution.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { RETIRED_LEGACY_SPEC_REASON, verifyReplaySpec } from '../src/server/verify/replay/replay-verifier.ts'
import { LinuxWorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const origin = 'http://127.0.0.1:4392'

function baseSpec(overrides: Record<string, unknown>) {
  return {
    version: 1 as const,
    origin,
    title: 'Cut 3e typed runner test',
    category: 'security-check',
    cwe: 'CWE-284',
    severity: 'high' as const,
    severityRationale: 'Cut 3e verification fixture.',
    impact: 'Verifies typed runner parity after VM retirement.',
    remediation: 'Apply defense in depth.',
    recheckInstructions: 'Replay through typed runner.',
    assertionsJq: '{ controlPassed: true, confirmed: true, observed: "ok", expected: "ok" }',
    ...overrides,
  }
}

test('Cut 3e: bare browser_chain is retired with zero browser execution', async () => {
  let browserCalls = 0
  const broker = new RequestBroker({ transport: async () => ({ status: 200, headers: {}, body: 'ok' }) })
  const fakeBrowser = {
    async runBrowserSession(steps: Array<{ role: string; canaryToken?: string }>) {
      browserCalls += 1
      const isProbe = steps.some(s => s.role === 'probe')
      return [{
        origin,
        finalUrl: `${origin}/vuln`,
        title: 'ok',
        status: 200,
        domSnippet: '',
        links: [],
        forms: [],
        xhrRequests: [],
        blockedOrigins: [],
        consoleMessages: [],
        postMessageListeners: { count: 0, hasOnMessage: false, handlers: [], observedEvents: 0, canaryHandledWithoutOriginCheck: false },
        cookieNames: [],
        localStorageKeys: [],
        sessionStorageKeys: [],
        // The probe executes the canary (verifier-owned window flag); a sink write alone is not execution.
        canaryCheck: isProbe
          ? { token: steps[0]?.canaryToken ?? null, triggered: true, detail: 'DOM execution canary flag observed on window.' }
          : { token: steps[0]?.canaryToken ?? null, triggered: false, detail: null },
        domSinkTraces: isProbe ? [{ sink: 'innerHTML', preview: String(steps[0]?.canaryToken ?? ''), containsCanary: true, atMs: 1 }] : [],
        exchangeIds: [],
      }]
    },
  }
  const steps = [
    { id: 'c1', role: 'control' as const, description: 'safe', origin, pathAndQuery: '/safe', action: 'navigate' as const },
    { id: 'p1', role: 'probe' as const, description: 'vuln', origin, pathAndQuery: '/vuln?q={{canary_token}}', action: 'dom_xss_sink_hook' as const },
  ]
  const backend = new LinuxWorkerBackend()
  const grant = makeLabGrant(origin, { tier: 3, isStateChangeApproved: () => true })

  // 1. Bare browser_chain fails closed without touching browser
  const bare = await verifyReplaySpec({
    spec: baseSpec({ kind: 'browser_chain', steps }),
    broker,
    browser: fakeBrowser as never,
    backend,
    grant,
    signal: AbortSignal.timeout(5_000),
  })
  assert.equal(bare.verdict, 'dismissed')
  assert.equal(bare.outcome.reason, RETIRED_LEGACY_SPEC_REASON)
  assert.equal(browserCalls, 0)
})
