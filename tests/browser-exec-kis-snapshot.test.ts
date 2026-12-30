/**
 * `browser_exec` Kernel-Input Snapshot (P2-2B-3: the causal capsule; the legacy `browserExec` capsule is retired): the
 * armed causal request a stored-XSS round settles (`legacyBrowserPinRequest`: the host producer's request over a
 * labelled synthetic sealed ledger) is captured, sanitized, persisted as JSON and replayed offline through the
 * unchanged kernel (`evaluateSnapshot`: confirmed TP + clean-twin negative control).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  causalKisVerdictOf,
  causalLeafReasonOf,
} from '../src/server/verify/replay/kis-causal-capsule.ts'
import {
  captureCausalProofSnapshot,
  kernelFamilyOf,
  sanitizeKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { legacyBrowserPinRequest } from './helpers/browser-exec-legacy-pin.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'

const ORIGIN = 'https://qa-host.invalid:8443'
const NONCE = 'Q7mZ2xK9pL4vR8nT1wY6bH3cF5jD0sGa'
const URL_SECRET = 'wire-access-value-7d1e'
const VIEWER = 'viewer-operator@qa-host.invalid'
const WRITER = 'writer-operator@qa-host.invalid'
const VIEWER_CREDENTIAL = 'credential:viewer-wire-credential'
const WRITER_CREDENTIAL = 'credential:writer-wire-credential'
const WRITE_EXCHANGE = 'recorded-write-exchange'
const T0 = 1_765_000_000_000

function navigation(id: string, startedAtMs: number, fires: boolean) {
  return {
    navigationId: id,
    browserContextId: VIEWER_CREDENTIAL,
    persona: VIEWER,
    origin: ORIGIN,
    pathTemplate: '/boards/:id',
    startedAtMs,
    endedAtMs: startedAtMs + 100,
    bindingInstalled: true,
    bindingInvoked: fires,
    carriesNonce: false,
    committedUrls: [`${ORIGIN}/boards/873102921?access_token=${URL_SECRET}`],
    witnesses: fires
      ? [
          {
            nonce: NONCE,
            origin: ORIGIN,
            context: 'isolated_binding',
            bindingInvoked: true,
            navigationId: id,
            observedAtMs: startedAtMs + 50,
          },
        ]
      : [],
    executingContexts: fires
      ? {
          tuples: [
            {
              frameUrl: `${ORIGIN}/boards/873102921?access_token=${URL_SECRET}`,
              runtimeOrigin: ORIGIN,
            },
          ],
          omitted: 0,
        }
      : null,
    documentLoad: { finalUrl: `${ORIGIN}/boards/873102921`, status: 200 },
  }
}

/** Host-shaped stored-XSS kernel input; `twinFires` = the clean-twin negative control (page script calls the sink). */
function storedXssInput(twinFires = false, runId = 'qa-run') {
  return {
    vulnClass: 'xss_stored',
    runId,
    targetOrigin: ORIGIN,
    sinkNonce: { runId, nonce: NONCE, mintedByHost: true },
    // The viewer's clean twin renders before the planting write, the probe after it (causal stored-view order).
    probe: navigation('session-1:nav:2', T0 + 300, true),
    cleanTwin: navigation('session-1:nav:1', T0, twinFires),
    write: {
      exchangeId: WRITE_EXCHANGE,
      browserContextId: WRITER_CREDENTIAL,
      persona: WRITER,
      completedAtMs: T0 + 200,
      writerPrivilege: 'low',
    },
    reflectedInMarkup: false,
  }
}

const kernel = createKernel()

/** The armed causal request of a host-shaped stored-XSS round. */
function armed(twinFires = false): CausalProofRequest {
  const arming = legacyBrowserPinRequest(storedXssInput(twinFires))
  assert.equal(arming.kind, 'armed', JSON.stringify(arming))
  if (arming.kind !== 'armed') throw new Error('unarmed')
  return arming.request
}

/** Evaluate, capture, sanitize and persist one round: the JSON `kovo.sqlite` retains plus the live verdict. */
function persist(request: CausalProofRequest) {
  const facade = kernel.evaluateCausalProof(request)
  const capsule = sanitizeKernelInputSnapshot(
    captureCausalProofSnapshot(request, facade, { opId: 'op-browser-exec' }),
  )
  return { facade, json: JSON.stringify(capsule) }
}

test('browser_exec capture persists a secret-free causal capsule that replays to the same verdict', () => {
  const { facade, json } = persist(armed())
  assert.ok(facade.ok, JSON.stringify(facade))
  assert.equal(facade.family, 'browser_exec')
  // The credential-bearing query of the committed URL and of the executing frame URL is redacted from the persisted sink custody.
  assert.ok(!json.includes(URL_SECRET), 'persisted capsule leaks a credential-bearing value')
  // The host-minted sink nonce is kernel evidence: shielded from redaction, kept verbatim.
  assert.ok(json.includes(NONCE))
  const parsed = parseKernelInputSnapshot(json)
  assert.ok(parsed?.causal, 'browser_exec capsule must round-trip its causal request')
  assert.equal(parsed.causal.family, 'browser_exec')
  assert.ok(!('browserExec' in parsed), 'no legacy browserExec capsule rides the causal capsule')
  const replay = evaluateSnapshot(parsed)
  assert.ok(replay)
  assert.deepEqual(
    { confirmed: replay.confirmed, reasonCode: replay.reasonCode, reason: replay.reason },
    causalKisVerdictOf(facade),
  )
})

test('clean-twin negative control replays as the same rejection', () => {
  const { facade, json } = persist(armed(true))
  assert.equal(facade.ok, false)
  const parsed = parseKernelInputSnapshot(json)!
  assert.ok(parsed.failedStage, 'the kernel leaf reason is kept')
  assert.equal(parsed.failedStage, causalLeafReasonOf(facade))
  const replay = evaluateSnapshot(parsed)
  assert.equal(replay?.confirmed, false)
  assert.deepEqual(
    { confirmed: replay?.confirmed, reasonCode: replay?.reasonCode, reason: replay?.reason },
    causalKisVerdictOf(facade),
  )
})

test('a retired legacy browserExec capsule is refused, never guessed', () => {
  const { json } = persist(armed())
  const capsule = JSON.parse(json) as Record<string, unknown>
  const legacy = { ...capsule, oracle: 'browser_exec', browserExec: storedXssInput() }
  assert.equal(parseKernelInputSnapshot(JSON.stringify(legacy)), null)
})

test('kernelFamilyOf routes no legacy xss oracle name (browser_exec settles on the causal capsule)', () => {
  const retired: Array<KernelInputSnapshotV1['oracle']> = ['xss_stored', 'xss_reflected', 'xss_dom']
  for (const oracle of retired) assert.equal(kernelFamilyOf(oracle), null)
  assert.equal(kernelFamilyOf('timing_dose'), null)
})
