/**
 * `browser_exec` Kernel-Input Snapshot family: live capture through the run's KIS tap and deterministic offline replay
 * (`evaluateSnapshot`: confirmed TP + clean-twin negative control).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  evaluateBrowserExec,
  type BrowserExecInput,
  type BrowserNavigation,
} from '../src/server/kernel/oracles/browser-exec.ts'
import { liveKernelKisTaps } from '../src/server/verify/adjudicator/v11-claim-adjudicator.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  captureBrowserExecSnapshot,
  kernelFamilyOf,
  type KernelInputSnapshotV1,
  type KisStoreLike,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { liveKisSink } from '../src/server/verify/replay/live-kis-sink.ts'

const ORIGIN = 'https://qa-host.invalid:8443'
const NONCE = 'Q7mZ2xK9pL4vR8nT1wY6bH3cF5jD0sGa'
const URL_SECRET = 'wire-access-value-7d1e'
const VIEWER = 'viewer-operator@qa-host.invalid'
const WRITER = 'writer-operator@qa-host.invalid'
const VIEWER_CREDENTIAL = 'credential:viewer-wire-credential'
const WRITER_CREDENTIAL = 'credential:writer-wire-credential'
const WRITE_EXCHANGE = 'recorded-write-exchange'
const T0 = 1_765_000_000_000

function navigation(id: string, startedAtMs: number, fires: boolean): BrowserNavigation {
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
function storedXssInput(twinFires = false, runId = 'qa-run'): BrowserExecInput {
  return {
    vulnClass: 'xss_stored',
    runId,
    targetOrigin: ORIGIN,
    sinkNonce: { runId, nonce: NONCE, mintedByHost: true },
    probe: navigation('session-1:nav:1', T0 + 100, true),
    cleanTwin: navigation('session-1:nav:2', T0 + 300, twinFires),
    write: {
      exchangeId: WRITE_EXCHANGE,
      browserContextId: WRITER_CREDENTIAL,
      persona: WRITER,
      completedAtMs: T0 + 50,
      writerPrivilege: 'low',
    },
    reflectedInMarkup: false,
  }
}

/** One in-memory KIS store row per persisted capsule (the store allocates `attemptIndex`). */
function memoryKisStore() {
  const rows: Array<{ oracle: string; outcome: string; snapshotJson: string }> = []
  const events: string[] = []
  const store: KisStoreLike & { event(runId: string, kind: string): void } = {
    insertKernelInputSnapshot: row => {
      rows.push({ oracle: row.oracle, outcome: row.outcome, snapshotJson: row.snapshotJson })
      return {
        ...row,
        id: `kis-${rows.length}`,
        attemptIndex: rows.length,
        createdAt: new Date(0).toISOString(),
      }
    },
    event: (_runId, kind) => void events.push(kind),
  }
  return { store, rows, events }
}

/** The live wiring: kernel input -> run KIS tap -> sanitized persisted capsule (what `kovo.sqlite` retains). */
function persistThroughLiveTap(input: BrowserExecInput) {
  const kis = memoryKisStore()
  const personas = new Map([[VIEWER, {} as ResolvedPersona]])
  const taps = liveKernelKisTaps(() => liveKisSink(kis.store, 'qa-run'), personas)
  const verdict = evaluateBrowserExec(input)
  taps.onNonAuthzEvaluated({ family: 'browser_exec', input }, verdict)
  assert.equal(kis.rows.length, 1)
  assert.deepEqual(kis.events, ['v11.kis.telemetry_counter'])
  return { verdict, row: kis.rows[0]! }
}

test('browser_exec capture persists a secret-free capsule that replays to the same verdict', () => {
  const { verdict, row } = persistThroughLiveTap(storedXssInput())
  assert.equal(verdict.confirmed, true, verdict.reason)
  assert.equal(row.oracle, 'browser_exec')
  assert.equal(row.outcome, 'confirmed')
  for (const secret of [URL_SECRET, VIEWER_CREDENTIAL, WRITER_CREDENTIAL]) {
    assert.ok(
      !row.snapshotJson.includes(secret),
      'persisted capsule leaks a credential-bearing value',
    )
  }
  // The host-minted sink nonce is kernel evidence: shielded from redaction, kept verbatim.
  assert.ok(row.snapshotJson.includes(NONCE))
  const parsed = parseKernelInputSnapshot(row.snapshotJson)
  assert.ok(parsed?.browserExec, 'browser_exec capsule must round-trip its kernel input')
  assert.equal(kernelFamilyOf(parsed.oracle), 'browser_exec')
  assert.equal(parsed.claims.probe, 'session-1:nav:1')
  assert.equal(parsed.claims.anchor, WRITE_EXCHANGE)
  assert.notEqual(
    parsed.browserExec.write?.browserContextId,
    parsed.browserExec.probe.browserContextId,
  )
  assert.deepEqual(evaluateSnapshot(parsed), {
    confirmed: true,
    reasonCode: null,
    rejectedBy: null,
    reason: verdict.reason,
  })
})

test('clean-twin negative control replays as the same rejection', () => {
  const { verdict, row } = persistThroughLiveTap(storedXssInput(true))
  assert.equal(verdict.confirmed, false)
  assert.equal(verdict.reasonCode, 'xss_clean_twin_fired')
  assert.equal(row.outcome, 'rejected')
  const replay = evaluateSnapshot(parseKernelInputSnapshot(row.snapshotJson)!)
  assert.equal(replay?.confirmed, false)
  assert.equal(replay?.rejectedBy, 'xss_clean_twin_fired')
})

test('a browser_exec oracle without its kernel input is refused, never guessed', () => {
  const snapshot = captureBrowserExecSnapshot(
    storedXssInput(),
    evaluateBrowserExec(storedXssInput()),
  )
  const { browserExec: _dropped, ...hollow } = snapshot
  assert.equal(parseKernelInputSnapshot(JSON.stringify(hollow)), null)
  const forged = { ...snapshot, oracle: 'tenancy_canary' }
  assert.equal(parseKernelInputSnapshot(JSON.stringify(forged)), null)
})

test('kernelFamilyOf routes every browser_exec oracle name (no uncaptured xss oracle remains)', () => {
  const families: Array<KernelInputSnapshotV1['oracle']> = [
    'browser_exec',
    'xss_stored',
    'xss_reflected',
    'xss_dom',
  ]
  for (const oracle of families) assert.equal(kernelFamilyOf(oracle), 'browser_exec')
  assert.equal(kernelFamilyOf('timing_dose'), null)
})
