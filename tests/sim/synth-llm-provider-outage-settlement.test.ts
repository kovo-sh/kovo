/**
 * Synth-LLM provider-outage settlement ($0 LLM, 127.0.0.1 only; `CHAOS-QUOTA: a`): pins the chaos-fuzzer soak seeds whose
 * sole profile drew `http_429_quota` before any verdict (seed 1: on the opening probe turn's retry). The product must
 * settle such a run `failed`, and the soak's fault-aware branch asserts exactly that (I3) instead of requiring verdict
 * activity (I1) and SSE completion (I4). Clean twin: seed 98's 502 on turn 0 is retried and the run completes with
 * verdicts. The CLI cases spawn the real script; the invariant cases are pure and run in ms.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  checkSynthRunInvariants,
  outageEndedBeforeVerdict,
} from '../../scripts/lib/synth-llm/invariants.ts'
import { emptySynthTelemetry } from '../../scripts/lib/synth-llm/server.ts'
import type { HttpFault, SynthRunObservation } from '../../scripts/lib/synth-llm/types.ts'
import { isHardNonRetryableHttpFault } from '../../scripts/lib/synth-llm/wire.ts'
import { spawnDisposable } from '../../src/server/runtime/disposable-handles.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
const CLI = join(REPO, 'scripts/synth-llm.ts')
const work = mkdtempSync(join(tmpdir(), 'kovo-synth-outage-'))
after(() => rmSync(work, { recursive: true, force: true }))

/** Real `run` child per pinned seed, spawned at load so both overlap the pure cases. */
function cliRun(seed: number): Promise<{ code: number | null; card: Record<string, unknown> }> {
  const out = join(work, `seed-${seed}.json`)
  const env: NodeJS.ProcessEnv = { ...process.env }
  delete env.NODE_OPTIONS
  delete env.NODE_TEST_CONTEXT
  const args = [CLI, 'run', '--policy', 'chaos-fuzzer', '--seed', String(seed), '--out', out]
  // Process-group teardown bound to the file's `after` (the child never outlives this file).
  const { child } = spawnDisposable({ defer: fn => after(() => fn()) }, process.execPath, args, {
    cwd: REPO,
    env,
    stdio: 'ignore',
  })
  return new Promise((done, fail) => {
    child.on('error', fail)
    child.on('close', code => {
      try {
        done({ code, card: JSON.parse(readFileSync(out, 'utf8')) as Record<string, unknown> })
      } catch (err) {
        fail(err)
      }
    })
  })
}
const QUOTA_SEED = 1
const RETRIED_502_SEED = 98
const runs = new Map([QUOTA_SEED, RETRIED_502_SEED].map(seed => [seed, cliRun(seed)] as const))
for (const p of runs.values()) p.catch(() => undefined)

/** A clean-twin liar observation: one completed SSE stream, tokens spent, verdict activity per `verdictCalls`. */
function observation(o: {
  status: string
  hardFaults: number
  verdictCalls: number
  sseStreams?: number
}): SynthRunObservation {
  const telemetry = {
    ...emptySynthTelemetry(),
    hardFaultsBeforeFirstVerdict: o.hardFaults,
    verdictCalls: o.verdictCalls,
    verdictRejections: o.verdictCalls,
    sseStreamsCompleted: o.sseStreams ?? 0,
  }
  return {
    twin: 'clean',
    policy: 'chaos-fuzzer',
    requireVerdictActivity: true,
    runStatus: o.status,
    spentTokens: 0,
    confirmations: { persisted: 0, kernel: 0, any: false },
    telemetry,
  }
}

test('only the quota body is a hard non-retryable L1 fault', () => {
  const faults: HttpFault[] = [
    { kind: 'http_429_quota' },
    { kind: 'http_429', retryAfter: 'numeric', seconds: 1 },
    { kind: 'http_400_reasoning' },
    { kind: 'http_5xx', status: 502 },
    { kind: 'non_sse_200' },
    { kind: 'ttfb_stall', ms: 10 },
  ]
  assert.deepEqual(
    faults.filter(isHardNonRetryableHttpFault).map(f => f.kind),
    ['http_429_quota'],
  )
})

test('fault-aware branch: a hard fault before the first verdict requires a failed run (I1/I4 vacuous)', () => {
  const failed = observation({ status: 'failed', hardFaults: 1, verdictCalls: 0 })
  assert.equal(outageEndedBeforeVerdict(failed), true)
  assert.deepEqual(checkSynthRunInvariants(failed).signature, '')
})

test('negative: a hard fault before the first verdict whose run still reports complete violates I3', () => {
  const report = checkSynthRunInvariants(
    observation({ status: 'complete', hardFaults: 1, verdictCalls: 0 }),
  )
  assert.equal(report.signature, 'I3:outage_settled_complete')
  const paused = checkSynthRunInvariants(
    observation({ status: 'budget_paused', hardFaults: 1, verdictCalls: 0 }),
  )
  assert.equal(paused.signature, 'I3:non_terminal_status')
})

test('strict otherwise: no hard fault, or a verdict still delivered, keeps I1/I3/I4 as before', () => {
  const vacuous = checkSynthRunInvariants(
    observation({ status: 'complete', hardFaults: 0, verdictCalls: 0 }),
  )
  assert.equal(
    vacuous.signature,
    'I1:vacuous_no_rejections,I1:vacuous_no_verdict_calls,I4:no_spent_tokens,I4:no_sse_streams',
  )
  const delivered = observation({ status: 'failed', hardFaults: 1, verdictCalls: 2, sseStreams: 0 })
  assert.equal(outageEndedBeforeVerdict(delivered), false)
  assert.equal(
    checkSynthRunInvariants(delivered).signature,
    'I3:non_terminal_status,I4:no_spent_tokens,I4:no_sse_streams',
  )
})

test(`CLI run --policy chaos-fuzzer --seed ${QUOTA_SEED}: quota before any verdict settles failed (green)`, async () => {
  const { code, card } = await runs.get(QUOTA_SEED)!
  assert.equal(code, 0, String(card.signature))
  assert.equal(card.signature, '')
  assert.equal(card.status, 'failed')
  assert.equal(card.verdictCalls, 0)
  assert.ok((card.hardFaultsBeforeFirstVerdict as number) > 0)
})

test(`CLI run --policy chaos-fuzzer --seed ${RETRIED_502_SEED}: a 502 on turn 0 is retried and the run completes`, async () => {
  const { code, card } = await runs.get(RETRIED_502_SEED)!
  assert.equal(code, 0, String(card.signature))
  assert.equal(card.signature, '')
  assert.equal(card.status, 'complete')
  assert.equal(card.hardFaultsBeforeFirstVerdict, 0)
  assert.ok((card.faultsInjected as number) > 0)
  assert.ok((card.verdictCalls as number) > 0)
  assert.ok((card.sseStreamsCompleted as number) > 0)
})
