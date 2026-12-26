/**
 * Live-vs-replay parity of a `browser_exec` stored write committed by Post-Redirect-Get: the live kernel verdict of a
 * round equals the verdict of its persisted capsule (capture -> sanitize -> real SQLite store -> read -> rehydrate ->
 * `evaluateSnapshot`), and no credential value of the round reaches the stored bytes. The failure class: `redact()`
 * dropped the `name=` of a credential pair, so the form body stopped decoding (or two query values became one) and a
 * confirmed round replayed as `browser_sink:stored_write_unserved`. Synthetic ledger, no mocks.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { after, describe, test } from 'node:test'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import { newRun } from '../src/domain.ts'
import { Store } from '../src/server/store.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { causalKisVerdictOf } from '../src/server/verify/replay/kis-causal-capsule.ts'
import {
  captureCausalProofSnapshot,
  readKernelInputSnapshot,
  sanitizeKernelInputSnapshot,
  saveKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { SINK_NONCE } from './helpers/browser-sink-custody.ts'
import {
  PRG_ORIGIN,
  PRG_VIEW,
  prgRound,
  type PrgWrite,
  SECRET_A,
  SECRET_B,
  SECRETS,
} from './helpers/prg-stored-write-round.ts'

const kernel = createKernel()
const dir = mkdtempSync(join(tmpdir(), 'kovo-prg-parity-'))
const store = new Store(join(dir, 'data'))
after(() => {
  store.close()
  rmSync(dir, { recursive: true, force: true })
})
const project = store.createProject({
  requestId: randomUUID(),
  name: 'prg-parity',
  seeds: [PRG_ORIGIN],
  environment: 'public',
})
const newRunId = (): string =>
  store.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'kis',
      capabilityTier: 2,
    }),
  ).id

/** Live verdict, and the verdict replayed from the row the real store persisted. */
function liveAndReplay(request: CausalProofRequest) {
  const facade = kernel.evaluateCausalProof(request)
  const captured = captureCausalProofSnapshot(request, facade, { opId: 'op-prg' })
  const clean = sanitizeKernelInputSnapshot(captured)
  assert.deepEqual(sanitizeKernelInputSnapshot(clean), clean, 'sanitization is idempotent')
  const runId = newRunId()
  const saved = saveKernelInputSnapshot(store, captured, { runId })
  assert.ok(saved.saved)
  const bodies: string[] = [saved.row.snapshotJson]
  const read = readKernelInputSnapshot(saved.row.snapshotJson, sha256 => {
    const body = store.readKisExchange(runId, sha256)
    if (body !== null) bodies.push(body)
    return body
  })
  assert.ok(read.ok, JSON.stringify(read))
  for (const secret of SECRETS)
    assert.ok(
      !bodies.some(b => b.includes(secret)),
      'a credential value reached the stored capsule',
    )
  const replay = evaluateSnapshot(read.snapshot)
  assert.ok(replay)
  const { confirmed, reasonCode, reason } = replay
  return { live: causalKisVerdictOf(facade), replay: { confirmed, reasonCode, reason } }
}

const TPS: readonly (readonly [string, PrgWrite])[] = [
  ['plain form -> 302 /items/7', { location: PRG_VIEW }],
  [
    'form led by an anti-forgery token',
    { location: PRG_VIEW, body: `csrf_token=${SECRET_A}&note=${SINK_NONCE}` },
  ],
  [
    'form with a dotted credential field and a password after the note',
    { location: PRG_VIEW, body: `note=${SINK_NONCE}&user.token=${SECRET_A}&password=${SECRET_B}` },
  ],
  [
    'form with a percent-encoded credential field name',
    { location: PRG_VIEW, body: `csrf%5Ftoken=${SECRET_A}&note=${SINK_NONCE}` },
  ],
  [
    'form token embedding the sink nonce',
    { location: PRG_VIEW, body: `token=${SECRET_A}${SINK_NONCE}&note=${SINK_NONCE}` },
  ],
  [
    'JSON body with a credential member',
    {
      location: PRG_VIEW,
      contentType: 'application/json',
      body: JSON.stringify({ csrf_token: SECRET_A, note: SINK_NONCE }),
    },
  ],
  [
    'prefixed Location whose credential query differs from the request',
    { target: `/items?access_token=${SECRET_A}`, location: `/en/items?access_token=${SECRET_B}` },
  ],
  [
    'credential query on the request, plain Location',
    { target: `/items?api_key=${SECRET_A}`, location: PRG_VIEW },
  ],
]

describe('a live-confirmed PRG stored write confirms on replay', () => {
  for (const [id, w] of TPS)
    test(id, () => {
      const { live, replay } = liveAndReplay(prgRound(w))
      assert.equal(live.confirmed, true, JSON.stringify(live))
      assert.deepEqual(replay, live)
    })
})

const CSRF_BODY = `csrf_token=${SECRET_A}&note=${SINK_NONCE}`
const FPS: readonly (readonly [string, PrgWrite])[] = [
  ['canonical trailing slash', { location: '/items/', body: CSRF_BODY }],
  [
    'canonical locale prefix, same credential query',
    {
      target: `/items?access_token=${SECRET_A}`,
      location: `/en/items?access_token=${SECRET_A}`,
      body: CSRF_BODY,
    },
  ],
  ['login sink', { location: '/login?next=%2Fitems', body: CSRF_BODY }],
  [
    'a credential pair that never decoded live',
    { location: PRG_VIEW, body: `csrf_token=%zz${SECRET_A}&note=${SINK_NONCE}` },
  ],
]

describe('clean twins reject as stored_write_unserved live and on replay', () => {
  for (const [id, w] of FPS)
    test(id, () => {
      const { live, replay } = liveAndReplay(prgRound(w))
      assert.equal(live.confirmed, false)
      assert.match(live.reason, /browser_sink:stored_write_unserved/)
      assert.deepEqual(replay, live)
    })
})
