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
import type { WireBindingHmac } from '../src/server/core/ports/kernel-host-ports.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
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
import { browserSinkCustody, SINK_NONCE } from './helpers/browser-sink-custody.ts'

const ORIGIN = 'https://app-a.example.test'
const VIEW = '/items/7'
const FORM = 'application/x-www-form-urlencoded'
const SECRET_A = 'q8Zr4LwT1nVb6KsY'
const SECRET_B = 'm3Hc9XeP7dJu2RfG'
const SESSION = { writer: 'sessWriter5Tq1Zk8', viewer: 'sessViewer2Wm7Bx4' } as const
const SECRETS = [SECRET_A, SECRET_B, SESSION.writer, SESSION.viewer]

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
  seeds: [ORIGIN],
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

type Who = keyof typeof SESSION
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'origin'>

function custodyOf(who: Who): Raw['wireAuthCustody'] {
  const valueHmac = `hmac-${who}` as WireBindingHmac
  return {
    kind: 'projected',
    custody: {
      wireCredentialAtoms: [{ carrier: 'cookie', name: 'sid', valueHmac }],
      setCookieTransitions: [],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding: { kind: 'persona', personaHandle: who, atomHmacs: [valueHmac] },
    },
  }
}

const load = (): Raw => ({
  method: 'GET',
  pathAndQuery: VIEW,
  requestHeaders: { cookie: `sid=${SESSION.viewer}`, accept: 'text/html' },
  wireAuthCustody: custodyOf('viewer'),
  status: 200,
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  responseBody: '<!doctype html><html><body><main>page</main></body></html>',
})

interface Write {
  readonly target?: string
  readonly location: string
  readonly contentType?: string
  readonly body?: string
}
const write = (w: Write): Raw => {
  const requestBody = w.body ?? `note=${SINK_NONCE}`
  return {
    method: 'POST',
    pathAndQuery: w.target ?? '/items',
    requestHeaders: {
      cookie: `sid=${SESSION.writer}`,
      'content-type': w.contentType ?? FORM,
      'content-length': String(Buffer.byteLength(requestBody)),
    },
    wireAuthCustody: custodyOf('writer'),
    requestBody,
    status: 302,
    responseHeaders: { Location: w.location, 'content-type': 'text/html' },
    responseBody: '',
  }
}

/** The viewer's clean twin, the writer's PRG write, the viewer's executing load. */
function round(w: Write): CausalProofRequest {
  const rows: readonly (readonly [string, Raw])[] = [
    ['twin-load', load()],
    ['write-load', write(w)],
    ['view-load', load()],
  ]
  return {
    family: 'browser_exec',
    delivery: 'authorized_stored_write',
    ledger: rows.map(([exchangeId, raw], i) => ({
      origin: ORIGIN,
      ...raw,
      exchangeId,
      seq: i + 1,
    })),
    write: 'write-load',
    probe: 'view-load',
    controlTwin: 'twin-load',
    sinkCustody: browserSinkCustody(ORIGIN, VIEW, {
      frameLoad: 'view-load',
      twinLoad: 'twin-load',
    }),
    premises: [],
  }
}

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

const TPS: readonly (readonly [string, Write])[] = [
  ['plain form -> 302 /items/7', { location: VIEW }],
  [
    'form led by an anti-forgery token',
    { location: VIEW, body: `csrf_token=${SECRET_A}&note=${SINK_NONCE}` },
  ],
  [
    'form with a dotted credential field and a password after the note',
    { location: VIEW, body: `note=${SINK_NONCE}&user.token=${SECRET_A}&password=${SECRET_B}` },
  ],
  [
    'form with a percent-encoded credential field name',
    { location: VIEW, body: `csrf%5Ftoken=${SECRET_A}&note=${SINK_NONCE}` },
  ],
  [
    'form token embedding the sink nonce',
    { location: VIEW, body: `token=${SECRET_A}${SINK_NONCE}&note=${SINK_NONCE}` },
  ],
  [
    'JSON body with a credential member',
    {
      location: VIEW,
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
    { target: `/items?api_key=${SECRET_A}`, location: VIEW },
  ],
]

describe('a live-confirmed PRG stored write confirms on replay', () => {
  for (const [id, w] of TPS)
    test(id, () => {
      const { live, replay } = liveAndReplay(round(w))
      assert.equal(live.confirmed, true, JSON.stringify(live))
      assert.deepEqual(replay, live)
    })
})

const CSRF_BODY = `csrf_token=${SECRET_A}&note=${SINK_NONCE}`
const FPS: readonly (readonly [string, Write])[] = [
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
    { location: VIEW, body: `csrf_token=%zz${SECRET_A}&note=${SINK_NONCE}` },
  ],
]

describe('clean twins reject as stored_write_unserved live and on replay', () => {
  for (const [id, w] of FPS)
    test(id, () => {
      const { live, replay } = liveAndReplay(round(w))
      assert.equal(live.confirmed, false)
      assert.match(live.reason, /browser_sink:stored_write_unserved/)
      assert.deepEqual(replay, live)
    })
})
