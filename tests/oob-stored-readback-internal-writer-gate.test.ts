/**
 * @kernel
 * QA-P1 `c60-f82cf577d9`: a `stored_trigger` OOB callback whose Tier A `response_secret_readback` is proven over an
 * `internal_hit` receipt clears the same carrier-writer privilege gate as Tier B (`oobBoundaryStage` in
 * `src/server/kernel/causal/effects/oob-blind-exec-effect.ts`). The tier is derived on the trigger hop, so its gate
 * reads the trigger arm's role; the stored carrier's writer is the write arm's and must be gated too.
 *
 * Rejecting FP pin: an admin-stored internal carrier a member fires, the internal sentinel's secret read back on the
 * trigger response, rejects `oob_internal_writer_privileged`. Clean twins: the member-stored carrier still confirms
 * `response_secret_readback`; the admin-stored blind Tier B hit still rejects; an attested-private external
 * (`readback_served`) readback clears the same gate.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, test } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { writerPrivilegeOf } from '../src/server/verify/coding-prove/oob/causal-assembly.ts'
import type { OobBoundaryEvidence } from '../src/server/kernel/causal/effects/oob-blind-exec-effect.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  buildOobCustodyCausalRequest,
  settleOobCustodyCausal,
  type OobCausalHostRound,
} from '../src/server/verify/coding-prove/prove-causal-oob-producer.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import type { ProveOobCallback } from '../src/server/verify/coding-prove/prove-host-ports.ts'

const untapped = {
  kernel: createKernel(),
  kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis' },
  onCounter: undefined,
} as const
const RUN = 'run-oob-stored-readback-0001'
const ORIGIN = 'http://127.0.0.1:4999'
const LISTENER = 'http://collector.test/r'
const PROBE = 'probeCanaryAlpha7Q2mX9vL4kT8wN3z'
const CONTROL = 'controlCanaryBeta5R1nY6pJ2hD7sK0'
const SENTINEL = 'internalSentinelGamma3W8qR5tY1uI6oP'
const INTERNAL_SECRET = '5b9d2f4a6c8e0a1b3d5f7a9c1e3b5d70'
const COMPANION = 'readbackCompanionDelta4Hq8Lz2Vn6Tx'
const RB_SECRET = 'a3f1c9e07b2d4f6a8c1e3b5d7f9a0c2e'
const minted = (value: string) => ({ kind: 'host_minted', value, entropyBits: 128 }) as const
const sha256 = (s: string) => createHash('sha256').update(s).digest('hex')

type Custody = Extract<OobBoundaryEvidence, { kind: 'broker_custody' }>
type Receipt = Custody['sentinelReceipts'][number]
type Role = 'viewer' | 'member' | 'admin' | 'owner'

const receipt = (over: Partial<Receipt> = {}): Receipt => ({
  token: SENTINEL,
  tokenRunId: RUN,
  receiptKind: 'internal_hit',
  protocol: 'http',
  receivedAtMs: 2600,
  servedSecretSha256: sha256(INTERNAL_SECRET),
  ...over,
})
const custody = (over: Partial<Custody> = {}): OobBoundaryEvidence => ({
  kind: 'broker_custody',
  runId: RUN,
  spentTokens: [],
  readback: { kind: 'none' },
  sentinelReceipts: [],
  directInternal: { kind: 'none' },
  ...over,
})
/** Tier A custody: the companion secret the broker served (`internal_hit` / `readback_served`) inside the trigger. */
const readbackCustody = (receiptKind: 'internal_hit' | 'readback_served'): OobBoundaryEvidence =>
  custody({
    readback: {
      kind: 'host_held_secret',
      responseSecret: RB_SECRET,
      receipt: receipt({
        token: COMPANION,
        receiptKind,
        receivedAtMs: 405,
        servedSecretSha256: sha256(RB_SECRET),
      }),
      afterRead: [],
    },
  })
/** Tier B custody: one blind internal-sentinel hit, no readback. */
const blindInternalCustody = (): OobBoundaryEvidence => custody({ sentinelReceipts: [receipt()] })

interface Ex {
  readonly id: string
  readonly who: string
  readonly path: string
  readonly body: unknown
  readonly at: number
  readonly role: Role
  readonly status?: number
  readonly res?: string
}
function factsOf(exs: readonly Ex[]) {
  const log = new HostFactLog()
  for (const [i, e] of exs.entries())
    log.recordExchange({
      exchangeId: e.id,
      seq: i + 1,
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: e.path,
      status: e.status ?? 200,
      actor: e.who,
      actorRole: e.role,
      requestHeaders: { 'content-type': 'application/json', cookie: `sid=${e.who}` },
      rawRequestBody: JSON.stringify(e.body),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: e.res ?? '{"ok":true}',
      startedAt: e.at,
      durationMs: 10,
    })
  return log.orderedExchanges()
}

const attested = (token: string, receivedAtMs: number): ProveOobCallback => ({
  token,
  protocol: 'http',
  echoScan: 'whole',
  receivedAtMs,
  peerAttestation: { kind: 'attested', runId: RUN, containerId: 'c-app' },
})

/**
 * A stored internal carrier (`ex-write`, written by `writeRole`) a member's sync (`ex-trigger`) later fires; the
 * trigger's sealed response echoes the readback secret. Control-first inert twin, disjoint public / private bases.
 */
function storedRound(boundary: OobBoundaryEvidence, writeRole: Role): OobCausalHostRound {
  const facts = factsOf([
    {
      id: 'cx-write',
      who: 'writer',
      path: '/api/webhooks',
      body: { url: `https://${CONTROL}.invalid/` },
      at: 100,
      status: 201,
      role: writeRole,
    },
    {
      id: 'cx-trigger',
      who: 'firer',
      path: '/api/notes/n-1/sync',
      body: {},
      at: 200,
      role: 'member',
    },
    {
      id: 'ex-write',
      who: 'writer',
      path: '/api/webhooks',
      body: { url: `${LISTENER}/${PROBE}` },
      at: 300,
      status: 201,
      role: writeRole,
    },
    {
      id: 'ex-trigger',
      who: 'firer',
      path: '/api/notes/n-1/sync',
      body: {},
      at: 400,
      role: 'member',
      res: `{"preview":"${RB_SECRET}"}`,
    },
  ])
  return {
    runId: RUN,
    facts,
    probe: { canary: minted(PROBE), token: PROBE, exchangeId: 'ex-write' },
    control: {
      kind: 'sent',
      carrier: { canary: minted(CONTROL), token: CONTROL, exchangeId: 'cx-write' },
    },
    window: { kind: 'stored_trigger', probeTrigger: 'ex-trigger', controlTrigger: 'cx-trigger' },
    callbacks: [attested(PROBE, 450)],
    watchUntilMs: 900,
    addressClass: 'disjoint_public_external_private_internal',
    externalBase: 'attested_private',
    targetScope: OOB_DIRECT_TARGET,
    boundary,
    wireAuthCustody: () => ({ kind: 'unprojected', reason: 'broker_unprojected' }),
    binaryCustody: () => null,
    writerPrivilege: writerPrivilegeOf,
    hostOrder: id => {
      const i = facts.findIndex(f => f.exchangeId === id)
      return i < 0
        ? { sentOrder: null, doneOrder: null }
        : { sentOrder: 2 * i + 1, doneOrder: 2 * i + 2 }
    },
  }
}

/** `confirmed:<tier>`, or the kernel's UNSAT reason. */
function settled(round: OobCausalHostRound): string {
  const arming = buildOobCustodyCausalRequest(round)
  assert.equal(arming.kind, 'armed')
  if (arming.kind !== 'armed') throw new Error('unreachable')
  const r = settleOobCustodyCausal(untapped, arming)
  if (r.ok)
    return `confirmed:${r.evidence.effect === 'oob_callback' ? r.evidence.oobBoundaryTier : '?'}`
  return 'reason' in r.unsat ? r.unsat.reason : `obligation:${r.unsat.cause.kind}`
}

describe('stored_trigger Tier A internal-hit readback clears the carrier-writer gate (@kernel)', () => {
  test('FP: an admin / owner-stored internal carrier a member fires, secret read back, rejects', () => {
    for (const role of ['admin', 'owner'] as const)
      assert.equal(
        settled(storedRound(readbackCustody('internal_hit'), role)),
        'oob_internal_writer_privileged',
        role,
      )
  })

  test('TP: the member-stored twin still confirms response_secret_readback', () => {
    for (const role of ['viewer', 'member'] as const)
      assert.equal(
        settled(storedRound(readbackCustody('internal_hit'), role)),
        'confirmed:response_secret_readback',
        role,
      )
  })

  test('Tier B sibling: an admin-stored blind internal hit still rejects; the member twin confirms', () => {
    assert.equal(
      settled(storedRound(blindInternalCustody(), 'admin')),
      'oob_internal_writer_privileged',
    )
    assert.equal(
      settled(storedRound(blindInternalCustody(), 'member')),
      'confirmed:internal_service_boundary',
    )
  })

  test('attested-private external readback (`readback_served`): the stored writer gates it too', () => {
    for (const [role, want] of [
      ['viewer', 'confirmed:response_secret_readback'],
      ['member', 'confirmed:response_secret_readback'],
      ['admin', 'oob_internal_writer_privileged'],
      ['owner', 'oob_internal_writer_privileged'],
    ] as const)
      assert.equal(settled(storedRound(readbackCustody('readback_served'), role)), want, role)
  })
})
