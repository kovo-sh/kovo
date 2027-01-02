/**
 * An AuthZ core capsule of a round whose hops overlapped on the wire. The host records facts in send order and numbers
 * them (`seq`) as they complete, so such a round's facts are out of `seq` order. The live seal sorts them; the replay must
 * reach the same verdict, and must still refuse a `seq` no host clock hands out. Synthetic names only.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { WireRbacInput } from '../src/server/kernel/authz/wire-rbac-core.ts'
import type { HostCanary } from '../src/server/kernel/causal/db-row-diff-types.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type {
  RawFactExchangeInput,
  SessionEvidenceTags,
} from '../src/server/kernel/fact-graph/types.ts'
import { settleWireRbac } from '../src/server/kernel/index.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import { projectFactEvidence } from '../src/server/kernel/support/typed-outcome.ts'
import { evaluateSnapshot } from '../src/server/verify/replay/kis-evaluate-snapshot.ts'
import {
  captureWireRbacSnapshot,
  inlineKernelInputSnapshot,
  readKernelInputSnapshot,
  sanitizeKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import type { ForkId, S0EpochId } from '../src/shared/brands.ts'

const MARKER = 'kovo_tc_5f0c9a7be1d24c3896aa01b2c3d4e5f6' as HostCanary
const PLAIN = '/api/orgs/org-a/billing'
const VARIANT = '/api/orgs/org-a//billing'

interface Hop {
  readonly id: string
  readonly who: string | null
  readonly target: string
  readonly status: number
  readonly span: readonly [sent: number, done: number]
  readonly tags?: SessionEvidenceTags
}
/** One same-tenant refusal round in send order; only the first two hops' completion differs between the twins. */
const roundOf = (superiorDone: number): readonly Hop[] => [
  { id: 'superior', who: 'owner', target: PLAIN, status: 200, span: [1, superiorDone] },
  { id: 'deniedBefore', who: 'member', target: PLAIN, status: 403, span: [3, 4] },
  { id: 'probe', who: 'member', target: VARIANT, status: 200, span: [6, 7] },
  { id: 'deniedAfter', who: 'member', target: PLAIN, status: 403, span: [8, 9] },
  { id: 'anon', who: null, target: VARIANT, status: 401, span: [10, 11] },
]
const SERIAL = roundOf(2)
const OVERLAPPING = roundOf(5)

/** The hops as the host records them: listed in send order, `seq` in completion order. */
function recorded(hops: readonly Hop[]): readonly RawFactExchangeInput[] {
  const completed = hops.map(h => h.span[1]).toSorted((a, b) => a - b)
  return hops.map(({ id, who, target, status, span: [sentOrder, doneOrder], tags }) => ({
    exchangeId: id,
    seq: completed.indexOf(doneOrder) + 1,
    ...{ sentOrder, doneOrder, status, ...tags },
    origin: 'https://app-a.example.test',
    method: 'GET',
    pathAndQuery: target,
    ...(who === null ? {} : { actorPersona: who, tenant: 'org-a', role: who }),
    requestHeaders: {
      accept: 'application/json',
      ...(who ? { cookie: `sid=synthetic-${who}` } : {}),
    },
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(status === 200 ? { plan: 'team', memo: MARKER } : { error: 'no' }),
  }))
}

/** Seals the round as the live lane does (`roundProjectionOf`), judges it, and captures what was judged. */
function judged(hops: readonly Hop[]) {
  const exchanges = recorded(hops)
  const p = projectFactEvidence(
    buildEvidenceFactGraph({ exchanges }).exchanges,
    sealLiveEvidenceView,
  )
  assert.ok(p, 'the live round seals')
  const { view } = p
  const at = (id: string) => {
    const ref = view.ref(id)
    if ('kind' in ref) throw new Error(`no sealed exchange ${id}`)
    return ref
  }
  const ledger = exchanges.map(x => ({
    ref: at(x.exchangeId),
    principal: x.actorPersona ?? null,
    request: {
      method: x.method,
      target: x.pathAndQuery!,
      headers: foldRequestHeaders(x.requestHeaders as Record<string, string>),
      attestedAuthHeaders: [],
      body: null,
    },
  }))
  const input: WireRbacInput = {
    view,
    universe: {
      kind: 'hermetic_s0_fork',
      forkId: 'fk_overlap' as ForkId,
      s0Epoch: 'ep_overlap' as S0EpochId,
      heapEpoch: 0,
      sessionCustody: 's0_immutable_vault',
      ledgerDispatches: ledger.map(x => x.ref),
    },
    ledger,
    probe: at('probe'),
    anon: at('anon'),
    claim: {
      kind: 'canonical_refusal',
      deniedBefore: at('deniedBefore'),
      deniedAfter: at('deniedAfter'),
      superior: at('superior'),
      marker: MARKER,
    },
  }
  const outcome = settleWireRbac(input)
  return captureWireRbacSnapshot(input, outcome, { exchanges, priorRunGrants: [] })
}

function replay(captured: KernelInputSnapshotV1) {
  const stored = JSON.stringify(inlineKernelInputSnapshot(sanitizeKernelInputSnapshot(captured)))
  const back = readKernelInputSnapshot(stored, () => null)
  assert.ok(back.ok, back.ok ? '' : back.reason)
  return evaluateSnapshot(back.snapshot)
}
const withFacts = (s: KernelInputSnapshotV1, edit: (f: KisFact) => KisFact) =>
  ({ ...s, facts: s.facts.map(edit) }) as KernelInputSnapshotV1

describe('AuthZ core capsule: a round with overlapping hops', () => {
  it('replays to the live confirmation, like its serial twin', () => {
    for (const [hops, seqs] of [
      [SERIAL, [1, 2, 3, 4, 5]],
      [OVERLAPPING, [2, 1, 3, 4, 5]],
    ] as const) {
      const captured = judged(hops)
      assert.deepEqual(
        captured.facts.map(f => f.seq),
        seqs,
      )
      assert.equal(captured.verdict.confirmed, true, captured.verdict.reason)
      assert.deepEqual(replay(captured), captured.verdict)
    }
  })

  it('replays the live refusal of a round whose probe was denied', () => {
    const captured = judged(OVERLAPPING.map(h => (h.id === 'probe' ? { ...h, status: 403 } : h)))
    assert.equal(captured.verdict.confirmed, false)
    assert.deepEqual(replay(captured), captured.verdict)
  })

  it('keeps the session tags of a hop, so a round holding one is still captured and replayed', () => {
    const tags = { evidenceInvalid: 'stale_generation', sessionDoubt: true } as const
    const captured = judged(SERIAL.map(h => (h.id === 'superior' ? { ...h, tags } : h)))
    const tagsOf = (id: string) => {
      const f = captured.facts.find(x => x.exchangeId === id)
      return [f?.evidenceInvalid, f?.sessionDoubt]
    }
    assert.deepEqual(tagsOf('superior'), ['stale_generation', true])
    assert.deepEqual(tagsOf('probe'), [undefined, undefined])
    assert.deepEqual(replay(captured), captured.verdict)
  })

  it('still refuses a repeated, fractional or missing seq', () => {
    const captured = judged(OVERLAPPING)
    for (const seq of [1, 2.5, null]) {
      const forged = withFacts(captured, f => (f.exchangeId === 'probe' ? { ...f, seq } : f))
      const replayed = evaluateSnapshot(forged)
      assert.equal(replayed?.confirmed, false)
      assert.equal(replayed?.reasonCode, 'invalid_capsule', `seq ${seq}`)
    }
  })
})
