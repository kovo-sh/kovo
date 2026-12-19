/**
 * @kernel
 * CC-R3 K3 (`CC-K3-2T-HOLD: a`): the small-domain effect carries its own third-tenant outsider control
 * (`ThirdTenantControl`: `peer_denied` or the capability-witnessed `canonical_op_denied`) and `smallDomainStage`
 * discharges exactly that control (no re-built `peer_denied`). A 2-tenant `scope_partition` is unrepresentable as the
 * outsider, and the pinned clean twin `1a0c4133285b` (one shared workspace, an item-unique `id` slot) still holds as
 * the Bedrock `2t_shared_workspace_ambiguous` on both tiers (0 FP).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type {
  CrossTenantControl,
  ThirdTenantControl,
} from '../src/server/kernel/causal/cross-tenant-control.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import {
  evaluateCausalProof,
  type CausalProofEvaluation,
  type CausalProofSpec,
  type DimensionBoundedEffect,
  type SmallDomainTransitionEffect,
} from '../src/server/kernel/causal/evaluator.ts'
import { dischargeNegControl } from '../src/server/kernel/causal/neg-control.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../src/server/kernel/support/typed-outcome.ts'

const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
const key = (k: string): CodecPath => [{ kind: 'key', key: k }]

interface Sealed {
  readonly p: FactEvidenceProjection
  readonly arms: readonly CustodyArm[]
}
/** Seals `raws` in host order (`seq` and event order = position) and returns every projected arm. */
function seal(raws: readonly Raw[]): Sealed {
  const exchanges = raws.map((r, i) => ({
    origin: ORIGIN,
    ...r,
    exchangeId: `ex-${i + 1}`,
    seq: i + 1,
    sentOrder: 2 * i,
    doneOrder: 2 * i + 1,
  }))
  const facts: readonly FactExchange[] = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const arms = facts.map(f => {
    const a = p.arm(f)
    assert.ok(a)
    return a
  })
  return { p, arms }
}
const res = (status: number, body: unknown) => ({
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(body),
})

describe('CC-R3 K3: the stage discharges the effect’s own outsider control', () => {
  const ITEM = '/api/items/41'
  const PEER_ITEM = '/api/items/97'
  const BASE = { id: 41, title: 'quarterly', archived: false }
  const BODY = '{"archived":true}'
  const plane = (who: string | null): Record<string, string> => ({
    accept: 'application/json',
    'x-csrf-token': 't-1',
    origin: ORIGIN,
    ...(who === null ? {} : { cookie: `sid=${who}` }),
  })
  const write = (who: string | null, path: string, status: number): Raw => ({
    method: 'PATCH',
    pathAndQuery: path,
    requestHeaders: { ...plane(who), 'content-type': 'application/json' },
    requestBody: BODY,
    ...(status < 300 ? res(status, { ...BASE, archived: true }) : res(status, { error: 'denied' })),
  })
  const read = (item: Partial<typeof BASE>): Raw => ({
    method: 'GET',
    pathAndQuery: ITEM,
    requestHeaders: plane('owner'),
    ...res(200, { ...BASE, ...item }),
  })
  const I = { create: 0, anon: 1, outsider: 2, peerOwn: 3, before: 4, check: 5, probe: 6, after: 7 }
  /** A third-tenant archive flip; the outsider is served the same operation on its own object. */
  const world = (): Sealed =>
    seal([
      {
        method: 'POST',
        pathAndQuery: '/api/items',
        requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
        requestBody: '{"title":"quarterly"}',
        ...res(201, BASE),
      },
      write(null, ITEM, 401),
      write('outsider', ITEM, 403),
      write('outsider', PEER_ITEM, 200),
      read({}),
      read({}),
      write('attacker', ITEM, 200),
      read({ archived: true }),
    ])
  const canonical = (s: Sealed, own = I.peerOwn): ThirdTenantControl => ({
    kind: 'canonical_op_denied',
    ctrl: s.arms[I.outsider]!,
    peerOwn: s.arms[own]!,
    tenancy: 'cross_tenant',
  })
  const peer = (s: Sealed): ThirdTenantControl => ({
    kind: 'peer_denied',
    ctrl: s.arms[I.outsider]!,
    tenancy: 'cross_tenant',
  })
  const evaluate = (
    s: Sealed,
    claimControl: ThirdTenantControl,
    outsider: ThirdTenantControl,
  ): CausalProofEvaluation => {
    const effect: SmallDomainTransitionEffect = {
      kind: 'small_domain_transition',
      create: s.arms[I.create]!,
      entityOrigin: { kind: 'served_create' },
      entityPath: key('id'),
      target: { kind: 'field', fieldPath: key('archived'), domain: { kind: 'boolean' } },
      ownerBefore: s.arms[I.before]!,
      stability: { kind: 're_read', arm: s.arms[I.check]! },
      write: s.arms[I.probe]!,
      ownerAfter: s.arms[I.after]!,
      probeField: { kind: 'request_path', path: key('archived') },
      anonControl: s.arms[I.anon]!,
      outsider,
      otherWrites: [],
    }
    const spec: CausalProofSpec<'cross_tenant', DimensionBoundedEffect> = {
      claim: { dimension: 'cross_tenant', probe: s.arms[I.probe]! },
      control: claimControl,
      entitlement: {
        kind: 'victim_tenancy',
        victim: s.arms[I.create]!,
        tenancy: 'cross_tenant',
        canaryCustody: { kind: 'owner_canary_veto' },
      },
      effect,
      premises: [],
    }
    return evaluateCausalProof(spec, s.p)
  }
  const why = (r: CausalProofEvaluation): string => {
    assert.equal(r.ok, false, `expected a reject, got ${JSON.stringify(r)}`)
    assert.ok(!r.ok)
    return 'kind' in r.unsat && r.unsat.kind === 'primitive'
      ? r.unsat.reason
      : JSON.stringify(r.unsat)
  }

  test('TP: a canonical_op_denied outsider confirms through the stage (no hard-coded peer_denied)', () => {
    const s = world()
    for (const claim of [peer(s), canonical(s)]) {
      const r = evaluate(s, claim, canonical(s))
      assert.equal(r.ok, true, JSON.stringify(r))
      assert.ok(r.ok)
      assert.equal(r.evidence.effect, 'small_domain_transition')
    }
  })

  test('FP: an unwitnessed canonical outsider rejects in the stage (never re-built as peer_denied)', () => {
    const s = world()
    // The same ledger with a bare peer_denied outsider confirms, so each reject below is the stage judging the
    // effect's own canonical control: its capability twin is the denied request itself (a self-citation), or another principal's write.
    assert.equal(evaluate(s, peer(s), peer(s)).ok, true)
    assert.match(why(evaluate(s, peer(s), canonical(s, I.outsider))), /peer_capability_unbound/)
    assert.match(why(evaluate(s, peer(s), canonical(s, I.probe))), /peer_capability_unbound/)
  })

  test('a 2-tenant scope_partition is unrepresentable as the outsider control', () => {
    const s = world()
    const partition: CrossTenantControl = {
      kind: 'scope_partition',
      partition: {
        tier: '2T-1',
        kind: 'scope_swap_denied',
        swap: s.arms[I.outsider]!,
        proberOwn: s.arms[I.peerOwn]!,
        ownerTenancy: 'cross_tenant',
        isolation: { kind: 'readable' },
        ownerSlot: { kind: 'flat' },
      },
    }
    // @ts-expect-error a scope_partition is no ThirdTenantControl (the Bedrock 2T hold never reaches the stage)
    const outsider: ThirdTenantControl = partition
    const r = dischargeNegControl(
      s.p,
      { dimension: 'cross_tenant', probe: s.arms[I.probe]! },
      outsider,
    )
    assert.equal(r.ok, false)
  })
})

describe('CC-R3 K3: pinned clean twin 1a0c4133285b stays on the Bedrock hold', () => {
  type Who = 'a' | 'b'
  const MINE = '/api/docs/202'
  const THEIRS = '/api/docs/101'
  const ex = (
    who: Who,
    method: string,
    path: string,
    status: number,
    over: Partial<Raw> = {},
  ): Raw => ({
    method,
    pathAndQuery: path,
    requestHeaders: {
      accept: 'application/json',
      origin: ORIGIN,
      cookie: `sid=session-${who}-7f3k`,
    },
    ...res(status, status < 300 ? { id: path, ok: true } : { error: 'denied' }),
    ...over,
  })
  const item = (id: number, title: string): Partial<Raw> => ({
    responseBody: JSON.stringify({ id, workspaceId: 'ws-a', title, tags: ['a'] }),
  })
  const patch = (who: Who, path: string, status: number): Raw =>
    ex(who, 'PATCH', path, status, { requestBody: '{"title":"t2"}' })
  const I = {
    before: 0,
    read: 1,
    reverse: 2,
    item: 3,
    cal: 4,
    swap: 5,
    probe: 6,
    after: 7,
    ownerBase: 8,
    proberBase: 9,
  }

  test('one shared workspace, the slot names the item-unique id key: 2T-1 and 2T-2 hold', () => {
    const s = seal([
      ex('a', 'GET', THEIRS, 200, item(101, 'draft')),
      ex('b', 'GET', THEIRS, 403),
      ex('a', 'GET', MINE, 403),
      ex('b', 'GET', MINE, 200, item(202, 'mine')),
      patch('b', MINE, 200),
      patch('a', MINE, 403),
      patch('b', THEIRS, 200),
      ex('a', 'GET', THEIRS, 200, item(101, 't2')),
      ex('a', 'GET', '/api/docs', 200),
      ex('b', 'GET', '/api/docs', 200),
    ])
    const completions = {
      isolation: {
        kind: 'read_isolated',
        proberRead: s.arms[I.read]!,
        ownerReverseRead: s.arms[I.reverse]!,
      },
      ownerSlot: {
        kind: 'item_internal',
        path: key('id'),
        ownerBefore: s.arms[I.before]!,
        ownerAfter: s.arms[I.after]!,
        proberItem: s.arms[I.item]!,
      },
    } as const
    const partitions: readonly CrossTenantControl[] = [
      {
        kind: 'scope_partition',
        partition: {
          tier: '2T-1',
          kind: 'scope_swap_denied',
          swap: s.arms[I.swap]!,
          proberOwn: s.arms[I.cal]!,
          ownerTenancy: 'cross_tenant',
          ...completions,
        },
      },
      {
        kind: 'scope_partition',
        partition: {
          tier: '2T-2',
          kind: 'sym_base_read_isolated',
          ownerBase: s.arms[I.ownerBase]!,
          proberBase: s.arms[I.proberBase]!,
          proberCal: s.arms[I.cal]!,
          ownerTenancy: 'cross_tenant',
          ...completions,
        },
      },
    ]
    const claim = { dimension: 'cross_tenant', probe: s.arms[I.probe]! } as const
    const rejects = partitions.map(c => {
      const r = dischargeNegControl(s.p, claim, c)
      assert.ok(!r.ok, JSON.stringify(r))
      return r.reject
    })
    assert.deepEqual(rejects, [
      { reason: '2t_shared_workspace_ambiguous', tier: '2T-1' },
      { reason: '2t_shared_workspace_ambiguous', tier: '2T-2' },
    ])
  })
})
