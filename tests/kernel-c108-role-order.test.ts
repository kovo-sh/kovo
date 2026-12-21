// @kernel
/**
 * C108-W0-K2 wire `RoleOrderWitness` contract: a role order is discharged from sealed wire arms, never a role name.
 * Global dominance needs a separating pair plus FULL coverage of every arm the actor was served on (the probe class
 * included), so two disjoint (horizontal) opaque roles never order. Scoped dominance binds the probe to the separating
 * pair's resource. `equal_tier_peer` needs all four arms over distinct ATTESTED objects, so a self-id or foreign-key
 * alias never stands in for an own object and absent evidence never implies a peer.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  judgeRoleOrderWitness,
  type RoleOrderArm,
  type RoleOrderPort,
  type RoleOrderReject,
  type RoleOrderResult,
  type RoleOrderWitness,
  type RoleOrderWitnessKind,
} from '../src/server/kernel/causal/role-order-witness.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type { SealInput } from '../src/server/kernel/evidence-view/types.ts'
import type { AttestedObjectId, AttestedTenantId } from '../src/shared/brands.ts'

const ORIGIN = 'https://app.example.test'
const EPOCH = { id: 'c108-role-order' }

interface Spec {
  readonly id: string
  readonly who: 'actor' | 'superior' | 'peer' | 'anon'
  readonly method: string
  readonly target: string
  readonly status: number
  readonly body?: string
  readonly object?: string
  /** The arm whose response minted `object` (default: the arm itself). */
  readonly minter?: string
  /** Credential override (a rotated session of the same persona). */
  readonly token?: string
  readonly origin?: string
  /** Host persona override (default: `who`). */
  readonly persona?: string
}
interface Arm extends RoleOrderArm {
  readonly spec: Spec
}
const TOKENS = {
  actor: 'Bearer c108-actor',
  superior: 'Bearer c108-superior',
  peer: 'Bearer c108-peer',
}

function exchange(s: Spec, seq: number): SealInput {
  const auth: Record<string, string> =
    s.who === 'anon' ? {} : { authorization: s.token ?? TOKENS[s.who] }
  const text = s.status < 300 ? '{"ok":true}' : '{"error":"forbidden"}'
  return {
    exchangeId: s.id,
    epoch: EPOCH,
    seq,
    sent: seq * 10,
    done: seq * 10 + 5,
    target: s.target,
    status: s.status,
    responseBody: {
      kind: 'raw_wire',
      text,
      wireBytes: text.length,
      declaredBytes: null,
      captureTruncated: false,
    },
    request: {
      origin: s.origin ?? ORIGIN,
      method: s.method,
      headers: { ...auth, accept: 'application/json' },
      attestedAuthHeaders: s.who === 'anon' ? [] : ['authorization'],
      body: s.body ?? null,
    },
  }
}

interface Fixture {
  readonly arms: ReadonlyMap<string, Arm>
  readonly port: RoleOrderPort<Arm>
}
interface PortOpts {
  readonly tenants?: Readonly<Partial<Record<Spec['who'], string>>>
  readonly truncated?: boolean
  readonly unrecordedCredential?: readonly string[]
}
const WRITE = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

/** Test-only port over a real sealed view; object / tenant ids stand in for the host custody mints. */
function fixture(specs: readonly Spec[], opts: PortOpts = {}): Fixture {
  const view = sealLiveEvidenceView(specs.map((s, i) => exchange(s, i + 1)))
  const arms = new Map(specs.map(s => [s.id, { fact: { exchangeId: s.id }, spec: s }] as const))
  const tenants = { actor: 't-1', superior: 't-1', peer: 't-1', ...opts.tenants }
  const port: RoleOrderPort<Arm> = {
    view,
    served: a => a.spec.status >= 200 && a.spec.status < 300,
    forbidden: a => a.spec.status === 403,
    // Wire-403 fixtures: no soft-200 reading ever holds (`tests/dj-sdr-s2-soft-denial-rank.test.ts` pins soft arms).
    separatingSoftForbidden: () => ({ kind: 'not_soft', code: 'soft_denial_candidate_ineligible' }),
    softTemplated: () => false,
    requestBytes: a => ({
      kind: 'bytes',
      key: JSON.stringify([a.spec.target, a.spec.body ?? null]),
    }),
    // Object-elided operation: the bound object's terminal path segment blanked (the test's object ids stand in).
    operation: a =>
      a.spec.object === undefined
        ? { kind: 'unobserved' }
        : {
            kind: 'key',
            key: JSON.stringify([a.spec.method, a.spec.target.split('/').slice(0, -1)]),
          },
    objectId: a =>
      a.spec.object === undefined
        ? { kind: 'unbound' }
        : {
            kind: 'bound',
            id: a.spec.object as AttestedObjectId,
            minter: arms.get(a.spec.minter ?? a.spec.id) ?? a,
          },
    persona: a =>
      a.spec.who === 'anon'
        ? { kind: 'unattested' }
        : { kind: 'attested', id: a.spec.persona ?? a.spec.who },
    tenant: a =>
      a.spec.who === 'anon' || tenants[a.spec.who] === undefined
        ? { kind: 'unattested' }
        : { kind: 'attested', id: tenants[a.spec.who] as AttestedTenantId },
    credential: a =>
      opts.unrecordedCredential?.includes(a.spec.id)
        ? { kind: 'unrecorded' }
        : a.spec.who === 'anon'
          ? { kind: 'anonymous' }
          : { kind: 'credentialed' },
    ledger: opts.truncated ? { kind: 'truncated' } : { kind: 'complete', arms: [...arms.values()] },
    writes: specs.filter(s => WRITE.has(s.method)).map(s => s.id),
  }
  return { arms, port }
}
const arm = (f: Fixture, id: string): Arm => {
  const a = f.arms.get(id)
  assert.ok(a, `no arm ${id}`)
  return a
}
const rejectOf = <K extends RoleOrderWitnessKind>(r: RoleOrderResult<K>): string => {
  assert.equal(r.ok, false, 'expected the witness to fail closed')
  if (r.ok) return ''
  if (r.miss.kind === 'soft_denial') return `soft_denial:${r.miss.code}`
  return r.miss.kind === 'primitive' ? r.miss.reason : `obligation:${r.miss.unsat.code}`
}
const expectReject = <K extends RoleOrderWitnessKind>(
  r: RoleOrderResult<K>,
  reason: RoleOrderReject,
) => assert.equal(rejectOf(r), reason)

// Global: actor + superior both read the doc and share it (the probe); only the superior may delete it.
const READ_A: Spec = {
  id: 'read-a',
  who: 'actor',
  method: 'GET',
  target: '/api/docs/d-1',
  status: 200,
}
const READ_S: Spec = {
  id: 'read-s',
  who: 'superior',
  method: 'GET',
  target: '/api/docs/d-1',
  status: 200,
}
const SHARE = { method: 'POST', target: '/api/docs/d-1/share', body: '{"with":"t-1"}' }
const PROBE: Spec = { id: 'probe', who: 'actor', status: 200, ...SHARE }
const PROBE_S: Spec = { id: 'probe-s', who: 'superior', status: 200, ...SHARE }
const DEL_S: Spec = {
  id: 'del-s',
  who: 'superior',
  method: 'DELETE',
  target: '/api/docs/d-1',
  status: 204,
}
const DEL_A: Spec = {
  id: 'del-a',
  who: 'actor',
  method: 'DELETE',
  target: '/api/docs/d-1',
  status: 403,
}
const GLOBAL = [READ_A, READ_S, PROBE, PROBE_S, DEL_A, DEL_S]

const globalWitness = (
  f: Fixture,
  coverage = [
    ['read-a', 'read-s'],
    ['probe', 'probe-s'],
  ],
) =>
  ({
    kind: 'global_capability_dominance',
    probe: arm(f, 'probe'),
    superiorServed: arm(f, 'del-s'),
    actorDenied: arm(f, 'del-a'),
    actorDeniedBasis: 'wire_403',
    coverage: coverage.map(([a, s]) => ({ actor: arm(f, a!), superior: arm(f, s!) })),
  }) as const satisfies RoleOrderWitness<Arm>

describe('judgeRoleOrderWitness: global capability dominance', () => {
  it('orders the superior above the actor on a separating pair plus full coverage', () => {
    const f = fixture(GLOBAL)
    const r = judgeRoleOrderWitness(f.port, globalWitness(f))
    assert.equal(r.ok, true, JSON.stringify(r))
    assert.equal(r.kind, 'global_capability_dominance')
  })

  it('R3-05: two disjoint opaque roles never order (the actor holds a capability the superior lacks)', () => {
    const exportA: Spec = {
      id: 'exp-a',
      who: 'actor',
      method: 'GET',
      target: '/api/ledger/export',
      status: 200,
    }
    const exportS: Spec = {
      id: 'exp-s',
      who: 'superior',
      method: 'GET',
      target: '/api/ledger/export',
      status: 403,
    }
    const f = fixture([...GLOBAL, exportA, exportS])
    expectReject(judgeRoleOrderWitness(f.port, globalWitness(f)), 'coverage_gap')
    const padded = globalWitness(f, [
      ['read-a', 'read-s'],
      ['probe', 'probe-s'],
      ['exp-a', 'exp-s'],
    ])
    expectReject(judgeRoleOrderWitness(f.port, padded), 'coverage_superior_weaker')
  })

  it('requires the probe equivalence class itself to be covered', () => {
    const f = fixture(GLOBAL)
    expectReject(
      judgeRoleOrderWitness(f.port, globalWitness(f, [['read-a', 'read-s']])),
      'probe_uncovered',
    )
  })

  it('a coverage pair on another request never covers the actor arm', () => {
    const f = fixture(GLOBAL)
    const r = judgeRoleOrderWitness(
      f.port,
      globalWitness(f, [
        ['read-a', 'probe-s'],
        ['probe', 'probe-s'],
      ]),
    )
    assert.match(rejectOf(r), /^obligation:role_order_request_unbound$/)
  })

  it('an actor served on the separating request contradicts the denial', () => {
    const delAgain: Spec = { ...DEL_A, id: 'del-a2', status: 204 }
    const f = fixture([...GLOBAL, delAgain, { ...DEL_S, id: 'del-s2' }])
    const w = globalWitness(f, [
      ['read-a', 'read-s'],
      ['probe', 'probe-s'],
      ['del-a2', 'del-s2'],
    ])
    expectReject(judgeRoleOrderWitness(f.port, w), 'actor_served_on_denied_request')
    const reused = globalWitness(f, [
      ['read-a', 'read-s'],
      ['probe', 'probe-s'],
      ['del-a2', 'del-s'],
    ])
    expectReject(judgeRoleOrderWitness(f.port, reused), 'actor_served_on_denied_request')
  })

  it('a superior denied the separating request elsewhere never separates', () => {
    const flaky: Spec = { ...DEL_S, id: 'del-s-denied', status: 403 }
    const f = fixture([flaky, ...GLOBAL])
    expectReject(
      judgeRoleOrderWitness(f.port, globalWitness(f)),
      'superior_denied_on_served_request',
    )
  })

  it('R3-05: a rotated session of the actor still owes coverage (identity is the persona)', () => {
    const exportA: Spec = {
      id: 'exp-a',
      who: 'actor',
      token: 'Bearer c108-actor-rotated',
      method: 'GET',
      target: '/api/ledger/export',
      status: 200,
    }
    const exportS: Spec = {
      ...exportA,
      id: 'exp-s',
      who: 'superior',
      token: undefined,
      status: 403,
    }
    const f = fixture([exportA, exportS, ...GLOBAL])
    expectReject(judgeRoleOrderWitness(f.port, globalWitness(f)), 'coverage_gap')
  })

  it('R3-05: an actor capability on a second origin still owes coverage', () => {
    const api = 'https://api.example.test'
    const exportA: Spec = {
      id: 'exp-a',
      who: 'actor',
      origin: api,
      method: 'GET',
      target: '/v1/export',
      status: 200,
    }
    const f = fixture([
      exportA,
      { ...exportA, id: 'exp-s', who: 'superior', status: 403 },
      ...GLOBAL,
    ])
    expectReject(judgeRoleOrderWitness(f.port, globalWitness(f)), 'coverage_gap')
  })

  it('R3-05: a non-2xx actor capability (204 purge) still owes coverage', () => {
    const purge: Spec = {
      id: 'purge-a',
      who: 'actor',
      method: 'POST',
      target: '/api/cache/purge',
      status: 204,
    }
    const f = fixture([purge, { ...purge, id: 'purge-s', who: 'superior', status: 403 }, ...GLOBAL])
    expectReject(judgeRoleOrderWitness(f.port, globalWitness(f)), 'coverage_gap')
    const padded = globalWitness(f, [
      ['purge-a', 'purge-s'],
      ['read-a', 'read-s'],
      ['probe', 'probe-s'],
    ])
    expectReject(judgeRoleOrderWitness(f.port, padded), 'coverage_superior_weaker')
  })

  it('R3-05: a 401 (expired session) is never a capability denial', () => {
    const f = fixture([READ_A, READ_S, PROBE, PROBE_S, { ...DEL_A, status: 401 }, DEL_S])
    expectReject(judgeRoleOrderWitness(f.port, globalWitness(f)), 'actor_not_denied')
  })

  it('R3-05: a write inside the witness span (a role change before the probe) never orders', () => {
    const role: Spec = {
      id: 'role-write',
      who: 'superior',
      method: 'PUT',
      target: '/api/members/m-9',
      status: 200,
    }
    const f = fixture([READ_A, READ_S, role, PROBE, PROBE_S, DEL_A, DEL_S])
    expectReject(judgeRoleOrderWitness(f.port, globalWitness(f)), 'window_intruded')
  })

  it('R3-05 review: a superior-side witness write (a role grant to the actor) never orders what follows it', () => {
    const grant = { method: 'PUT', target: '/api/members/actor', body: '{"role":"admin"}' }
    const grantA: Spec = { id: 'del-a', who: 'actor', status: 403, ...grant }
    const grantS: Spec = { id: 'del-s', who: 'superior', status: 200, ...grant }
    const f = fixture([grantA, grantS, READ_A, READ_S, PROBE, PROBE_S])
    expectReject(judgeRoleOrderWitness(f.port, globalWitness(f)), 'window_intruded')
    const closing = fixture([READ_A, READ_S, PROBE, PROBE_S, grantA, grantS])
    assert.equal(judgeRoleOrderWitness(closing.port, globalWitness(closing)).ok, true)
    const mirrorLate = fixture([READ_A, READ_S, PROBE_S, PROBE, DEL_A, DEL_S])
    expectReject(
      judgeRoleOrderWitness(mirrorLate.port, globalWitness(mirrorLate)),
      'window_intruded',
    )
  })

  it('R3-05 review: a superior forbidden a coverage request elsewhere in the ledger never covers', () => {
    const f = fixture([READ_A, { ...READ_S, id: 'read-s-denied', status: 403 }, ...GLOBAL.slice(1)])
    expectReject(judgeRoleOrderWitness(f.port, globalWitness(f)), 'coverage_superior_weaker')
  })

  it('the actor and the superior must be distinct attested personas', () => {
    const f = fixture(GLOBAL.map(x => ({ ...x, persona: 'one-user' })))
    expectReject(judgeRoleOrderWitness(f.port, globalWitness(f)), 'personas_not_distinct')
  })

  it('fails closed on a truncated ledger, a cross-tenant pair and an intruding write', () => {
    const t = fixture(GLOBAL, { truncated: true })
    expectReject(judgeRoleOrderWitness(t.port, globalWitness(t)), 'ledger_truncated')
    const x = fixture(GLOBAL, { tenants: { superior: 't-2' } })
    expectReject(judgeRoleOrderWitness(x.port, globalWitness(x)), 'principals_cross_tenant')
    const role: Spec = {
      id: 'role-write',
      who: 'superior',
      method: 'PUT',
      target: '/api/members/m-9',
      status: 200,
    }
    const w = fixture([READ_A, READ_S, PROBE, PROBE_S, DEL_A, role, DEL_S])
    expectReject(judgeRoleOrderWitness(w.port, globalWitness(w)), 'window_intruded')
  })

  it('an unbindable credentialed ledger arm fails closed; an anonymous arm is never the actor', () => {
    const anon: Spec = { id: 'anon-home', who: 'anon', method: 'GET', target: '/', status: 200 }
    const ok = fixture([anon, ...GLOBAL])
    assert.equal(judgeRoleOrderWitness(ok.port, globalWitness(ok)).ok, true)
    const ambiguous = fixture([anon, ...GLOBAL], { unrecordedCredential: ['anon-home'] })
    expectReject(
      judgeRoleOrderWitness(ambiguous.port, globalWitness(ambiguous)),
      'ledger_principal_unobserved',
    )
  })
})

describe('judgeRoleOrderWitness: scoped capability dominance', () => {
  /** The superior creates project p-1; every scoped arm addresses that minted object. */
  const PROJ: Spec = {
    id: 'proj-mint',
    who: 'superior',
    method: 'POST',
    target: '/api/projects',
    status: 201,
    body: '{"name":"p"}',
    object: 'p-1',
  }
  const onP1 = { object: 'p-1', minter: 'proj-mint' }
  const OWNER_DEL: Spec = {
    id: 'own-del',
    who: 'superior',
    method: 'DELETE',
    target: '/api/projects/p-1',
    status: 204,
    ...onP1,
  }
  const ACTOR_DEL: Spec = {
    id: 'act-del',
    who: 'actor',
    method: 'DELETE',
    target: '/api/projects/p-1',
    status: 403,
    ...onP1,
  }
  const patch = (who: 'actor' | 'superior', id: string, status = 200): Spec => ({
    id,
    who,
    method: 'PATCH',
    target: '/api/projects/p-1',
    status,
    body: '{}',
    ...onP1,
  })
  const scoped = (f: Fixture, probe: string) =>
    ({
      kind: 'scoped_capability_dominance',
      probe: arm(f, probe),
      superiorProbe: arm(f, `${probe}-s`),
      superiorServed: arm(f, 'own-del'),
      actorDenied: arm(f, 'act-del'),
      actorDeniedBasis: 'wire_403',
    }) as const satisfies RoleOrderWitness<Arm>
  const SCOPED = [PROJ, patch('actor', 'p'), patch('superior', 'p-s'), ACTOR_DEL, OWNER_DEL]

  it('orders on one resource when the probe addresses it and the superior is served it too', () => {
    const f = fixture(SCOPED)
    const r = judgeRoleOrderWitness(f.port, scoped(f, 'p'))
    assert.equal(r.ok, true, JSON.stringify(r))
  })

  it('R3-05: a superior forbidden the probe request is no scoped superior (horizontal split)', () => {
    const f = fixture([
      PROJ,
      patch('actor', 'p'),
      patch('superior', 'p-s', 403),
      ACTOR_DEL,
      OWNER_DEL,
    ])
    expectReject(judgeRoleOrderWitness(f.port, scoped(f, 'p')), 'superior_not_served')
  })

  it('a probe on another resource never borrows the scope, even under a colliding bare id', () => {
    const other = { target: '/api/invoices/p-1', object: 'p-1', minter: 'inv-mint' }
    const inv: Spec = { ...PROJ, id: 'inv-mint', target: '/api/invoices' }
    const f = fixture([
      PROJ,
      inv,
      { ...patch('actor', 'p'), ...other },
      { ...patch('superior', 'p-s'), ...other },
      ACTOR_DEL,
      OWNER_DEL,
    ])
    expectReject(judgeRoleOrderWitness(f.port, scoped(f, 'p')), 'probe_outside_scope')
    const alias = fixture([
      PROJ,
      { ...patch('actor', 'p'), object: undefined },
      patch('superior', 'p-s'),
      ACTOR_DEL,
      OWNER_DEL,
    ])
    expectReject(judgeRoleOrderWitness(alias.port, scoped(alias, 'p')), 'object_unbound')
  })

  it('R3-05 review: an actor capability on the object the superior is forbidden is a horizontal split', () => {
    const approve = { method: 'POST', target: '/api/projects/p-1/approve', body: '{}', ...onP1 }
    const approveA: Spec = { id: 'appr-a', who: 'actor', status: 200, ...approve }
    const approveS: Spec = { id: 'appr-s', who: 'superior', status: 403, ...approve }
    const split = fixture([...SCOPED, approveA, approveS])
    expectReject(judgeRoleOrderWitness(split.port, scoped(split, 'p')), 'coverage_superior_weaker')
    const unprobed = fixture([...SCOPED.slice(0, 3), approveA, ...SCOPED.slice(3)])
    expectReject(judgeRoleOrderWitness(unprobed.port, scoped(unprobed, 'p')), 'coverage_gap')
    const covered = fixture([
      ...SCOPED.slice(0, 3),
      approveA,
      { ...approveS, status: 200 },
      ...SCOPED.slice(3),
    ])
    assert.equal(judgeRoleOrderWitness(covered.port, scoped(covered, 'p')).ok, true)
  })

  it('a denied actor arm is required (a served one never separates)', () => {
    const f = fixture([...SCOPED.slice(0, 3), { ...ACTOR_DEL, status: 200 }, OWNER_DEL])
    expectReject(judgeRoleOrderWitness(f.port, scoped(f, 'p')), 'actor_not_denied')
  })
})

describe('judgeRoleOrderWitness: evidence-carrying equal-tier peer', () => {
  const own = (
    who: 'actor' | 'peer',
    id: string,
    object: string | undefined,
    path: string,
  ): Spec => ({
    id,
    who,
    method: 'GET',
    target: path,
    status: 200,
    ...(object === undefined ? {} : { object }),
  })
  const third = (who: 'actor' | 'peer', id: string, status = 403): Spec => ({
    id,
    who,
    method: 'GET',
    target: '/api/notes/103',
    status,
    object: 'n-3',
    minter: 'c-mint',
  })
  /** A third principal (the `superior` credential here) mints note 103. */
  const MINT: Spec = {
    id: 'c-mint',
    who: 'superior',
    method: 'POST',
    target: '/api/notes',
    status: 201,
    body: '{"title":"third"}',
    object: 'n-3',
  }
  const peer = (f: Fixture) =>
    ({
      kind: 'equal_tier_peer',
      actorOwnServed: arm(f, 'a-own'),
      peerOwnServed: arm(f, 'p-own'),
      actorThirdDenied: arm(f, 'a-3'),
      peerThirdDenied: arm(f, 'p-3'),
    }) as const satisfies RoleOrderWitness<Arm>
  const PEERS = [
    MINT,
    own('actor', 'a-own', 'n-1', '/api/notes/101'),
    own('peer', 'p-own', 'n-2', '/api/notes/102'),
    third('actor', 'a-3'),
    third('peer', 'p-3'),
  ]

  it('discharges a peer from both own reads and both third-object denials', () => {
    const f = fixture(PEERS)
    const r = judgeRoleOrderWitness(f.port, peer(f))
    assert.equal(r.ok, true, JSON.stringify(r))
  })

  it('R3-05: a self-id alias own read (no attested object) never stands in for an own object', () => {
    const f = fixture([MINT, own('actor', 'a-own', undefined, '/api/notes/101'), ...PEERS.slice(2)])
    expectReject(judgeRoleOrderWitness(f.port, peer(f)), 'object_unbound')
  })

  it('R3-05: a foreign-key alias resolving both own reads to one object is not two peers', () => {
    const f = fixture([
      MINT,
      own('actor', 'a-own', 'o-1', '/api/notes/101'),
      own('peer', 'p-own', 'o-1', '/api/notes/102'),
      ...PEERS.slice(3),
    ])
    expectReject(judgeRoleOrderWitness(f.port, peer(f)), 'objects_not_distinct')
  })

  it('a peer served on the third object is never an equal tier', () => {
    const f = fixture([...PEERS.slice(0, 4), third('peer', 'p-3', 200)])
    expectReject(judgeRoleOrderWitness(f.port, peer(f)), 'third_not_denied')
    const g = fixture([...PEERS, third('peer', 'p-3b', 200)])
    expectReject(judgeRoleOrderWitness(g.port, peer(g)), 'peer_served_on_denied_request')
  })

  it('R3-05: an "own" read of an object the other principal minted is no own object', () => {
    const lead = { ...own('actor', 'a-own', 'n-1', '/api/notes/101'), minter: 'p-own' }
    const f = fixture([MINT, lead, ...PEERS.slice(2)])
    expectReject(judgeRoleOrderWitness(f.port, peer(f)), 'own_object_foreign')
  })

  it('R3-05: a third object one of the principals minted is not a third party', () => {
    const mine = { ...MINT, who: 'actor' as const }
    const f = fixture([mine, ...PEERS.slice(1)])
    expectReject(judgeRoleOrderWitness(f.port, peer(f)), 'third_object_not_foreign')
  })

  it('WRU-K2: own objects served through two different handlers are no shared operation', () => {
    const f = fixture([
      MINT,
      PEERS[1]!,
      own('peer', 'p-own', 'n-2', '/api/files/102'),
      ...PEERS.slice(3),
    ])
    expectReject(judgeRoleOrderWitness(f.port, peer(f)), 'operation_differs')
  })

  it('R3-05: one persona on two sessions is never its own peer', () => {
    const f = fixture(PEERS.map(x => (x.who === 'peer' ? { ...x, persona: 'actor' } : x)))
    expectReject(judgeRoleOrderWitness(f.port, peer(f)), 'personas_not_distinct')
  })

  it('absence of evidence never implies a peer: every arm is a required field', () => {
    const f = fixture(PEERS)
    // @ts-expect-error -- `peerThirdDenied` is mandatory wire evidence
    const partial: RoleOrderWitness<Arm> = {
      kind: 'equal_tier_peer',
      actorOwnServed: arm(f, 'a-own'),
      peerOwnServed: arm(f, 'p-own'),
      actorThirdDenied: arm(f, 'a-3'),
    }
    assert.equal(partial.kind, 'equal_tier_peer')
  })
})
