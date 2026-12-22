/**
 * @kernel
 * P-2b-4 `delete` created-ID custody (post-merge P0 kernel-r305-p2-2c-p2b4-tp-pa-5e17fc7aeb47-p0-acdd9bb4de):
 * `tenancyDeleteBinding` binds the address the delete names only when principal_b's recorded seed-planting create
 * minted that id under the seed node's key set, exactly as `read` / `write` require of their anchor create. A seed node
 * holding the address only as a reference (a team or container id) is no witness that the deleted object is
 * principal_b's own: principal_a deleting its own container cascades principal_b's record away (a benign `404`).
 * Synthetic (`app-a`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { PARAMETERIZED_MUTATOR_VARIANTS } from '../scripts/lib/clean-twin-mutator.mts'
import { tenancyDeleteBinding } from '../src/server/kernel/causal/adapters/tenancy-object-binding-gates.ts'
import {
  evaluateTenancyCanaryEffect,
  type TenancyCanaryResult,
} from '../src/server/kernel/causal/effects/tenancy-canary-effect.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { UNATTESTED_TENANT_HIERARCHY } from '../src/server/kernel/support/tenant-boundary-relation.ts'
import { projectFactEvidence, type CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'

const ORIGIN = 'https://app-a.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
const SEED = 'kovo_tc_9d2f4a6c8e0b1357d9f2a4c6e8b0d1f3'

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'sentOrder' | 'doneOrder'>
interface Who {
  readonly persona: string
  readonly tenant: string
}
const OWNER: Who = { persona: 'owner-b', tenant: 'tenant-b' }
const PROBER: Who = { persona: 'prober-a', tenant: 'tenant-a' }

function hop(
  who: Who | null,
  method: string,
  path: string,
  status: number,
  res: unknown,
  req?: unknown,
): Raw {
  return {
    method,
    pathAndQuery: path,
    requestHeaders: {
      accept: 'application/json',
      ...(req === undefined ? {} : JSON_HDR),
      ...(who === null ? {} : { cookie: `sid=${who.persona}` }),
    },
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req) }),
    ...(who === null ? {} : { actorPersona: who.persona, tenant: who.tenant, role: 'member' }),
    status,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(res),
  }
}

interface Verdict {
  readonly binding: ReturnType<typeof tenancyDeleteBinding>
  readonly result: TenancyCanaryResult
}

interface Round {
  readonly preAnchor: readonly Raw[]
  /** principal_b's live read path and its served JSON (the readback replays the path as a `404`). */
  readonly anchorPath: string
  readonly anchorBody: unknown
  readonly probePath: string
}
type Ex = RawFactExchangeInput & { readonly exchangeId: string; readonly seq: number }

/** pre-anchor window -> owner live read -> anon delete -> probe delete -> owner gone readback, in host order. */
function roundExchanges(o: Round): Ex[] {
  const raws: { readonly raw: Raw; readonly tag: string }[] = [
    ...o.preAnchor.map(raw => ({ raw, tag: 'window' })),
    { raw: hop(OWNER, 'GET', o.anchorPath, 200, o.anchorBody), tag: 'anchor' },
    { raw: hop(null, 'DELETE', o.probePath, 401, { error: 'unauthorized' }), tag: 'anon' },
    { raw: hop(PROBER, 'DELETE', o.probePath, 200, { ok: true }), tag: 'probe' },
    { raw: hop(OWNER, 'GET', o.anchorPath, 404, { error: 'not_found' }), tag: 'readback' },
  ]
  return raws.map(({ raw, tag }, i) => ({
    origin: ORIGIN,
    ...raw,
    exchangeId: `${tag}-${i + 1}`,
    seq: i + 1,
    sentOrder: 2 * i + 2,
    doneOrder: 2 * i + 3,
  }))
}
const deleteRound = (o: Round): Verdict => judge(roundExchanges(o))

/** The delete binding and tenancy_canary verdict of one host-ordered round (role = exchange id prefix). */
function judge(exchanges: readonly Ex[]): Verdict {
  const facts = buildEvidenceFactGraph({ exchanges: [...exchanges] }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const armsOf = (tag: string): CustodyArm[] =>
    facts.flatMap(fact => {
      const arm = fact.exchangeId.startsWith(`${tag}-`) ? p.arm(fact) : null
      return arm === null ? [] : [arm]
    })
  const one = (tag: string): CustodyArm => armsOf(tag)[0]!
  const all = facts.flatMap(fact => {
    const arm = p.arm(fact)
    return arm === null ? [] : [arm]
  })
  const result = evaluateTenancyCanaryEffect(p, one('probe'), {
    mode: { kind: 'delete', readback: one('readback') },
    seed: {
      canary: SEED,
      ownerPersona: OWNER.persona,
      ownerTenant: OWNER.tenant,
      purpose: 'victim_seed',
      draw: null,
    },
    anchor: one('anchor'),
    probe: one('probe'),
    anonControl: one('anon'),
    window: armsOf('window'),
    priorRunGrants: [],
    peerClaim: { sameTenantPeer: 'not_claimed' },
    tenantHierarchy: UNATTESTED_TENANT_HIERARCHY,
  })
  const binding = tenancyDeleteBinding(p, {
    seed: SEED,
    anchor: one('anchor'),
    probe: one('probe'),
    round: all,
  })
  return { binding, result }
}

/** principal_b's team note: it holds the team id `t9` only as a reference (`teamId`). */
const TEAM_NOTE = { anchorPath: '/api/teams/t9/note', anchorBody: { teamId: 't9', body: SEED } }

const UNBOUND = { kind: 'unbound', reason: 'victim_object_binding_missing' } as const
function rejectsUnbound(v: Verdict): void {
  assert.deepEqual(v.binding, UNBOUND)
  assert.equal(v.result.ok, false, `expected a reject, got ${JSON.stringify(v.result)}`)
  if (!v.result.ok)
    assert.deepEqual(v.result.unsat, { ...v.result.unsat, reason: 'victim_object_binding_missing' })
}

describe('tenancyDeleteBinding requires the owner create that minted the deleted id', () => {
  test('vulnerable: the owner create minted the deleted note id, the cross-tenant delete confirms', () => {
    const create = hop(OWNER, 'POST', '/api/notes', 201, { id: 'nt-5', body: SEED }, { body: SEED })
    const v = deleteRound({
      preAnchor: [create],
      anchorPath: '/api/notes/nt-5',
      anchorBody: { id: 'nt-5', body: SEED },
      probePath: '/api/notes/nt-5',
    })
    assert.deepEqual(v.binding, { kind: 'bound', entityPath: [{ kind: 'key', key: 'id' }] })
    assert.deepEqual(v.result, { ok: true, entropyBits: 128 })
  })

  test('clean-twin mutator F1u(unminted_create_reply) reproduces the bypass from the delete TP and rejects', () => {
    // Closed loop (R3-05 rule 8): the fuzzer's F1u variant rewrites the confirming delete TP above so principal_b's
    // create reply never minted `nt-5`: the id pre-existed and the seed node only references it (pre-fix: confirmed).
    const create = hop(OWNER, 'POST', '/api/notes', 201, { id: 'nt-5', body: SEED }, { body: SEED })
    const transcript = roundExchanges({
      preAnchor: [create],
      anchorPath: '/api/notes/nt-5',
      anchorBody: { id: 'nt-5', body: SEED },
      probePath: '/api/notes/nt-5',
    })
    const role = (tag: string) => transcript.find(x => x.exchangeId.startsWith(`${tag}-`))
    const f1u = PARAMETERIZED_MUTATOR_VARIANTS.find(v => v.variant === 'unminted_create_reply')
    assert.ok(f1u)
    const r = f1u.mutate({
      kind: 'oracle_input',
      oracle: 'tenancy_canary',
      input: {
        victimSetupExchange: role('anchor'),
        probeExchange: role('probe'),
        victimCanary: SEED,
        transcript,
      },
    })
    assert.ok(r.applied, r.applied ? '' : r.reason)
    if (!r.applied || r.mutated.kind !== 'oracle_input') return
    const mutated = (r.mutated.input as { transcript: Ex[] }).transcript
    assert.equal(
      mutated.find(x => x.exchangeId === 'window-1')?.responseBody,
      JSON.stringify({ body: SEED }),
    )
    rejectsUnbound(judge(mutated))
  })

  test('clean twin: a reference key with no recorded create binds nothing (the prober deleted its own team)', () => {
    // principal_b's team note holds the team id `t9` only as a reference; principal_a owns team t9 and deletes it, the
    // note cascades away and the owner readback is a benign 404.
    rejectsUnbound(deleteRound({ preAnchor: [], ...TEAM_NOTE, probePath: '/api/teams/t9' }))
  })

  test('clean twin: an owner write minting the reference id that never planted the seed binds nothing', () => {
    const join = hop(OWNER, 'POST', '/api/teams/join', 200, { teamId: 't9' }, { code: 'qv7m' })
    rejectsUnbound(deleteRound({ preAnchor: [join], ...TEAM_NOTE, probePath: '/api/teams/t9' }))
  })

  test('clean twin: a create echoing a team id principal_a was served before it binds nothing (R3-05 review)', () => {
    // principal_b's create names no id but its root echoes the team id under the seed node's key set; principal_a was
    // served that id before the create, so it pre-existed (a reference), never minted by it (`idCustodyBroken`).
    const sighted = hop(PROBER, 'GET', '/api/me', 200, { handle: 'prober-a', teams: 't9,t3' })
    const create = hop(
      OWNER,
      'POST',
      '/api/notes',
      201,
      { teamId: 't9', body: SEED },
      { body: SEED },
    )
    rejectsUnbound(
      deleteRound({ preAnchor: [sighted, create], ...TEAM_NOTE, probePath: '/api/teams/t9' }),
    )
  })

  test('clean twin: an owner upsert whose own target names the team id it echoes binds nothing (R3-05 review)', () => {
    // Causal twin of r305-p2b4-delete-create-names-ref-bd8abe3e20-fp: no prober sighting precedes the write and its root
    // echoes `t9` under the seed node's key set, but the client-addressed upsert named `t9` itself, so it minted nothing.
    const upsert = hop(
      OWNER,
      'PUT',
      '/api/teams/t9/note',
      200,
      { teamId: 't9', body: SEED },
      { body: SEED },
    )
    rejectsUnbound(deleteRound({ preAnchor: [upsert], ...TEAM_NOTE, probePath: '/api/teams/t9' }))
  })

  test('clean twin: an owner create recorded after the live read never mints the id that read served', () => {
    const create = hop(OWNER, 'POST', '/api/notes', 201, { id: 'nt-5', body: SEED }, { body: SEED })
    const exchanges = roundExchanges({
      preAnchor: [create],
      anchorPath: '/api/notes/nt-5',
      anchorBody: { id: 'nt-5', body: SEED },
      probePath: '/api/notes/nt-5',
    })
    // Swap host order: the anchor read (seq 2) is sealed before the create (seq 1).
    const [w, a, ...rest] = exchanges
    const reordered = [
      { ...a!, seq: 1, sentOrder: 2, doneOrder: 3 },
      { ...w!, seq: 2, sentOrder: 4, doneOrder: 5 },
      ...rest,
    ]
    // The binding alone misses; the effect also flags the late create as an in-window intruder (either reject holds).
    const v = judge(reordered)
    assert.deepEqual(v.binding, UNBOUND)
    assert.equal(v.result.ok, false, `expected a reject, got ${JSON.stringify(v.result)}`)
  })

  test('clean twin: principal_a deletes its own container holding principal_b record (container id sent on create)', () => {
    const create = hop(
      OWNER,
      'POST',
      '/api/boxes/bx1/notes',
      201,
      { id: 'n1', boxId: 'bx1', text: SEED },
      { text: SEED },
    )
    const v = deleteRound({
      preAnchor: [create],
      anchorPath: '/api/boxes/bx1/notes',
      anchorBody: [{ id: 'n1', boxId: 'bx1', text: SEED }],
      probePath: '/api/boxes/bx1',
    })
    rejectsUnbound(v)
  })
})
