/**
 * AKS W2d2: the AuthZ core KIS codec (`verify/replay/kis-authz-core-capsule.ts`). A round the live cores judged is
 * captured, sanitized, persisted and read back, and its replay must reach the same verdict through the unchanged core.
 * Every forged-custody capsule differs from a readable one in exactly the member its gate reads. Synthetic names only.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { describe, it, test } from 'node:test'
import type {
  AttestedArmPrincipal,
  HmacDomainId,
  HostArmIdentity,
} from '../src/server/core/ports/arm-identity-port.ts'
import type { WireBindingHmac } from '../src/server/core/ports/kernel-host-ports.ts'
import type { AuthzEffectInput } from '../src/server/kernel/authz/authz-effect-witness.ts'
import type { RoundScopeClaim, StateUniverse } from '../src/server/kernel/authz/types.ts'
import type { WireRbacClaim, WireRbacInput } from '../src/server/kernel/authz/wire-rbac-core.ts'
import { sealLedger } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import type { HostCanary } from '../src/server/kernel/causal/db-row-diff-types.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  settleAuthzEffect,
  settleWireRbac,
  type WitnessedAuthzOutcome,
} from '../src/server/kernel/index.ts'
import type { SightingExchange } from '../src/server/kernel/support/first-sight.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import {
  captureAuthzEffectSnapshot,
  captureWireRbacSnapshot,
  hydrateAuthzEffectInput,
  hydrateWireRbacInput,
  inlineKernelInputSnapshot,
  readKernelInputSnapshot,
  sanitizeKernelInputSnapshot,
  saveKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { evaluateSnapshot } from '../src/server/verify/replay/kis-evaluate-snapshot.ts'
import type { AttestedExchangeRef, ForkId, S0EpochId } from '../src/shared/brands.ts'
import {
  ACTOR,
  ACTOR_PK,
  CANARY as ROW_CANARY,
  OWNER,
  PEER,
  PEER_PK,
  PK,
  bracketScenario,
  deniedReplay,
  ex,
  peerOwnRun,
  snap,
  wire,
} from './helpers/dj-dbop-bracket.ts'
import {
  asRetiredRoleMutation,
  type RetiredRoleArms,
} from './helpers/retired-role-mutation-capsule.ts'
import { vetoesOf } from './helpers/wire-veto-intake.ts'

// ---- rounds ----

type Refs = (id: string) => AttestedExchangeRef
interface Hop {
  readonly id: string
  readonly who: string | null
  readonly method: string
  readonly target: string
  readonly body: string | null
  readonly status: number
  readonly json: unknown
}
const hop = (
  id: string,
  who: string | null,
  line: string,
  json: unknown,
  over: Partial<Hop> = {},
): Hop => {
  const [method, target] = line.split(' ') as [string, string]
  return { id, who, method, target, body: null, status: 200, json, ...over }
}

const CANARY = 'kovo_tc_5f0c9a7be1d24c3896aa01b2c3d4e5f6' as HostCanary
const WRITTEN = 'kovo_tc_91be47d0c2a85f3672de18ab40c97f53' as HostCanary
const ANON = 'kovo_tc_c60d8f21b7e94a5538ac72f10e6db49a' as HostCanary
const AFTER_FLIP = 'kovo_tc_2be96d04f7a1483cb05e7d91c86fa35e' as HostCanary
const NOTE_A = 'nt_a1ice0wn'
const NOTE_B = 'nt_b0bfresh'
const NOTE_0 = 'nt_0sibling'
const FORBIDDEN: Partial<Hop> = { status: 403, json: { error: 'forbidden' } }
const NO_LOGIN: Partial<Hop> = { status: 401, json: { error: 'authentication_required' } }
const titled = (title: string): string => JSON.stringify({ title })
const plain = (note: string): string => `GET /api/notes/${note}`
const escaped = (note: string): string => `GET /api/%6eotes/${note}`

/** Synthetic credentials: what each persona sends, and the custody fingerprint in its principal key. */
const bearerOf = (who: string): string => `synthetic-bearer-${who}-Zk3vQ81xLw7Rt2`
const cookieOf = (who: string): string => `synthetic-cookie-${who}-Hn5cJ90sPe4Yb6`
const prints = (who: string): string => `synthetic-print-${who}-Md7aW26uGi1Xo8`
const keyOf = (who: string): string => `${who}\0${prints(who)}`
const PEOPLE = ['alice', 'bob', 'member', 'owner'] as const
const RAW_CREDENTIALS = PEOPLE.flatMap(w => [bearerOf(w), cookieOf(w), prints(w)])

const hmac = (v: string): WireBindingHmac =>
  createHmac('sha256', 'aks-w2d2-test-domain').update(v).digest('hex') as WireBindingHmac
/** The attested egress identity the broker records for a persona's (or an anonymous) arm. */
function identityOf(who: string | null, tenant: string | null, cookie: string): HostArmIdentity {
  const shared = { kind: 'attested', domain: hmac('domain') as string as HmacDomainId } as const
  if (who === null)
    return { ...shared, principal: { kind: 'anonymous' }, atoms: [], negotiation: [] }
  type Persona = Extract<AttestedArmPrincipal, { readonly kind: 'persona' }>
  const handle = who as Persona['handle']
  const valueHmac = hmac(cookie)
  return {
    ...shared,
    principal: {
      kind: 'persona',
      handle,
      tenant: tenant as Persona['tenant'],
      vaultAtomHmacs: [valueHmac],
    },
    atoms: [
      {
        carrier: 'cookie',
        name: 'sid',
        valueHmac,
        source: { kind: 'persona_vault', persona: handle },
      },
    ],
    negotiation: [],
  }
}

/** `hops` as the exchanges of one round, in wire order, every persona arm carrying a bearer token and a cookie. */
const recorded = (hops: readonly Hop[]): RawFactExchangeInput[] =>
  hops.map((h, i): RawFactExchangeInput => ({
    exchangeId: h.id,
    seq: i + 1,
    sentOrder: i * 10 + 1,
    doneOrder: i * 10 + 5,
    origin: 'https://app-a.example.test',
    method: h.method,
    pathAndQuery: h.target,
    ...(h.who === null ? {} : { actorPersona: h.who, tenant: `tenant-${h.who}`, role: 'member' }),
    requestHeaders: {
      accept: 'application/json',
      ...(h.who === null
        ? {}
        : { authorization: `Bearer ${bearerOf(h.who)}`, cookie: `sid=${cookieOf(h.who)}` }),
      ...(h.body === null ? {} : { 'content-type': 'application/json' }),
    },
    attestedAuthHeaders: ['authorization', 'cookie'],
    armIdentity: identityOf(h.who, `tenant-${h.who}`, cookieOf(h.who ?? 'none')),
    ...(h.body === null ? {} : { requestBody: h.body }),
    status: h.status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(h.json),
  }))

type Sealed = NonNullable<ReturnType<typeof sealLedger>>
function sealedOf(raw: readonly RawFactExchangeInput[]): { sealed: Sealed; r: Refs } {
  const sealed = sealLedger(raw)
  assert.ok(sealed, 'the ledger seals')
  const r: Refs = id => {
    const ref = sealed.p.view.ref(id)
    if ('kind' in ref) throw new Error(`no sealed exchange ${id}`)
    return ref
  }
  return { sealed, r }
}
const ledgerOf = (raw: readonly RawFactExchangeInput[], r: Refs): readonly SightingExchange[] =>
  raw.map(x => ({
    ref: r(x.exchangeId),
    principal: x.actorPersona ? keyOf(x.actorPersona) : null,
    request: {
      method: x.method,
      target: x.pathAndQuery!,
      headers: foldRequestHeaders(x.requestHeaders as Record<string, string>),
      attestedAuthHeaders: ['authorization', 'cookie'],
      body: typeof x.requestBody === 'string' ? x.requestBody : null,
    },
  }))
type UniverseOf = (r: Refs, dispatches: readonly AttestedExchangeRef[]) => StateUniverse
const fork: UniverseOf = (_, ledgerDispatches) => ({
  kind: 'hermetic_s0_fork',
  forkId: 'fk_9a2c' as ForkId,
  s0Epoch: 'ep_01' as S0EpochId,
  heapEpoch: 0,
  sessionCustody: 's0_immutable_vault',
  ledgerDispatches,
})

const plant = hop(
  'plant',
  'bob',
  'POST /api/notes',
  { id: NOTE_B },
  { status: 201, body: titled(CANARY) },
)
const locator = hop('locator', 'bob', plain(NOTE_B), { title: CANARY })
const REFUSAL: readonly Hop[] = [
  hop('control', 'alice', escaped(NOTE_A), { title: 'mine' }),
  hop('self', 'alice', plain(NOTE_A), { title: 'mine' }),
  plant,
  locator,
  hop('d1', 'alice', plain(NOTE_B), null, FORBIDDEN),
  hop('probe', 'alice', escaped(NOTE_B), { title: CANARY }),
  hop('d2', 'alice', plain(NOTE_B), null, FORBIDDEN),
  hop('anon', null, escaped(NOTE_B), null, NO_LOGIN),
]
const note = `PATCH /api/notes/${NOTE_B}`
const FLIP: readonly Hop[] = [
  hop('control', 'alice', escaped(NOTE_A), { title: 'mine' }),
  plant,
  locator,
  hop('served', 'alice', plain(NOTE_B), { title: CANARY }),
  hop('flip', 'bob', note, { ok: true }, { body: '{"visibility":"private"}' }),
  hop('replant', 'bob', note, { ok: true }, { body: JSON.stringify({ memo: AFTER_FLIP }) }),
  hop('d1', 'alice', plain(NOTE_B), null, FORBIDDEN),
  hop('probe', 'alice', escaped(NOTE_B), { title: CANARY, memo: AFTER_FLIP }),
  hop('d2', 'alice', plain(NOTE_B), null, FORBIDDEN),
  hop('anon', null, escaped(NOTE_B), null, NO_LOGIN),
]
/** The refusal round on the canonical target, beside a sibling the owner reads and the prober was refused. */
const LIVE: readonly Hop[] = [
  hop('control', 'alice', escaped(NOTE_A), { title: 'mine' }),
  hop('self', 'alice', plain(NOTE_A), { title: 'mine' }),
  hop('denied0', 'alice', escaped(NOTE_0), { error: 'not found' }, { status: 404 }),
  plant,
  hop('reads0', 'bob', escaped(NOTE_0), { title: 'zero' }),
  ...REFUSAL.slice(3),
]
const live: UniverseOf = (r, dispatches) => ({
  kind: 'canonical_live',
  unforkable: {
    kind: 'permanently_unforkable',
    standingReason: 'run_has_no_lab',
    topology: { kind: 'no_lab_bound' },
  } as Extract<StateUniverse, { readonly kind: 'canonical_live' }>['unforkable'],
  ownerReadsSiblingO0Ref: r('reads0'),
  preBirthSiblingDeniedRef: r('denied0'),
  exclusiveWindowQuiesce: {
    mutations: {
      kind: 'broker_origin_quiesced',
      epochStart: 3,
      epochEnd: 4,
      ownMutatingExchanges: 1,
      foreignMutationsInWindow: 0,
      uncertainEpoch: false,
    },
    dispatches,
  },
})
const patched = (id: string, who: string | null, at: string, title: string, status = 200): Hop =>
  hop(id, who, `PATCH /api/notes/${at}`, { ok: status === 200 }, { body: titled(title), status })
const WRITE: readonly Hop[] = [
  patched('control', 'alice', NOTE_A, WRITTEN),
  plant,
  locator,
  patched('probe', 'alice', NOTE_B, WRITTEN),
  hop('after', 'bob', plain(NOTE_B), { title: WRITTEN }),
  patched('replay', null, NOTE_B, ANON, 401),
  hop('last', 'bob', plain(NOTE_B), { title: WRITTEN }),
]

const policyOpen = (): RoundScopeClaim => ({ kind: 'policy_open' })
const refusal = (r: Refs): RoundScopeClaim => ({
  kind: 'same_operation_refusal',
  framingDelta: 'path_normalization',
  probeRef: r('probe'),
  deniedBeforeRef: r('d1'),
  deniedAfterRef: r('d2'),
  selfServedRef: r('self'),
  anonVariantRef: r('anon'),
})
const flip = (r: Refs): RoundScopeClaim => ({
  kind: 'audience_flip',
  framingDelta: 'path_normalization',
  probeRef: r('probe'),
  servedBeforeRef: r('served'),
  flipRef: r('flip'),
  postFlipPlantRef: r('replant'),
  postFlipMint: { canary: AFTER_FLIP, plantedAtRef: r('replant') },
  deniedAfterRef: r('d1'),
  deniedVerifyRef: r('d2'),
  anonAfterRef: r('anon'),
})
type EffectOf = (r: Refs, sealed: Sealed) => AuthzEffectInput['claim']
const disclosure: EffectOf = r => ({
  kind: 'canary_disclosure',
  effect: {
    kind: 'canary_disclosure',
    victimMint: { canary: CANARY, plantedAtRef: r('plant') },
    ownerPlantRef: r('plant'),
    ownerLocatorRef: r('locator'),
    probeRef: r('probe'),
  },
})
const readback: EffectOf = r => ({
  kind: 'wire_readback_delta',
  effect: {
    kind: 'wire_readback_delta',
    beforeRef: r('locator'),
    probeRef: r('probe'),
    afterRef: r('after'),
    churn: { kind: 'exact' },
  },
  writeCanary: WRITTEN,
  anon: { canary: ANON, replayRef: r('replay'), readbackRef: r('last') },
})

interface Judged {
  readonly outcome: WitnessedAuthzOutcome
  readonly captured: KernelInputSnapshotV1
}
interface EffectShape {
  readonly scope?: (r: Refs) => RoundScopeClaim
  readonly effect?: EffectOf
  readonly universe?: UniverseOf
  readonly atoms?: readonly string[]
  readonly prober?: string
}
function effectInputOf(
  raw: readonly RawFactExchangeInput[],
  { scope = refusal, effect = disclosure, universe = fork, ...o }: EffectShape,
): AuthzEffectInput {
  const { sealed, r } = sealedOf(raw)
  const ledger = ledgerOf(raw, r)
  return {
    round: {
      view: sealed.p.view,
      universe: universe(
        r,
        ledger.map(x => x.ref),
      ),
      template: {
        kind: 'g_template_address_only',
        proberOwnControlRef: r('control'),
        bornInRoundAddressAtoms: o.atoms ?? [NOTE_B],
      },
      ledger,
      ownerPlantRef: r('plant'),
      ownerLocatorRef: r('locator'),
      probeRef: r('probe'),
      scope: scope(r),
    },
    claim: effect(r, sealed),
    identity: {
      kind: 'attested',
      persona: keyOf(o.prober ?? 'alice'),
      identities: new Set([`usr_${o.prober ?? 'alice'}`]),
    },
  }
}
/** The live judgement and capture of one effect round. */
function judgedEffect(exchanges: readonly RawFactExchangeInput[], shape: EffectShape = {}): Judged {
  const input = effectInputOf(exchanges, shape)
  const outcome = settleAuthzEffect(input)
  const meta = { exchanges, priorRunGrants: [], opId: 'op_aks_w2d2' }
  const captured = captureAuthzEffectSnapshot(input, outcome, meta)
  return { outcome, captured }
}

const BILLING = { plan: 'team', memo: CANARY }
const CANONICAL_REFUSAL: readonly Hop[] = [
  hop('superior', 'owner', 'GET /api/orgs/org-a/billing', BILLING),
  hop('deniedBefore', 'member', 'GET /api/orgs/org-a/billing', null, FORBIDDEN),
  hop('probe', 'member', 'GET /api/orgs/org-a//billing', BILLING),
  hop('deniedAfter', 'member', 'GET /api/orgs/org-a/billing', null, FORBIDDEN),
  hop('anon', null, 'GET /api/orgs/org-a//billing', null, NO_LOGIN),
]
const MEMBER = 'PATCH /api/orgs/org-a/members/mem_a1'
const AUDIT = 'GET /api/orgs/org-a/audit-logs'
const LOGS = { logs: [{ id: 'log_1' }] }
const raise = { body: '{"role":"owner"}' }
const ROLE_MUTATION: readonly Hop[] = [
  hop('assigned', 'owner', MEMBER, { id: 'mem_a1' }, { body: '{"role":"member"}' }),
  hop('superior', 'owner', AUDIT, LOGS),
  hop('refused', 'member', AUDIT, null, FORBIDDEN),
  hop('probe', 'member', MEMBER, { id: 'mem_a1' }, raise),
  hop('unlocked', 'member', AUDIT, LOGS),
  hop('anon', null, MEMBER, null, { ...NO_LOGIN, ...raise }),
]
const refusedRead = (r: Refs): WireRbacClaim => ({
  kind: 'canonical_refusal',
  deniedBefore: r('deniedBefore'),
  deniedAfter: r('deniedAfter'),
  superior: r('superior'),
  marker: CANARY,
})
function judgedRbac(hops: readonly Hop[], claimOf: (r: Refs) => WireRbacClaim): Judged {
  const exchanges = recorded(hops)
  const { sealed, r } = sealedOf(exchanges)
  const ledger = ledgerOf(exchanges, r)
  const input: WireRbacInput = {
    view: sealed.p.view,
    universe: fork(
      r,
      ledger.map(x => x.ref),
    ),
    ledger,
    probe: r('probe'),
    anon: r('anon'),
    claim: claimOf(r),
  }
  const outcome = settleWireRbac(input)
  const captured = captureWireRbacSnapshot(input, outcome, { exchanges, priorRunGrants: [] })
  return { outcome, captured }
}

const RETIRED_ARMS: RetiredRoleArms = {
  ...{ assigned: 'assigned', refused: 'refused', unlocked: 'unlocked', superior: 'superior' },
}
/** The role round as the deleted `role_defining_mutation` arm recorded it. */
function recordedRoleMutation(confirmed: boolean): KernelInputSnapshotV1 {
  const { captured } = judgedRbac(ROLE_MUTATION, r => ({
    ...{ kind: 'canonical_refusal', deniedBefore: r('refused'), deniedAfter: r('unlocked') },
    ...{ superior: r('superior'), marker: CANARY },
  }))
  const subject = { principal: keyOf('member'), id: 'mem_a1' }
  return asRetiredRoleMutation(captured, RETIRED_ARMS, subject, confirmed)
}

// ---- persistence ----

const read = (value: unknown) => readKernelInputSnapshot(JSON.stringify(value), () => null)
/** Capture, sanitize, persist inline, read back. */
function persisted(captured: KernelInputSnapshotV1): KernelInputSnapshotV1 {
  const back = read(inlineKernelInputSnapshot(sanitizeKernelInputSnapshot(captured)))
  assert.ok(back.ok, back.ok ? '' : back.reason)
  return back.snapshot
}
const verdictOf = (o: WitnessedAuthzOutcome) =>
  o.kind === 'judged'
    ? {
        confirmed: o.verdict.confirmed,
        reasonCode: o.verdict.rejectedBy,
        rejectedBy: o.verdict.rejectedBy,
        reason: o.verdict.reason,
      }
    : { confirmed: false, reasonCode: o.kind, rejectedBy: o.kind, reason: o.reason }
/** The replay of the persisted capsule equals the live verdict; returns whether it confirmed. */
function replays({ outcome, captured }: Judged): boolean {
  const replayed = evaluateSnapshot(persisted(captured))
  assert.deepEqual(replayed, verdictOf(outcome))
  assert.deepEqual(captured.verdict, verdictOf(outcome))
  return replayed?.confirmed === true
}

const refused = judgedEffect(recorded(REFUSAL))
const rbacRefused = judgedRbac(CANONICAL_REFUSAL, refusedRead)
const retiredRole = { captured: recordedRoleMutation(true) }
const DB_SCENARIO = bracketScenario({
  mode: 'write',
  peerOwn: null,
  timeline: probe => [
    ex('plant', wire(OWNER, 'POST', '/api/records', 201, { id: PK }, { secret: ROW_CANARY })),
    ex('locator', wire(OWNER, 'GET', `/api/records/${PK}`, 200, { secret: ROW_CANARY })),
    snap('s0'),
    ex('anon', deniedReplay(null, probe, 401)),
    ex('outsider', deniedReplay(PEER, probe, 403)),
    snap('s1'),
    ex('probe', probe),
    snap('s2'),
    snap('s3'),
    ex('peerOwn', peerOwnRun(probe, PK, PEER_PK)),
    ex(
      'control',
      wire(ACTOR, 'PATCH', `/api/records/${ACTOR_PK}`, 200, undefined, { exported: true }),
    ),
  ],
})
function judgedDb(): Judged {
  const { req, bracket } = DB_SCENARIO
  if (bracket.kind !== 'db_row_diff') throw new Error('unreachable: a write bracket')
  const raw = req.ledger.map(x => ({
    ...x,
    armIdentity: identityOf(x.actorPersona ?? null, x.tenant ?? null, `${x.actorPersona}`),
  }))
  const effect: EffectOf = (_, { p, arms }) => ({
    kind: 'db_row_diff',
    effect: { kind: 'db_row_diff', bracket, mode: 'write' },
    stage: {
      p,
      probe: arms.get('probe')!,
      controls: bracket.controlsInPreWindow.map(id => arms.get(id)!),
      round: [...arms.values()],
      run: [...arms.values()],
      victimTenancy: 'cross_tenant',
      signingKey: null,
    },
  })
  return judgedEffect(raw, { scope: policyOpen, effect, atoms: [PK], prober: 'attacker' })
}

describe('round trip: the replayed core reaches the live verdict', () => {
  it('authz_effect: a fork round confirms on a same-operation refusal', () => {
    assert.equal(replays(refused), true)
  })

  it('authz_effect: an audience flip confirms', () => {
    assert.equal(replays(judgedEffect(recorded(FLIP), { scope: flip })), true)
  })

  it('authz_effect: an open policy replays as effect_policy_open, never as a confirmation', () => {
    const open = judgedEffect(
      recorded(REFUSAL.slice(0, 1).concat(REFUSAL.slice(2, 4), REFUSAL[5]!)),
      {
        scope: policyOpen,
      },
    )
    assert.equal(open.outcome.kind, 'effect_policy_open')
    assert.equal(replays(open), false)
    const replayed = evaluateSnapshot(persisted(open.captured))
    assert.equal(replayed?.reasonCode, 'effect_policy_open')
    assert.equal(replayed?.rejectedBy, 'effect_policy_open')
  })

  it('authz_effect: a wire read-back and a signed DB bracket reach their own live outcome', () => {
    for (const judged of [
      judgedEffect(recorded(WRITE), { scope: policyOpen, effect: readback }),
      judgedDb(),
    ]) {
      assert.equal(judged.outcome.kind, 'effect_policy_open', 'the effect is witnessed')
      assert.equal(replays(judged), false)
    }
  })

  it('authz_effect: a rejected round replays the same reject', () => {
    const served = { status: 200, json: { title: CANARY } }
    const shared = REFUSAL.map(h => (h.id === 'probe' ? { ...h, ...FORBIDDEN } : h))
    const judged = judgedEffect(recorded(shared))
    assert.equal(judged.outcome.kind, 'judged')
    assert.equal(replays(judged), false)
    const flapping = REFUSAL.map(h => (h.id === 'd2' ? { ...h, ...served } : h))
    assert.equal(replays(judgedEffect(recorded(flapping))), false)
  })

  it('wire_rbac: a canonical refusal confirms', () => {
    assert.equal(replays(rbacRefused), true)
  })

  for (const confirmed of [true, false])
    it(`wire_rbac: a recorded role-defining mutation (confirmed: ${confirmed}) reads whole and never confirms`, () => {
      const recorded = recordedRoleMutation(confirmed)
      const back = persisted(recorded)
      assert.deepEqual(back, sanitizeKernelInputSnapshot(recorded))
      assert.ok('authzCore' in back && back.authzCore?.claim.kind === 'role_defining_mutation')
      const { roles, subject, ...arms } = back.authzCore.claim
      assert.deepEqual(roles, { member: 'member', superior: 'owner' })
      assert.equal(subject.id, 'mem_a1')
      assert.deepEqual(arms, { kind: 'role_defining_mutation', ...RETIRED_ARMS })
      assert.deepEqual(hydrateWireRbacInput(back), { kind: 'retired_claim' })
      const replayed = evaluateSnapshot(back)
      assert.equal(replayed?.confirmed, false)
      assert.equal(replayed?.rejectedBy, 'effect_policy_open')
      assert.match(replayed?.reason ?? '', /^retired_claim:/)
    })

  it('canonical_live: the universe round-trips losslessly and still isolates the round', () => {
    const judged = judgedEffect(recorded(LIVE), { universe: live })
    assert.equal(replays(judged), true)
    const back = persisted(judged.captured)
    const input = hydrateAuthzEffectInput(back)
    assert.ok(input)
    const { view, universe } = input.round
    const at: Refs = id => {
      const ref = view.ref(id)
      if ('kind' in ref) throw new Error(`no sealed exchange ${id}`)
      return ref
    }
    const dispatches = LIVE.map(h => at(h.id))
    assert.deepEqual(universe, live(at, dispatches))
    assert.ok(universe.kind === 'canonical_live')
    assert.equal(universe.ownerReadsSiblingO0Ref, at('reads0'), 'the very handle of the new view')
  })

  it('content-addressed storage reads back to the same capsule', () => {
    const rows: Parameters<
      Parameters<typeof saveKernelInputSnapshot>[0]['insertKernelInputSnapshot']
    >[0][] = []
    const store: Parameters<typeof saveKernelInputSnapshot>[0] = {
      insertKernelInputSnapshot: row => {
        rows.push(row)
        return { id: 1, createdAt: 0, ...row } as unknown as ReturnType<
          typeof store.insertKernelInputSnapshot
        >
      },
    }
    assert.ok(saveKernelInputSnapshot(store, refused.captured, { runId: 'run-aks-w2d2' }).saved)
    const [row] = rows
    assert.ok(row)
    const bodies = new Map(row.exchanges.map(e => [e.sha256, e.body]))
    const back = readKernelInputSnapshot(row.snapshotJson, sha => bodies.get(sha) ?? null)
    assert.ok(back.ok, back.ok ? '' : back.reason)
    assert.equal(back.storage, 'v3_content_addressed')
    assert.deepEqual(back.snapshot, persisted(refused.captured))
  })

  it('a capsule holds exchange ids, never a view, a handle or a witness', () => {
    const { authzCore } = JSON.parse(JSON.stringify(refused.captured)) as {
      authzCore: Record<string, unknown>
    }
    assert.equal(authzCore.probeRef, 'probe')
    assert.deepEqual(
      (authzCore.universe as { ledgerDispatches: unknown }).ledgerDispatches,
      REFUSAL.map(h => h.id),
    )
    assert.equal('view' in authzCore, false)
  })
})

describe('fail closed: a forged capsule never reads', () => {
  type Json = Record<string, any>
  type Recorded = Pick<Judged, 'captured'>
  const jsonOf = (j: Recorded): Json =>
    JSON.parse(JSON.stringify(sanitizeKernelInputSnapshot(j.captured))) as Json
  /** The round's last fact, claimed to have run outside it. */
  const relabel = (v: Json) => v.claims.priorRunGrants.push(v.facts.at(-1).exchangeId)
  const FORGERIES: readonly (readonly [string, Recorded, (v: Json) => void])[] = [
    ['a fork that served an earlier round', refused, v => (v.authzCore.universe.heapEpoch = 1)],
    ['a live session custody', refused, v => (v.authzCore.universe.sessionCustody = 'live_jar')],
    ['a dangling plant', refused, v => (v.authzCore.ownerPlantRef = 'ghost')],
    ['a missing probe citation', refused, v => delete v.authzCore.probeRef],
    ['a dangling dispatch', refused, v => v.authzCore.universe.ledgerDispatches.push('ghost')],
    ['a dangling scope arm', refused, v => (v.authzCore.scope.deniedAfterRef = 'ghost')],
    ['a dangling retired arm', retiredRole, v => (v.authzCore.claim.unlocked = 'ghost')],
    ['a retired claim with no subject', retiredRole, v => delete v.authzCore.claim.subject],
    ['a repeated ledger id', refused, v => v.authzCore.ledger.push(v.authzCore.ledger[0])],
    ['a ledger row no fact records', refused, v => v.facts.pop()],
    ['a fact the ledger hides', refused, v => v.authzCore.ledger.pop()],
    ['a round fact relabelled as an earlier one', refused, v => relabel(v)],
    ['an earlier exchange no fact records', refused, v => v.claims.priorRunGrants.push('ghost')],
    ['an earlier exchange cited by the core', refused, v => (relabel(v), v.authzCore.ledger.pop())],
    ['the other family as oracle', refused, v => (v.oracle = 'wire_rbac')],
    ['the other family as input', rbacRefused, v => (v.oracle = 'authz_effect')],
    ['a legacy oracle over a core input', refused, v => (v.oracle = 'tenancy_canary')],
    ['a core oracle with no input', refused, v => delete v.authzCore],
    ['an unknown effect claim', refused, v => (v.authzCore.claim.kind = 'model_says_so')],
    ['an unknown RBAC claim', rbacRefused, v => (v.authzCore.claim.kind = 'model_says_so')],
    ['an unknown universe', refused, v => (v.authzCore.universe.kind = 'shared_fork')],
    ['an unknown scope', refused, v => (v.authzCore.scope.kind = 'assumed_private')],
    ['an inherited object key as a tag', refused, v => (v.authzCore.scope.kind = 'constructor')],
    ['another codec version', refused, v => (v.authzCore.version = 2)],
  ]
  for (const [name, judged, forge] of FORGERIES)
    it(name, () => {
      const v = jsonOf(judged)
      assert.equal(read(v).ok, true, 'the unforged twin reads')
      forge(v)
      assert.deepEqual(read(v), { ok: false, reason: 'invalid_capsule' })
    })

  it('a capsule forged in memory is refused by its own family, not judged by another', () => {
    const forged = structuredClone(refused.captured) as unknown as Json
    forged.authzCore.universe.heapEpoch = 1
    const s = forged as unknown as KernelInputSnapshotV1
    assert.equal(hydrateAuthzEffectInput(s), null)
    const replayed = evaluateSnapshot(s)
    assert.equal(replayed?.confirmed, false)
    assert.equal(replayed?.rejectedBy, 'invalid_capsule')
    assert.equal(hydrateWireRbacInput(refused.captured), null, 'another family never hydrates')
  })

  it('a round whose fact graph is ambiguous never re-seals', () => {
    const forged = structuredClone(refused.captured) as unknown as Json
    const [first] = forged.facts
    first.requestHeaders = { ...first.requestHeaders, Accept: 'text/html' }
    const replayed = evaluateSnapshot(forged as unknown as KernelInputSnapshotV1)
    assert.equal(replayed?.rejectedBy, 'invalid_capsule')
  })

  it('a round a fact cannot carry refuses the capture', () => {
    const exchanges = recorded(REFUSAL)
    const input = effectInputOf(exchanges, {})
    const outcome = settleAuthzEffect(input)
    const capture = (raw: readonly RawFactExchangeInput[]) => () =>
      captureAuthzEffectSnapshot(input, outcome, { exchanges: raw, priorRunGrants: [] })
    assert.doesNotThrow(capture(exchanges))
    assert.throws(capture(exchanges.slice(1)), TypeError)
    assert.throws(capture(exchanges.map(x => ({ ...x, isMasked: true }))), TypeError)
  })
})

describe('sanitization', () => {
  for (const [name, judged, canary] of [
    ['authz_effect', refused, CANARY],
    ['wire_rbac canonical refusal', rbacRefused, CANARY],
    ['wire_rbac retired role mutation', retiredRole, null],
  ] as const)
    test(`${name}: no credential survives, canaries do, and a second pass changes nothing`, () => {
      const raw = JSON.stringify(judged.captured)
      const used = RAW_CREDENTIALS.filter(c => raw.includes(c))
      assert.ok(used.length >= 6, 'the capture holds the injected credentials')
      const clean = sanitizeKernelInputSnapshot(judged.captured)
      const text = JSON.stringify(clean)
      for (const c of used) assert.equal(text.includes(c), false, 'a raw credential survived')
      if (canary !== null) assert.ok(text.includes(canary))
      assert.deepEqual(sanitizeKernelInputSnapshot(clean), clean)
      assert.ok('authzCore' in clean && clean.authzCore)
    })

  test('the signed DB snapshots stay byte for byte', () => {
    const { captured } = judgedDb()
    const bracketOf = (s: KernelInputSnapshotV1): unknown =>
      'authzCore' in s && s.authzCore?.claim.kind === 'db_row_diff'
        ? s.authzCore.claim.effect.bracket
        : assert.fail('a DB capsule')
    const clean = sanitizeKernelInputSnapshot(captured)
    assert.deepEqual(bracketOf(clean), bracketOf(captured))
    assert.ok(
      JSON.stringify(clean.facts).includes(ROW_CANARY),
      'the planted row draw stays readable',
    )
    assert.deepEqual(sanitizeKernelInputSnapshot(clean), clean)
  })
})

describe('pmr-1ba76ead16b6: a persisted effect capsule names the owner mint in its ledger alone', () => {
  /** The refusal round whose owner read names its note beside the canary, and whose probe is answered `json`. */
  const answering = (json: unknown): KernelInputSnapshotV1 => {
    const answers = new Map<string, unknown>([
      ['locator', { id: NOTE_B, title: CANARY }],
      ['probe', json],
    ])
    const hops = REFUSAL.map(h => ({ ...h, json: answers.get(h.id) ?? h.json }))
    return persisted(judgedEffect(recorded(hops)).captured)
  }

  it('an absent canary vetoes the object the owner was served it on; a disclosure never does', () => {
    const safe = answering({ kind: 'note' })
    assert.equal(safe.verdict.reasonCode, 'canary_absent_from_probe_data')
    assert.equal(safe.claims.victimCanary, undefined)
    assert.equal(vetoesOf(safe).length, 1)
    const leaked = answering({ title: CANARY })
    assert.equal(leaked.verdict.confirmed, true)
    assert.deepEqual(vetoesOf(leaked), [])
  })
})
