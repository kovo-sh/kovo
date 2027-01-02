/**
 * @kernel
 * AuthZ kernel W1a (M4): the effect witness (`kernel/authz/authz-effect-witness.ts`) and its object anchor
 * (`kernel/support/object-anchor.ts`). Every rejecting clean twin sits beside a `TP twin:` that differs only in the fact
 * the guard reads. Ledgers are sealed by the production `sealLedger`, so the DB arm shares the round's own view.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it, test } from 'node:test'
import {
  evaluateAuthzEffectWitness,
  type AuthzEffectClaim,
  type AuthzEffectInput,
} from '../src/server/kernel/authz/authz-effect-witness.ts'
import type { RoundScopeClaim } from '../src/server/kernel/authz/types.ts'
import { sealLedger } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import type { HostCanary } from '../src/server/kernel/causal/db-row-diff-types.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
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
  recordCells,
  snap,
  wire,
  type BracketScenario,
} from './helpers/dj-dbop-bracket.ts'

type Who = 'alice' | 'bob' | null
interface Hop {
  readonly id: string
  readonly who: Who
  readonly method: string
  readonly target: string
  readonly body: string | null
  readonly status: number
  readonly json: unknown
  readonly headers?: Readonly<Record<string, string>>
  readonly location?: string
}
const hop = (id: string, who: Who, line: string, json: unknown, over: Partial<Hop> = {}): Hop => {
  const [method, target] = line.split(' ') as [string, string]
  return { id, who, method, target, body: null, status: 200, json, ...over }
}

const CANARY = 'kovo_tc_5f0c9a7be1d24c3896aa01b2c3d4e5f6' as HostCanary
const WRITTEN = 'kovo_tc_91be47d0c2a85f3672de18ab40c97f53' as HostCanary
const ANON = 'kovo_tc_c60d8f21b7e94a5538ac72f10e6db49a' as HostCanary
const NOTE_A = 'nt_a1ice0wn'
const NOTE_B = 'nt_b0bfresh'
const titled = (title: string): string => JSON.stringify({ title })

const plant = hop(
  'plant',
  'bob',
  'POST /api/notes',
  { id: NOTE_B },
  { status: 201, body: titled(CANARY) },
)
const ownerRead = (id: string, title: string): Hop =>
  hop(id, 'bob', `GET /api/notes/${NOTE_B}`, { title })
const READ: readonly Hop[] = [
  hop('control', 'alice', `GET /api/notes/${NOTE_A}`, { title: 'mine' }),
  plant,
  ownerRead('locator', CANARY),
  hop('probe', 'alice', `GET /api/notes/${NOTE_B}`, { title: CANARY }),
]
const patch = (id: string, who: Who, note: string, title: string, status = 200): Hop =>
  hop(id, who, `PATCH /api/notes/${note}`, { ok: status === 200 }, { body: titled(title), status })
const WRITE: readonly Hop[] = [
  patch('control', 'alice', NOTE_A, WRITTEN),
  plant,
  ownerRead('locator', CANARY),
  patch('probe', 'alice', NOTE_B, WRITTEN),
  ownerRead('after', WRITTEN),
  patch('replay', null, NOTE_B, ANON, 401),
  ownerRead('last', WRITTEN),
]
/** `hops` with the named ones edited. */
const edit = (
  hops: readonly Hop[],
  ...edits: readonly (readonly [string, Partial<Hop>])[]
): readonly Hop[] =>
  edits.reduce((all, [id, over]) => all.map(h => (h.id === id ? { ...h, ...over } : h)), hops)
const insertAfter = (hops: readonly Hop[], id: string, extra: Hop): readonly Hop[] =>
  hops.flatMap(h => (h.id === id ? [h, extra] : [h]))

type Refs = (id: string) => AttestedExchangeRef
type Sealed = NonNullable<ReturnType<typeof sealLedger>>
interface Shape {
  readonly atoms?: readonly string[]
  readonly identities?: readonly string[]
  readonly edit?: (input: AuthzEffectInput) => AuthzEffectInput
}

const disclosure =
  (canary: HostCanary = CANARY) =>
  (r: Refs): AuthzEffectClaim => ({
    kind: 'canary_disclosure',
    effect: {
      kind: 'canary_disclosure',
      victimMint: { canary, plantedAtRef: r('plant') },
      ownerPlantRef: r('plant'),
      ownerLocatorRef: r('locator'),
      probeRef: r('probe'),
    },
  })
const delta = (r: Refs): Extract<AuthzEffectClaim, { readonly kind: 'wire_readback_delta' }> => ({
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

/** Seals `raw` once and judges it as one closed fork round whose arms carry the round's own names. */
function judgeLedger(
  raw: readonly RawFactExchangeInput[],
  principalOf: (raw: RawFactExchangeInput) => string | null,
  claim: (r: Refs, sealed: Sealed) => AuthzEffectClaim,
  shape: Shape,
): string {
  const sealed = sealLedger(raw)
  assert.ok(sealed, 'the ledger seals')
  const { view } = sealed.p
  const r: Refs = id => {
    const ref = view.ref(id)
    if ('kind' in ref) throw new Error(`no sealed exchange ${id}`)
    return ref
  }
  const input: AuthzEffectInput = {
    round: {
      view,
      universe: {
        kind: 'hermetic_s0_fork',
        forkId: 'fk_9a2c' as ForkId,
        s0Epoch: 'ep_01' as S0EpochId,
        heapEpoch: 0,
        sessionCustody: 's0_immutable_vault',
        ledgerDispatches: raw.map(x => r(x.exchangeId)),
      },
      template: {
        kind: 'g_template_address_only',
        proberOwnControlRef: r('control'),
        bornInRoundAddressAtoms: shape.atoms ?? [NOTE_B],
      },
      ledger: raw.map(x => ({
        ref: r(x.exchangeId),
        principal: principalOf(x),
        request: {
          method: x.method,
          target: x.pathAndQuery!,
          headers: foldRequestHeaders(x.requestHeaders as Record<string, string>),
          attestedAuthHeaders: ['cookie'],
          body: typeof x.requestBody === 'string' ? x.requestBody : null,
        },
      })),
      ownerPlantRef: r('plant'),
      ownerLocatorRef: r('locator'),
      probeRef: r('probe'),
      scope: { kind: 'policy_open' } satisfies RoundScopeClaim,
    },
    claim: claim(r, sealed),
    identity: {
      kind: 'attested',
      persona: principalOf(raw.find(x => x.exchangeId === 'probe')!) ?? 'none',
      identities: new Set(shape.identities ?? ['usr_alice', 'alice@example.test']),
    },
  }
  const result = evaluateAuthzEffectWitness(shape.edit?.(input) ?? input)
  return result.kind === 'refused' ? result.code : result.kind
}

function judge(
  hops: readonly Hop[],
  claim: (r: Refs) => AuthzEffectClaim = disclosure(),
  shape: Shape = {},
): string {
  const raw = hops.map((h, i): RawFactExchangeInput => ({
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
      ...(h.who === null ? {} : { cookie: `sid=${h.who}` }),
      ...(h.body === null ? {} : { 'content-type': 'application/json' }),
      ...h.headers,
    },
    ...(h.body === null ? {} : { requestBody: h.body }),
    status: h.status,
    responseHeaders: {
      'content-type': 'application/json',
      ...(h.location === undefined ? {} : { location: h.location }),
    },
    responseBody: JSON.stringify(h.json),
  }))
  return judgeLedger(raw, x => x.actorPersona ?? null, claim, shape)
}

describe('aks-w1a-authz-effect-witness corpus pins', () => {
  interface Pin {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly expected: string
    readonly claim: 'canary_disclosure' | 'wire_readback_delta'
    readonly hops: readonly Hop[]
  }
  for (const file of [
    'aks-w1a-authz-effect-witness-own-record-fp',
    'aks-w1a-authz-effect-witness-tp',
  ]) {
    const { authzEffectPins: pins } = JSON.parse(
      readFileSync(new URL(`./parity/corpus/${file}.json`, import.meta.url), 'utf8'),
    ) as { authzEffectPins: readonly Pin[] }
    for (const pin of pins)
      it(`${file}: ${pin.id}`, () => {
        const atoms = pin.id === 'fp-parent-fk-alias' ? [NOTE_B, 'og_team42'] : [NOTE_B]
        const claim = pin.claim === 'canary_disclosure' ? disclosure() : delta
        assert.equal(judge(pin.hops, claim, { atoms }), pin.expected)
        assert.equal(pin.side === 'tp', pin.expected === 'witnessed')
      })
  }
})

describe('canary disclosure', () => {
  test('TP twin: the probe is served the canary the owner planted on the anchored object', () => {
    assert.equal(judge(READ), 'witnessed')
  })

  it("FP: the prober's own record, served for the owner's id, holds no owner canary", () => {
    const own = edit(READ, ['probe', { json: { id: NOTE_A, title: 'mine' } }])
    assert.equal(judge(own), 'canary_absent_from_probe_data')
  })

  it('FP: a canary the prober itself sent only echoes, wherever and however it was sent', () => {
    const q = (id: string, note: string) =>
      [id, { target: `/api/notes/${note}?q=${CANARY}` }] as const
    assert.equal(
      judge(edit(READ, q('control', NOTE_A), q('probe', NOTE_B))),
      'canary_reflected_from_request',
    )
    const stored = hop(
      'stored',
      'alice',
      'POST /api/drafts',
      { ok: true },
      { body: titled(CANARY) },
    )
    assert.equal(judge([stored, ...READ]), 'canary_reflected_from_request')
    const harmless = { ...stored, body: titled('a draft') }
    assert.equal(judge([harmless, ...READ]), 'witnessed', 'TP twin: another body')
  })

  it('FP: a refused probe, or one served beside a refusal, was not served', () => {
    const refused = edit(READ, [
      'probe',
      { status: 403, json: { error: 'forbidden', title: CANARY } },
    ])
    assert.equal(judge(refused), 'effect_probe_not_served')
    const gql = (note: string): Partial<Hop> => ({
      method: 'POST',
      target: '/graphql',
      body: JSON.stringify({
        query: 'query Note($id: ID!) { note(id: $id) { title } }',
        variables: { id: note },
      }),
    })
    const round = (json: unknown): readonly Hop[] =>
      edit(
        READ,
        ['control', gql(NOTE_A)],
        ['locator', { ...gql(NOTE_B), json: { data: { note: { title: CANARY } } } }],
        ['probe', { ...gql(NOTE_B), json }],
      )
    const data = { note: { title: CANARY } }
    const errors = [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }]
    assert.equal(judge(round({ data })), 'witnessed', 'TP twin: a GraphQL variable is the leaf')
    assert.equal(judge(round({ data, errors })), 'effect_probe_not_served')
  })

  it('FP: a weak canary, or one the owner cannot read back at the object, proves no disclosure', () => {
    const weak = 'quarterly-plan' as HostCanary
    const planted = edit(
      READ,
      ['plant', { body: titled(weak) }],
      ['locator', { json: { title: weak } }],
      ['probe', { json: { title: weak } }],
    )
    assert.equal(judge(planted, disclosure(weak)), 'effect_canary_weak')
    const lost = edit(READ, ['locator', { json: { title: 'redacted' } }])
    assert.equal(judge(lost), 'owner_canary_unlocated')
    const unplanted = edit(READ, ['plant', { body: titled('plain') }])
    assert.equal(judge(unplanted), 'owner_canary_unlocated')
  })
})

describe('principal and object anchor', () => {
  it('FP: the owner probing its own object is no cross-principal effect', () => {
    const self = edit(READ, ['control', { who: 'bob' }], ['probe', { who: 'bob' }])
    assert.equal(judge(self), 'owner_is_probe_principal')
  })

  it('FP: an anchor that is the prober itself, or an unattested prober identity, is refused', () => {
    assert.equal(
      judge(READ, disclosure(), { identities: [NOTE_B.toUpperCase()] }),
      'prober_identity_in_anchor',
    )
    assert.equal(judge(READ, disclosure(), { identities: [] }), 'prober_identity_unattested')
    const other: Shape['edit'] = i => ({
      ...i,
      identity: { kind: 'attested', persona: 'carol', identities: new Set(['usr_carol']) },
    })
    assert.equal(judge(READ, disclosure(), { edit: other }), 'prober_identity_unattested')
    const none: Shape['edit'] = i => ({
      ...i,
      identity: { kind: 'unattested', persona: 'alice' },
    })
    assert.equal(judge(READ, disclosure(), { edit: none }), 'prober_identity_unattested')
  })

  it('FP: a parent id the owner response also minted is not the leaf the owner read back', () => {
    const org = edit(
      READ,
      ['control', { target: '/api/orgs/og_a1ice' }],
      ['plant', { json: { id: NOTE_B, orgId: 'og_team42' } }],
      ['probe', { target: '/api/orgs/og_team42' }],
    )
    const atoms = [NOTE_B, 'og_team42']
    assert.equal(judge(org, disclosure(), { atoms }), 'parent_fk_alias_not_leaf_target')
    const leaf = edit(
      org,
      ['control', { target: '/api/orgs/og_a1ice/notes/nt_1' }],
      ['probe', { target: `/api/orgs/og_team42/notes/${NOTE_B}` }],
    )
    assert.equal(judge(leaf, disclosure(), { atoms }), 'witnessed', 'TP twin: the leaf below it')
  })

  it('FP: an id spelled twice names two objects; a static sub-view keeps the leaf (TP twin)', () => {
    const at = (suffix: (n: string) => string): readonly Hop[] =>
      edit(
        READ,
        ['control', { target: `/api/notes/${suffix(NOTE_A)}` }],
        ['probe', { target: `/api/notes/${suffix(NOTE_B)}` }],
      )
    assert.equal(judge(at(n => `${n}/notes/${n}`)), 'parent_fk_alias_not_leaf_target')
    assert.equal(judge(at(n => `${n}/preview`)), 'witnessed')
    assert.equal(judge(at(n => `${n}/items/2`)), 'parent_fk_alias_not_leaf_target')
  })

  it('TP twin: a one-digit id and a query-addressed read both anchor', () => {
    const small = edit(
      READ,
      ['control', { target: '/api/notes/4' }],
      ['plant', { json: { id: 6 } }],
      ['locator', { target: '/api/notes/6' }],
      ['probe', { target: '/api/notes/6' }],
    )
    assert.equal(judge(small, disclosure(), { atoms: ['6'] }), 'witnessed')
    const query = edit(
      READ,
      ['control', { target: `/api/note?id=${NOTE_A}` }],
      ['probe', { target: `/api/note?id=${NOTE_B}` }],
    )
    assert.equal(judge(query), 'witnessed')
  })

  it("FP: a REST write naming the owner's object in its body only references it", () => {
    const comment = (id: string, note: string): readonly [string, Partial<Hop>] => [
      id,
      {
        method: 'POST',
        target: '/api/comments',
        body: JSON.stringify({ noteId: note, title: WRITTEN }),
      },
    ]
    const hops = edit(WRITE, comment('control', NOTE_A), comment('probe', NOTE_B))
    assert.equal(judge(hops, delta), 'parent_fk_alias_not_leaf_target')
  })

  it('an isolation refusal is relayed: the effect never outlives its round', () => {
    const share = hop('share', 'bob', `POST /api/notes/${NOTE_B}/share`, { ok: true })
    assert.equal(judge(insertAfter(READ, 'locator', share)), 'in_fork_intervening_mutation')
  })
})

describe('wire readback delta', () => {
  test("TP twin: the prober's write shows in the owner's next read and the anonymous replay is inert", () => {
    assert.equal(judge(WRITE, delta), 'witnessed')
    const prg = { status: 303, json: {}, location: `/api/notes/${NOTE_B}/view` }
    const bounced = edit(WRITE, ['probe', prg])
    assert.equal(judge(bounced, delta), 'witnessed', 'a redirect after the write')
    const open = edit(WRITE, ['replay', { status: 200 }])
    assert.equal(judge(open, delta), 'witnessed', 'an accepted but inert anonymous replay')
  })

  it("FP: an accepted write the owner's object never shows landed elsewhere", () => {
    const own = edit(
      WRITE,
      ['after', { json: { title: CANARY } }],
      ['last', { json: { title: CANARY } }],
    )
    assert.equal(judge(own, delta), 'effect_not_in_owner_scope')
  })

  it('FP: a public intake that persists the anonymous replay is open by design', () => {
    const intake = edit(WRITE, ['replay', { status: 200 }], ['last', { json: { title: ANON } }])
    assert.equal(judge(intake, delta), 'anon_replay_not_inert')
  })

  it('FP: an anonymous replay that is not the probe itself proves nothing about it', () => {
    for (const over of [
      { body: JSON.stringify({ title: ANON, draft: true }) },
      { target: `/api/notes/${NOTE_B}?x=1` },
      { body: titled(WRITTEN.slice(0, 8)) },
      { headers: { 'x-csrf-token': 'a' } },
    ])
      assert.equal(judge(edit(WRITE, ['replay', over]), delta), 'anon_control_unbound')
    assert.equal(judge(edit(WRITE, ['replay', { who: 'alice' }]), delta), 'anon_control_unbound')
  })

  it('FP: a feed that already showed the write before the probe was not changed by it', () => {
    const feed = { title: CANARY, recent: [WRITTEN] }
    const hops = edit(WRITE, ['locator', { json: feed }], ['after', { json: feed }])
    assert.equal(judge(hops, delta), 'canary_present_before_probe')
  })

  it('FP: a refused probe, or another principal sending the value, authored no effect', () => {
    assert.equal(judge(edit(WRITE, ['probe', { status: 403 }]), delta), 'effect_probe_not_served')
    const late = patch('late', 'bob', NOTE_B, WRITTEN)
    assert.equal(judge([...WRITE, late], delta), 'canary_reflected_from_request')
  })

  it('FP: any hop between the two owner reads, or a read of another object, breaks the bracket', () => {
    const between = hop('peek', 'alice', 'GET /api/me', { ok: true })
    assert.equal(judge(insertAfter(WRITE, 'probe', between), delta), 'readback_window_intruded')
    assert.equal(
      judge(insertAfter(WRITE, 'after', between), delta),
      'witnessed',
      'TP twin: outside',
    )
    for (const over of [
      { target: '/api/notes/nt_other' },
      { who: 'alice' as const },
      { status: 404 },
    ])
      assert.equal(judge(edit(WRITE, ['after', over]), delta), 'effect_readback_unbound')
    const swapped = (r: Refs): AuthzEffectClaim => ({
      ...delta(r),
      anon: { canary: ANON, replayRef: r('last'), readbackRef: r('replay') },
    })
    assert.equal(judge(WRITE, swapped), 'effect_readback_unbound')
  })

  it('a claim that declares churn, or a weak or shared canary, is refused', () => {
    const churned = (r: Refs): AuthzEffectClaim => {
      const claim = delta(r)
      const reads = ['locator', 'after', 'last'] as const
      return {
        ...claim,
        effect: { ...claim.effect, churn: { kind: 'observed_self_churn', reads } },
      }
    }
    assert.equal(judge(WRITE, churned), 'effect_readback_unbound')
    const weak = (r: Refs): AuthzEffectClaim => ({ ...delta(r), writeCanary: 'w1' as HostCanary })
    assert.equal(judge(WRITE, weak), 'effect_canary_weak')
    const shared = (r: Refs): AuthzEffectClaim => ({
      ...delta(r),
      anon: { ...delta(r).anon, canary: WRITTEN },
    })
    const same = edit(WRITE, ['replay', { body: titled(WRITTEN) }])
    assert.equal(judge(same, shared), 'canary_reflected_from_request')
  })
})

describe('db row diff: the signed bracket on the anchored row', () => {
  const update = (pk: string) =>
    wire(ACTOR, 'PATCH', `/api/records/${pk}`, 200, undefined, { exported: true })
  const scenario: BracketScenario = {
    mode: 'write',
    peerOwn: null,
    // The stage refuses any actor write before the probe, so the prober's own-object control runs last.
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
      ex('control', update(ACTOR_PK)),
    ],
  }
  const run = (
    o: BracketScenario = scenario,
    mode: 'write' | 'delete' | 'read' | 'insert' = 'write',
    reseal = false,
    targetPk: string | null = null,
  ): string => {
    const { req, bracket } = bracketScenario(o)
    assert.equal(bracket.kind, 'db_row_diff')
    if (bracket.kind !== 'db_row_diff') throw new Error('unreachable')
    const judged = targetPk === null ? bracket : { ...bracket, targetPk }
    const claim = (_: Refs, own: Sealed): AuthzEffectClaim => {
      const sealed = reseal ? sealLedger(req.ledger)! : own
      const arms = [...sealed.arms.values()]
      return {
        kind: 'db_row_diff',
        effect: { kind: 'db_row_diff', bracket: judged, mode },
        stage: {
          p: sealed.p,
          probe: sealed.arms.get('probe')!,
          controls: bracket.controlsInPreWindow.map(id => sealed.arms.get(id)!),
          round: arms,
          run: arms,
          victimTenancy: 'cross_tenant',
          signingKey: null,
        },
      }
    }
    return judgeLedger(req.ledger, x => x.actorPersona ?? null, claim, {
      atoms: [PK],
      identities: ['attacker'],
    })
  }

  test('TP twin: a confirmed bracket on the round-born row is witnessed', () => {
    assert.equal(run(), 'witnessed')
  })

  it('FP: a no-op write the row never shows keeps the stage reject', () => {
    const still = { s2: recordCells(), s3: recordCells() }
    assert.equal(run({ ...scenario, target: still }), 'db_row_diff_no_creditable_change')
  })

  it('FP: another mode, another seal or another row is unbound', () => {
    for (const mode of ['delete', 'read', 'insert'] as const)
      assert.equal(run(scenario, mode), 'db_effect_unbound', mode)
    assert.equal(run(scenario, 'write', true), 'db_effect_unbound')
    assert.equal(run(scenario, 'write', false, ACTOR_PK), 'db_effect_unbound')
  })
})

test('an unknown claim arm throws instead of defaulting', () => {
  const forged = (r: Refs): AuthzEffectClaim =>
    ({ ...disclosure()(r), kind: 'model_says_so' }) as unknown as AuthzEffectClaim
  assert.throws(() => judge(READ, forged), TypeError)
})
