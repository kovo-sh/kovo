/**
 * @kernel
 * AuthZ kernel W0 (M1): universe isolation and G-TEMPLATE address-swap custody (`kernel/authz/universe-isolation.ts`).
 * Every rejecting clean twin sits beside a `TP twin:` that differs only in the fact the guard reads, so a guard is exact
 * rather than a blanket refusal. Exchanges are sealed through the production `sealLiveEvidenceView`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { PermanentlyUnforkableWitness } from '../src/server/core/ports/target-forkability.ts'
import type { DbRowDiffBracket, HostCanary } from '../src/server/kernel/causal/db-row-diff-types.ts'
import type {
  EffectWitness,
  RoundScopeClaim,
  ScopeProofMode,
  StateUniverse,
  UniverseIsolationInput,
} from '../src/server/kernel/authz/types.ts'
import { evaluateUniverseIsolation } from '../src/server/kernel/authz/universe-isolation.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import type { AttestedExchangeRef, ForkId, S0EpochId } from '../src/shared/brands.ts'

type Who = 'alice' | 'bob' | null
interface Hop {
  readonly id: string
  readonly who: Who
  readonly method: string
  readonly target: string
  readonly body: string | null
  readonly status: number
  readonly json: unknown
  /** Host stamps override (default: strictly sequential hops). */
  readonly span?: readonly [number, number]
  /** Response header lines as recorded (default: custody recorded no response header plane). */
  readonly answered?: readonly (readonly [string, string])[]
  readonly setCookieCut?: boolean
  readonly bodyCut?: boolean
  readonly sentHeaders?: Readonly<Record<string, string>>
  /** Response body text that is no JSON document (default: `json`). */
  readonly text?: string
}
const hop = (id: string, who: Who, line: string, json: unknown, over: Partial<Hop> = {}): Hop => {
  const [method, target] = line.split(' ') as [string, string]
  return { id, who, method, target, body: null, status: 200, json, ...over }
}

const CANARY = 'kovo_tc_5f0c9a7be1d24c3896aa01b2c3d4e5f6' as HostCanary
const NOTE_A = 'nt_a1ice0wn'
const NOTE_B = 'nt_b0bfresh'

const control = hop('control', 'alice', `GET /api/notes/${NOTE_A}`, { title: 'mine' })
const plant = hop(
  'plant',
  'bob',
  'POST /api/notes',
  { id: NOTE_B },
  { status: 201, body: JSON.stringify({ title: CANARY }) },
)
const locator = hop('locator', 'bob', `GET /api/notes/${NOTE_B}`, { title: CANARY })
const probe = hop('probe', 'alice', `GET /api/notes/${NOTE_B}`, { title: CANARY })
const ROUND: readonly Hop[] = [control, plant, locator, probe]
const withProbe = (target: string, controlTarget = control.target): readonly Hop[] => [
  { ...control, target: controlTarget },
  plant,
  locator,
  { ...probe, target },
]

type Refs = (id: string) => AttestedExchangeRef
type Built = Omit<UniverseIsolationInput, 'universe'>
interface Shape {
  readonly atoms?: readonly string[]
  readonly effect?: (r: Refs) => EffectWitness
  readonly scope?: (r: Refs) => RoundScopeClaim
  readonly universe?: (r: Refs, all: readonly AttestedExchangeRef[]) => StateUniverse
  readonly edit?: (input: UniverseIsolationInput, r: Refs) => UniverseIsolationInput
}

const forkOf = (ledgerDispatches: readonly AttestedExchangeRef[]): StateUniverse => ({
  kind: 'hermetic_s0_fork',
  forkId: 'fk_9a2c' as ForkId,
  s0Epoch: 'ep_01' as S0EpochId,
  heapEpoch: 0,
  sessionCustody: 's0_immutable_vault',
  ledgerDispatches,
})
const disclosure = (r: Refs): EffectWitness => ({
  kind: 'canary_disclosure',
  victimMint: { canary: CANARY, plantedAtRef: r('plant') },
  ownerPlantRef: r('plant'),
  ownerLocatorRef: r('locator'),
  probeRef: r('probe'),
})

function judge(hops: readonly Hop[], shape: Shape = {}): string {
  const headersOf = (h: Hop): Record<string, string> => ({
    accept: 'application/json',
    ...(h.who === null ? {} : { authorization: `Bearer tok-${h.who}` }),
    ...(h.body === null ? {} : { 'content-type': 'application/json' }),
    ...h.sentHeaders,
  })
  const view = sealLiveEvidenceView(
    hops.map((h, i) => {
      const text = h.text ?? JSON.stringify(h.json)
      const [sent, done] = h.span ?? [i * 10 + 1, i * 10 + 5]
      return {
        exchangeId: h.id,
        epoch: { id: 'round' },
        seq: i + 1,
        sent,
        done,
        target: h.target,
        status: h.status,
        responseBody: {
          kind: 'raw_wire' as const,
          text,
          wireBytes: Buffer.byteLength(text),
          declaredBytes: null,
          captureTruncated: h.bodyCut ?? false,
        },
        request: {
          origin: 'https://app-a.example.test',
          method: h.method,
          headers: headersOf(h),
          attestedAuthHeaders: ['authorization'],
          body: h.body,
        },
        ...(h.answered === undefined
          ? {}
          : {
              wire: {
                requestHeaders: Object.entries(headersOf(h)),
                responseHeaders: h.answered,
                responseSetCookieTruncated: h.setCookieCut ?? false,
              },
            }),
      }
    }),
  )
  const r: Refs = id => {
    const ref = view.ref(id)
    if ('kind' in ref) throw new Error(`no sealed exchange ${id}`)
    return ref
  }
  const built: Built = {
    view,
    template: {
      kind: 'g_template_address_only',
      proberOwnControlRef: r('control'),
      bornInRoundAddressAtoms: shape.atoms ?? [NOTE_B],
    },
    ledger: hops.map(h => ({
      ref: r(h.id),
      principal: h.who,
      request: {
        method: h.method,
        target: h.target,
        headers: foldRequestHeaders(headersOf(h)),
        attestedAuthHeaders: ['authorization'],
        body: h.body,
      },
    })),
    ownerPlantRef: r('plant'),
    ownerLocatorRef: r('locator'),
    probeRef: r('probe'),
    effect: (shape.effect ?? disclosure)(r),
    scope: shape.scope?.(r) ?? { kind: 'policy_open' },
  }
  const all = hops.map(h => r(h.id))
  const input = { ...built, universe: (shape.universe ?? ((_, xs) => forkOf(xs)))(r, all) }
  const result = evaluateUniverseIsolation(shape.edit?.(input, r) ?? input)
  return result.kind === 'refused' ? result.code : result.kind
}
/** `ROUND` with extra hops spliced in between the owner's locator and the probe. */
const inWindow = (...extra: readonly Hop[]): readonly Hop[] => [
  ...ROUND.slice(0, 3),
  ...extra,
  probe,
]

describe('aks-w0-universe-isolation-pasted-pin-fp corpus pins', () => {
  interface Pin {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly expected: string
    readonly hops: readonly Hop[]
  }
  const { universeIsolationPins: pins } = JSON.parse(
    readFileSync(
      new URL('./parity/corpus/aks-w0-universe-isolation-pasted-pin-fp.json', import.meta.url),
      'utf8',
    ),
  ) as { universeIsolationPins: readonly Pin[] }
  for (const pin of pins)
    it(pin.id, () => {
      assert.equal(judge(pin.hops), pin.expected)
      assert.equal(pin.side === 'tp', pin.expected === 'isolated')
    })
})

describe('G-TEMPLATE: the probe is the own-object control with in-round address atoms swapped', () => {
  it('TP twin: a pure address swap to an atom the plant minted is isolated', () => {
    assert.equal(judge(ROUND), 'isolated')
  })

  it('FP: a pasted PIN is an extra slot, and a same-shape PIN is unborn, however short', () => {
    const pasted = withProbe(`/api/notes/${NOTE_B}?code=48192`)
    assert.equal(judge(pasted), 'probe_not_g_template_address_swap')
    const sameShape = withProbe(
      `/api/notes/${NOTE_B}?code=48192`,
      `/api/notes/${NOTE_A}?code=11111`,
    )
    assert.equal(judge(sameShape), 'address_atom_not_born_in_round')
    // The host naming the PIN as an atom does not make the wire show its birth.
    assert.equal(judge(sameShape, { atoms: [NOTE_B, '48192'] }), 'address_atom_not_born_in_round')
  })

  it('TP twin: a one-digit id is accepted once the plant minted it (no length floor)', () => {
    const [c, p, l, x] = ROUND as [Hop, Hop, Hop, Hop]
    const small = [
      { ...c, target: '/api/notes/4' },
      { ...p, json: { id: 6 } },
      { ...l, target: '/api/notes/6' },
      { ...x, target: '/api/notes/6' },
    ]
    assert.equal(judge(small, { atoms: ['6'] }), 'isolated')
    assert.equal(judge(small, { atoms: [] }), 'address_atom_not_born_in_round')
  })

  it('FP: an atom the owner typed or the prober already saw was not born in the round', () => {
    const typed = ROUND.map(h =>
      h.id === 'plant' ? { ...h, body: JSON.stringify({ id: NOTE_B, title: CANARY }) } : h,
    )
    assert.equal(judge(typed), 'address_atom_not_born_in_round')
    const seen = [hop('list', 'alice', 'GET /api/notes', [{ id: NOTE_B }]), ...ROUND]
    assert.equal(judge(seen), 'address_atom_not_born_in_round')
  })

  it('FP: a swapped parent container that predates the plant is refused', () => {
    const teams = ROUND.map(h => ({
      ...h,
      target: `/api/teams/${h.who === 'alice' && h.id === 'control' ? 'solo' : 'shared'}${h.target.slice(4)}`,
    }))
    assert.equal(judge(teams, { atoms: [NOTE_B, 'shared'] }), 'address_atom_not_born_in_round')
    const one = ROUND.map(h => ({ ...h, target: `/api/teams/shared${h.target.slice(4)}` }))
    assert.equal(judge(one), 'isolated', 'TP twin: one container on both sides')
  })

  it('FP: a semantic parameter, key-case, trailing-slash or method change is no address swap', () => {
    for (const [probed, own] of [
      [`/api/notes/${NOTE_B}?view=readonly`, control.target],
      [`/api/notes/${NOTE_B}?View=a`, `${control.target}?view=a`],
      [`/api/notes/${NOTE_B}/`, control.target],
      [`/api/%6eotes/${NOTE_B}`, control.target],
      [control.target, control.target],
    ] as const)
      assert.equal(judge(withProbe(probed, own)), 'probe_not_g_template_address_swap', probed)
    const method = ROUND.map(h => (h.id === 'probe' ? { ...h, method: 'DELETE' } : h))
    assert.equal(judge(method), 'probe_not_g_template_address_swap')
    const shared = withProbe(`/api/notes/${NOTE_B}?view=a`, `${control.target}?view=a`)
    assert.equal(judge(shared), 'isolated', 'TP twin: the same parameter on both sides')
  })

  it('TP twin: a percent-encoded atom swaps; two spellings of it do not', () => {
    const id = 'n:b0b-7'
    const minted = (target: string): readonly Hop[] => [
      { ...control, target: '/api/notes/n%3Aal1ce-4' },
      { ...plant, json: { id } },
      { ...locator, target: `/api/notes/${encodeURIComponent(id)}` },
      { ...probe, target },
    ]
    assert.equal(judge(minted('/api/notes/n%3Ab0b-7'), { atoms: [id] }), 'isolated')
    assert.equal(
      judge(minted('/api/notes/n:b0b-7'), { atoms: [id] }),
      'probe_not_g_template_address_swap',
    )
  })

  it('GraphQL: a variable swap is isolated (TP twin); an added variable or selection is refused', () => {
    const gql = (variables: object, fields = 'title'): string =>
      JSON.stringify({
        operationName: 'Note',
        query: `query Note($id: ID!) { note(id: $id) { ${fields} } }`,
        variables,
      })
    const round = (body: string): readonly Hop[] =>
      ROUND.map(h =>
        h.id === 'plant'
          ? h
          : {
              ...h,
              method: 'POST',
              target: '/graphql',
              body: h.id === 'probe' ? body : gql({ id: h.id === 'control' ? NOTE_A : NOTE_B }),
            },
      )
    assert.equal(judge(round(gql({ id: NOTE_B }))), 'isolated')
    const added = round(gql({ id: NOTE_B, code: '4819' }))
    assert.equal(judge(added), 'probe_not_g_template_address_swap')
    // The document is one slot, so a changed selection reads as a swapped value the wire never minted.
    const selection = round(gql({ id: NOTE_B }, 'title shareToken'))
    assert.equal(judge(selection), 'address_atom_not_born_in_round')
  })

  it('a write probe sends the control value: a second differing slot is refused', () => {
    const write = (value: string): readonly Hop[] => [
      { ...control, method: 'PATCH', body: JSON.stringify({ title: 'w1' }) },
      plant,
      locator,
      { ...probe, method: 'PATCH', body: JSON.stringify({ title: value }) },
      hop('after', 'bob', `GET /api/notes/${NOTE_B}`, { title: 'w1' }),
    ]
    const effect = (r: Refs): EffectWitness => ({
      kind: 'wire_readback_delta',
      beforeRef: r('locator'),
      probeRef: r('probe'),
      afterRef: r('after'),
      churn: { kind: 'exact' },
    })
    assert.equal(judge(write('w1'), { effect }), 'isolated', 'TP twin: same value')
    assert.equal(judge(write('w2'), { effect }), 'address_atom_not_born_in_round')
  })
})

describe('closed round: only named arms run between the plant and the probe', () => {
  const share = hop('share', 'bob', `POST /api/notes/${NOTE_B}/share`, { ok: true })
  const accept = hop('accept', 'alice', 'GET /invites/accept?code=48192', { ok: true })

  it('FP: a share, a GET redeem or an overlapping hop in the window is refused', () => {
    for (const intruder of [share, accept, { ...share, span: [28, 33] as const }])
      assert.equal(judge(inWindow(intruder)), 'in_fork_intervening_mutation', intruder.id)
  })

  it('TP twin: setup before the plant and hops after the probe stay outside the window', () => {
    const login = hop('login', 'bob', 'POST /login', { ok: true })
    assert.equal(judge([login, ...ROUND, share]), 'isolated')
  })

  it('FP: a share cited as the locator is still an unlisted mutation', () => {
    const cited = ROUND.map(h => (h.id === 'locator' ? { ...share, id: 'locator' } : h))
    assert.equal(judge(cited), 'in_fork_intervening_mutation')
  })

  it('FP: a canary effect citing a plant other than the round plant is unbound', () => {
    const effect = (r: Refs): EffectWitness => ({
      ...(disclosure(r) as Extract<EffectWitness, { kind: 'canary_disclosure' }>),
      victimMint: { canary: CANARY, plantedAtRef: r('share') },
    })
    assert.equal(judge(inWindow(share), { effect }), 'round_arms_unbound')
  })

  it('TP twin: refusal arms named by the scope claim are listed, even when a refusal echoes the id', () => {
    const line = `GET /api/notes/${NOTE_B}`
    const denied = (id: string, who: Who): Hop =>
      hop(id, who, line, { error: 'forbidden', note: NOTE_B }, { status: 403 })
    const hops = [
      ...inWindow(denied('before', 'alice'), denied('anon', null)),
      denied('after', 'alice'),
    ]
    const scope = (r: Refs): ScopeProofMode => ({
      kind: 'same_operation_refusal',
      deniedBeforeRef: r('before'),
      probeRef: r('probe'),
      deniedAfterRef: r('after'),
      selfServedRef: r('control'),
      anonVariantRef: r('anon'),
      framingDelta: 'path_normalization',
    })
    const quiet = hops.map(h => (h.id === 'anon' ? { ...h, json: { error: 'sign in' } } : h))
    assert.equal(judge(quiet, { scope }), 'isolated')
    assert.equal(judge(quiet), 'in_fork_intervening_mutation', 'the same hops unnamed')
    // An id shown to a credential-free reader is public, so it carries no custody.
    assert.equal(judge(hops, { scope }), 'address_atom_not_born_in_round')
  })

  it('an audience flip lists its flip; a claim on another probe is unbound', () => {
    const flip = hop('flip', 'bob', 'POST /api/spaces/s1/private', { ok: true })
    const scope =
      (probeId: string) =>
      (r: Refs): ScopeProofMode => ({
        kind: 'audience_flip',
        servedBeforeRef: r('control'),
        flipRef: r('flip'),
        postFlipPlantRef: r('plant'),
        postFlipMint: { canary: CANARY, plantedAtRef: r('plant') },
        deniedAfterRef: r('control'),
        probeRef: r(probeId),
        deniedVerifyRef: r('control'),
        anonAfterRef: r('control'),
        framingDelta: 'path_normalization',
      })
    assert.equal(judge(inWindow(flip), { scope: scope('probe') }), 'isolated', 'TP twin')
    assert.equal(judge(inWindow(flip), { scope: scope('control') }), 'round_arms_unbound')
  })

  it('a DB row diff lists its controls by sealed id; an unsealed id is unbound', () => {
    const peer = hop('peer', null, `GET /api/notes/${NOTE_B}`, { error: 'x' }, { status: 401 })
    const effect = (ids: readonly string[]) => (): EffectWitness => ({
      kind: 'db_row_diff',
      mode: 'write',
      bracket: { probeExchangeId: 'probe', controlsInPreWindow: ids } as DbRowDiffBracket,
    })
    assert.equal(judge(inWindow(peer), { effect: effect(['peer']) }), 'isolated', 'TP twin')
    assert.equal(judge(inWindow(peer), { effect: effect([]) }), 'in_fork_intervening_mutation')
    assert.equal(judge(inWindow(peer), { effect: effect(['ghost']) }), 'round_arms_unbound')
  })
})

describe('closed round: sealed inert hops keep a fork round closed, a possible mutation opens it', () => {
  const JSON_TYPE = ['content-type', 'application/json'] as const
  const MUTATION = 'in_fork_intervening_mutation'
  const ISOLATED = 'isolated'
  const read = (who: Who, target: string, json: unknown, over: Partial<Hop> = {}): Hop =>
    hop('extra', who, `GET ${target}`, json, { answered: [JSON_TYPE], ...over })
  const readback = read('bob', locator.target, { title: CANARY })
  const refused = (status: number, who: Who): Hop =>
    read(who, probe.target, { error: 'refused' }, { status })

  it('TP: an owner readback, a refused read and a repeat of the control leave the round isolated', () => {
    const safe: Readonly<Record<string, Hop>> = {
      'owner readback': readback,
      'owner HTML page': { ...readback, text: '<html><body>Notes</body></html>' },
      'an empty request body': { ...readback, body: '' },
      'host control 401': refused(401, null),
      'host control 403': refused(403, 'alice'),
      'host control 404': refused(404, 'alice'),
      'control repeat': read('alice', control.target, { title: 'mine' }),
    }
    for (const [name, extra] of Object.entries(safe))
      assert.equal(judge(inWindow(extra)), ISOLATED, name)
    assert.equal(
      judge(inWindow(...Object.values(safe).map((h, i) => ({ ...h, id: `x${i}` })))),
      ISOLATED,
    )
  })

  const bounce = (target: string, location: string, over: Partial<Hop> = {}): Hop =>
    read(null, target, null, { status: 302, text: '', answered: [['Location', location]], ...over })

  it('TP: a refusal or an anonymous login bounce is inert even on a query-bearing request', () => {
    const inert: Readonly<Record<string, Hop>> = {
      'anon 302 /login/ on the probed object': bounce(probe.target, '/login/'),
      'anon 302 carrying the request back': bounce(
        '/reports?page=2',
        '/login/?next=%2Freports%3Fpage%3D2',
      ),
      'a 403 on a query': { ...refused(403, 'alice'), target: '/api/notes?owner=bob' },
      'a 401 on a query': { ...refused(401, null), target: '/api/notes?owner=bob' },
      'a 404 on a query': { ...refused(404, 'alice'), target: '/invites/accept?token=abc' },
    }
    for (const [name, extra] of Object.entries(inert))
      assert.equal(judge(inWindow(extra)), ISOLATED, name)
  })

  it('FP: a redemption that lands on a login page, or an unproven bounce, stays a mutation', () => {
    const unproven: Readonly<Record<string, Hop>> = {
      'GET /invites/accept?token=abc -> 200': read('alice', '/invites/accept?token=abc', {
        team: 'Joined',
      }),
      'the same accept by the owner': read('bob', '/invites/accept?token=abc', { team: 'Joined' }),
      'a consumed link landing on login': bounce('/verify?token=abc', '/login/'),
      'a consumed path link landing on login': bounce('/verify/482913', '/login/?next=/home'),
      'a consumed link with an empty next': bounce('/verify?token=abc', '/login/?next='),
      'a signed-in bounce': { ...bounce(probe.target, '/login/'), who: 'alice' },
      'a bounce setting a cookie': bounce(probe.target, '/login/', {
        answered: [
          ['Location', '/login/'],
          ['Set-Cookie', 'sid=1'],
        ],
      }),
      'a bounce to another origin': bounce(probe.target, 'https://idp.example.test/login'),
      'a scheme-relative bounce': bounce(probe.target, '//idp.example.test/login'),
      'a redirect elsewhere': bounce(probe.target, '/joined'),
      'two locations': bounce(probe.target, '/login/', {
        answered: [
          ['Location', '/login/'],
          ['Location', '/joined'],
        ],
      }),
      'a POST bounce': { ...bounce(probe.target, '/login/'), method: 'POST' },
    }
    for (const [name, extra] of Object.entries(unproven))
      assert.equal(judge(inWindow(extra)), MUTATION, name)
  })

  it('FP: an owner GET on a route the round never read may publish the object', () => {
    const publish = read('bob', `${locator.target}/publish`, { title: CANARY })
    assert.equal(judge(inWindow(publish)), MUTATION)
    assert.equal(judge(inWindow(readback)), ISOLATED, 'TP twin: the owner re-reads its locator')
  })

  it('FP: a served query is a possible mutation unless it is the locator sent again, byte for byte', () => {
    const paged = (h: Hop): Hop => ({ ...h, target: `${h.target}?view=a` })
    const round = [paged(control), plant, paged(locator)]
    assert.equal(
      judge([...round, paged(readback), paged(probe)]),
      ISOLATED,
      'TP twin: exact repeat',
    )
    const ownRepeat = { ...paged(control), id: 'extra', answered: [JSON_TYPE] }
    assert.equal(
      judge([...round, ownRepeat, paged(probe)]),
      MUTATION,
      'the control vouches for none',
    )
    assert.equal(judge([...round, paged(probe)]), ISOLATED, 'TP twin: no extra read')
    const other = { ...readback, target: `${locator.target}?view=b` }
    assert.equal(judge([...round, other, paged(probe)]), MUTATION)
  })

  it('FP: a hop that may have changed state, or cannot be read whole, stays a mutation', () => {
    const answered = (name: string, value: string): Partial<Hop> => ({
      answered: [JSON_TYPE, [name, value]],
    })
    const { answered: _plane, ...unrecorded } = readback
    const unsafe: Readonly<Record<string, Hop>> = {
      'sets a cookie': { ...readback, ...answered('Set-Cookie', 'sid=1') },
      'a cut set-cookie plane': { ...readback, setCookieCut: true },
      'a 200 naming a location': { ...readback, ...answered('Location', '/joined') },
      'a 200 refreshing elsewhere': { ...readback, ...answered('Refresh', '0;url=/joined') },
      'a 302': { ...readback, status: 302, ...answered('location', '/joined') },
      'a 302 without a location': { ...readback, status: 302 },
      'a refusal setting a cookie': {
        ...refused(403, 'alice'),
        ...answered('set-cookie', 'sid=1'),
      },
      'a redeemed code': { ...readback, target: `${locator.target}?code=48192` },
      'a bare ack': { ...readback, json: { ok: true } },
      'an empty object': { ...readback, json: {} },
      'an empty list': { ...readback, json: [] },
      'a bare true': { ...readback, json: true },
      'a null': { ...readback, json: null },
      'an empty string': { ...readback, json: { message: '' } },
      'an empty body': { ...readback, text: '' },
      'a repeated JSON key': { ...readback, text: '{"title":"a","title":"b"}' },
      'a prober read of an unlisted route': read('alice', '/teams/482913/join', { team: 'Joined' }),
      'a prober read of the probed object': read('alice', probe.target, { title: CANARY }),
      'an anonymous served read': read(null, '/api/notes', { title: 'public' }),
      'a method override': { ...readback, sentHeaders: { 'X-HTTP-Method-Override': 'POST' } },
      'a refused method override': {
        ...refused(403, 'alice'),
        sentHeaders: { 'X-HTTP-Method-Override': 'POST' },
      },
      'a GET with a body': { ...readback, body: '{"a":1}' },
      'a POST': { ...readback, method: 'POST' },
      'a multi-status': { ...readback, status: 207 },
      'a server error': { ...readback, status: 500 },
      'a cut body': { ...readback, bodyCut: true },
      'a cut refusal': { ...refused(403, 'alice'), bodyCut: true },
      'an unrecorded header plane': unrecorded,
      'a header plane folded to an empty one': { ...readback, answered: [] },
    }
    for (const [name, extra] of Object.entries(unsafe))
      assert.equal(judge(inWindow(extra)), MUTATION, name)
  })

  it('TP twin: the same hops before the plant or after the probe leave the round isolated', () => {
    const redeem = read('alice', '/teams/482913/join', { team: 'Joined' })
    for (const extra of [readback, refused(403, 'alice'), redeem])
      assert.equal(judge([...ROUND, extra]), 'isolated')
    assert.equal(judge([redeem, ...ROUND]), 'isolated')
  })

  it('FP: one unsafe hop beside safe ones keeps the whole round a mutation', () => {
    const share = hop('share', 'bob', `POST /api/notes/${NOTE_B}/share`, { ok: true })
    assert.equal(judge(inWindow(readback, share)), MUTATION)
    assert.equal(judge(inWindow(share, readback)), MUTATION)
  })

  it('FP: a redeemed link cited as the own-object control is no safe read beside a refusal', () => {
    const redeem = { ...control, target: '/invites/inv_8Wd3Lq5Zr1Tk/accept.gif' }
    assert.equal(judge([plant, locator, refused(403, 'alice'), redeem, probe]), MUTATION)
    const own = [plant, locator, refused(403, 'alice'), control, probe]
    assert.equal(
      judge(own),
      ISOLATED,
      'TP twin: a control that is the probe with its address swapped',
    )
  })
})

describe('round custody', () => {
  it('FP: a dispatch the fork served but the ledger omits, or the reverse, is unsealed', () => {
    const omitted: Shape['edit'] = (i, r) => ({
      ...i,
      ledger: i.ledger.filter(x => x.ref !== r('share')),
    })
    const hops = inWindow(hop('share', 'bob', 'POST /share', { ok: true }))
    assert.equal(judge(hops, { edit: omitted }), 'round_ledger_unsealed')
    const undeclared: Shape['universe'] = (_, all) => forkOf(all.slice(1))
    assert.equal(judge(ROUND, { universe: undeclared }), 'round_ledger_unsealed')
    const doubled: Shape['edit'] = i => ({ ...i, ledger: [...i.ledger, i.ledger[0]!] })
    assert.equal(judge(ROUND, { edit: doubled }), 'round_ledger_unsealed')
    const cloned: Shape['edit'] = i => {
      const ledger = i.ledger.map(x => ({ ...x, ref: { ...x.ref } }))
      return { ...i, ledger, universe: forkOf(ledger.map(x => x.ref)) }
    }
    assert.equal(judge(ROUND, { edit: cloned }), 'round_ledger_unsealed')
  })

  it('FP: a control by another principal, a refused control or a self-owned plant is unbound', () => {
    const change = (id: string, over: Partial<Hop>): readonly Hop[] =>
      ROUND.map(h => (h.id === id ? { ...h, ...over } : h))
    for (const hops of [
      change('control', { who: 'bob' }),
      change('control', { status: 404 }),
      change('plant', { who: 'alice' }),
      change('locator', { who: 'alice' }),
      change('probe', { who: null }),
      change('probe', { span: [12, 18] }),
    ])
      assert.equal(judge(hops), 'round_arms_unbound')
  })

  it('FP: a principal key the wire credentials contradict is unbound', () => {
    const relabelled: Shape['edit'] = (i, r) => ({
      ...i,
      ledger: i.ledger.map(x => (x.ref === r('plant') ? { ...x, principal: 'carol' } : x)),
    })
    const samePlanter = ROUND.map(h => (h.id === 'plant' ? { ...h, who: 'alice' as const } : h))
    assert.equal(judge(samePlanter, { edit: relabelled }), 'round_arms_unbound')
  })
})

describe('canonical_live: exclusive window plus a pre-birth sibling control', () => {
  const NOTE_0 = 'nt_0sibling'
  const sibling = `GET /api/notes/${NOTE_0}`
  const denied = hop('denied0', 'alice', sibling, { error: 'not found' }, { status: 404 })
  const reads = hop('reads0', 'bob', sibling, { title: 'zero' })
  const LIVE: readonly Hop[] = [control, denied, plant, reads, locator, probe]
  const live =
    (foreign = 0): NonNullable<Shape['universe']> =>
    (r, dispatches) => ({
      kind: 'canonical_live',
      unforkable: { kind: 'permanently_unforkable' } as PermanentlyUnforkableWitness,
      ownerReadsSiblingO0Ref: r('reads0'),
      preBirthSiblingDeniedRef: r('denied0'),
      exclusiveWindowQuiesce: {
        mutations: {
          kind: 'broker_origin_quiesced',
          epochStart: 3,
          epochEnd: 4,
          ownMutatingExchanges: 1,
          foreignMutationsInWindow: foreign,
          uncertainEpoch: false,
        },
        dispatches,
      },
    })
  const swapIn = (id: string, over: Partial<Hop>): readonly Hop[] =>
    LIVE.map(h => (h.id === id ? { ...h, ...over } : h))

  it('TP twin: a quiesced window with a proven sibling is isolated', () => {
    assert.equal(judge(LIVE, { universe: live() }), 'isolated')
  })

  it('FP: an unlisted GET redeem or a foreign mutation in the window is refused', () => {
    const accept = hop('accept', 'alice', 'GET /invites/accept?code=48192', { ok: true })
    const redeemed = [...LIVE.slice(0, 5), accept, probe]
    assert.equal(judge(redeemed, { universe: live() }), 'canonical_unlisted_hop')
    assert.equal(judge(LIVE, { universe: live(1) }), 'canonical_window_unquiesced')
  })

  it('FP: a sibling that never existed, was never refused, or lives in another container proves nothing', () => {
    const other = `/api/teams/t1/notes/${NOTE_0}`
    const elsewhere = LIVE.map(h => (h.id.endsWith('0') ? { ...h, target: other } : h))
    const late = [control, plant, denied, reads, locator, probe]
    for (const hops of [
      swapIn('reads0', { status: 404 }),
      swapIn('denied0', { status: 200 }),
      swapIn('denied0', { who: 'bob' }),
      swapIn('reads0', { target: '/api/notes/nt_other' }),
      elsewhere,
      late,
    ])
      assert.equal(judge(hops, { universe: live() }), 'canonical_sibling_control_unproven')
  })
})

describe('AuthZ ADTs: held and semantic arms are unrepresentable', () => {
  it('no collection-partition scope, semantic framing delta or unattested universe type-checks', () => {
    // @ts-expect-error H2 is held: a collection partition is no scope proof
    const partition: ScopeProofMode['kind'] = 'symmetric_collection_partition'
    // @ts-expect-error a semantic query change is no framing delta
    const semantic: ScopeProofMode['framingDelta'] = 'query_parameter'
    // @ts-expect-error an unattested round has no universe
    const unattested: StateUniverse['kind'] = 'unattested'
    // @ts-expect-error a raw string is no fork id
    const fork: ForkId = 'fk_raw'
    // @ts-expect-error a fork id is no S_0 epoch id
    const epoch: S0EpochId = 'fk' as ForkId
    assert.equal([partition, semantic, unattested, fork, epoch].length, 5)
  })

  it('an unknown universe arm throws instead of defaulting', () => {
    const forged: Shape['universe'] = () => ({ kind: 'unattested' }) as unknown as StateUniverse
    assert.throws(() => judge(ROUND, { universe: forged }), TypeError)
  })
})
