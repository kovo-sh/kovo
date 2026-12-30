/**
 * C104a W0-A1 (`k-persona-binding-seal`): the host's broker wire-auth custody (`HostWireAuthCustody`, the ONE custody
 * ADT in `core/ports/kernel-host-ports.ts`) sealed into the fact graph, the atom-set principal axis, and the
 * fail-closed `persona` axis over the broker `HostPersonaBinding`. Pure, sync, <1s.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import {
  hostWireAuthCustodyOf,
  type VaultOrigin,
  type VaultStampedAtom,
} from '../src/server/boundary/transport/wire-auth-atoms.ts'
import type {
  HostPersonaBinding,
  HostWireAuthCustody,
  WireAuthCustodyPlane,
  WireBindingHmac,
  WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type { EvidenceView } from '../src/server/kernel/evidence-view/types.ts'
import type { EvidenceBindingDimension } from '../src/server/kernel/support/evidence-binding-types.ts'
import type {
  NegControlDimension,
  Same,
  SamePersona,
} from '../src/server/kernel/primitives/obligation-types.ts'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'

type Eq<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false
/** Compile-time pin: `SamePersona` is exactly one `same` proof over principal + persona. */
export const SAME_PERSONA_READING = true satisfies Eq<
  SamePersona<'a', 'b'>,
  Same<'a', 'b', 'principal' | 'persona'>
>

/** R3-05: a `persona` handle mismatch is no different-principal wire contrast. */
export const PERSONA_NEVER_A_NEG_CONTROL = true satisfies Eq<
  Extract<NegControlDimension, 'persona'>,
  never
>

/**
 * pmr-59b34e222d6f (G6): the kernel seals the host's custody ADT itself, never a second kernel-declared persona
 * binding: the sealed fact is exactly `Readonly<HostWireAuthCustody>` and its binding the host `HostPersonaBinding`.
 */
export const ONE_CUSTODY_ADT = true satisfies Eq<
  FactExchange['wireAuthCustody'],
  Readonly<HostWireAuthCustody> | null
>
export const ONE_PERSONA_BINDING_ADT = true satisfies Eq<
  NonNullable<FactExchange['wireAuthCustody']>['hostPersonaBinding'],
  HostPersonaBinding
>
export const RAW_INPUT_IS_HOST_PLANE = true satisfies Eq<
  NonNullable<RawFactExchangeInput['wireAuthCustody']>,
  WireAuthCustodyPlane
>

const ORIGIN = 'http://127.0.0.1:4100'
const SESSION = 'hmac-session-alice'
const hmac = (h: string): WireBindingHmac => h as WireBindingHmac
const atom = (name: string, valueHmac: string): WireCredentialAtom => ({
  carrier: 'cookie',
  name,
  valueHmac: hmac(valueHmac),
})
/** A broker-projected atom with its PGI M2 vault stamp (`hostWireAuthCustodyOf` input). */
const stamped = (name: string, valueHmac: string, vaultOrigin: VaultOrigin): VaultStampedAtom => ({
  ...atom(name, valueHmac),
  vaultOrigin,
  jarOrigin: 'other',
})
const persona = (personaHandle: string, atomHmacs: readonly string[]): HostPersonaBinding => ({
  kind: 'persona',
  personaHandle,
  atomHmacs: atomHmacs.map(hmac),
})
const UNBOUND: HostPersonaBinding = { kind: 'unbound' }
const projected = (
  atoms: readonly WireCredentialAtom[],
  hostPersonaBinding: HostPersonaBinding,
  withheld: string | null = null,
): WireAuthCustodyPlane => ({
  kind: 'projected',
  custody: {
    wireCredentialAtoms: atoms,
    setCookieTransitions: [],
    livenessAblatedAtomHmac: withheld === null ? null : hmac(withheld),
    hostPersonaBinding,
  },
})
const ex = (
  exchangeId: string,
  seq: number,
  over: Partial<RawFactExchangeInput> = {},
): RawFactExchangeInput => ({
  exchangeId,
  seq,
  sentOrder: seq * 2,
  doneOrder: seq * 2 + 1,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/docs/doc-1',
  actorPersona: 'alice',
  status: 200,
  requestHeaders: { cookie: `sid=s; csrf=c${seq}` },
  responseJson: { id: 'doc-1', title: 'x' },
  ...over,
})

function viewOf(exchanges: readonly RawFactExchangeInput[]): EvidenceView {
  const graph = buildEvidenceFactGraph({ exchanges })
  return sealLiveEvidenceView({
    kind: 'fact_exchanges',
    epoch: { id: 'round-1' },
    custody: 'live_custody',
    exchanges: graph.exchanges,
  })
}
function refOf(view: EvidenceView, id: string): AttestedExchangeRef {
  const ref = view.ref(id)
  if ('kind' in ref) throw new Error(`no ref for ${id}: ${ref.suffix}`)
  return ref
}
/** `bound`, or the miss's fact kind + suffix. */
function bindOutcome(
  exchanges: readonly RawFactExchangeInput[],
  dims: readonly EvidenceBindingDimension[],
): 'bound' | string {
  const view = viewOf(exchanges)
  const r = view.bind(
    refOf(view, exchanges[0]!.exchangeId),
    refOf(view, exchanges[1]!.exchangeId),
    dims,
    {
      baseline: null,
    },
  )
  return 'kind' in r && r.kind === 'miss' ? `${r.fact.kind}:${r.fact.suffix}` : 'bound'
}

describe('pmr-59b34e222d6f: the real broker projection reaches the kernel through the one host ADT', () => {
  const provenance = {
    personaHandle: 'alice',
    vaultHeaderNames: [],
    vaultCookieNames: ['sid'],
  }

  it('hostWireAuthCustodyOf output seals as attested custody carrying the broker persona binding', () => {
    const custody = hostWireAuthCustodyOf(
      {
        wireCredentialAtoms: [stamped('sid', SESSION, 'pre_run_vault')],
        setCookieTransitions: [],
        livenessAblatedAtomHmac: null,
      },
      provenance,
    )
    const g = buildEvidenceFactGraph({
      exchanges: [
        ex('x1', 1, { actorPersona: 'guest', wireAuthCustody: { kind: 'projected', custody } }),
      ],
    })
    const f = g.exchanges[0]!
    assert.deepEqual(f.wireAuthCustody?.hostPersonaBinding, persona('alice', [SESSION]))
    assert.equal(f.canonicalActor, 'alice')
    assert.ok(Object.isFrozen(f.wireAuthCustody))
  })

  it('a jar-only hop carrying atoms (host `unbound`) is never anonymous nor a persona contradiction', () => {
    const jarOnly = hostWireAuthCustodyOf(
      {
        wireCredentialAtoms: [stamped('sid', SESSION, 'in_run_jar')],
        setCookieTransitions: [],
        livenessAblatedAtomHmac: null,
      },
      { personaHandle: null, vaultHeaderNames: [], vaultCookieNames: [] },
    )
    assert.equal(jarOnly.hostPersonaBinding.kind, 'unbound')
    const vault = hostWireAuthCustodyOf(
      {
        wireCredentialAtoms: [stamped('sid', SESSION, 'pre_run_vault')],
        setCookieTransitions: [],
        livenessAblatedAtomHmac: null,
      },
      provenance,
    )
    const exchanges = [
      ex('a', 1, { wireAuthCustody: { kind: 'projected', custody: vault } }),
      ex('b', 2, { wireAuthCustody: { kind: 'projected', custody: jarOnly } }),
    ]
    const g = buildEvidenceFactGraph({ exchanges })
    assert.equal(g.exchanges[1]!.canonicalActor, 'alice')
    assert.equal(g.exchanges[1]!.isAnonymous, false)
    assert.equal(bindOutcome(exchanges, ['persona']), 'unobserved:persona_unobserved')
    assert.equal(bindOutcome(exchanges, ['principal']), 'bound')
  })
})

describe('C104a W0-A1 fact graph: identity comes from the broker HostPersonaBinding, never the label', () => {
  it('an authenticated vault persona named guest is NOT anonymous', () => {
    const custody = projected([atom('sid', SESSION)], persona('guest', [SESSION]))
    const g = buildEvidenceFactGraph({
      exchanges: [ex('x1', 1, { actorPersona: 'guest', wireAuthCustody: custody })],
    })
    const f = g.exchanges[0]!
    assert.equal(f.canonicalActor, 'guest')
    assert.equal(f.isAnonymous, false)
    assert.notEqual(f.wireAuthCustody, null)
  })

  it('unattested legacy custody keeps a configured guest persona authenticated (no label regex)', () => {
    const g = buildEvidenceFactGraph({
      exchanges: [ex('x1', 1, { actorPersona: 'guest', requestHeaders: {} })],
    })
    assert.equal(g.exchanges[0]!.canonicalActor, 'guest')
    assert.equal(g.exchanges[0]!.wireAuthCustody, null)
  })

  it('an unprojected plane seals as unattested', () => {
    const g = buildEvidenceFactGraph({
      exchanges: [
        ex('x1', 1, { wireAuthCustody: { kind: 'unprojected', reason: 'broker_unprojected' } }),
      ],
    })
    assert.equal(g.exchanges[0]!.wireAuthCustody, null)
  })

  it('a persona stamp named like the unauthenticated persona is authenticated (binding beats label)', () => {
    const custody = projected([atom('sid', SESSION)], persona('anonymous', [SESSION]))
    const g = buildEvidenceFactGraph({
      exchanges: [ex('x1', 1, { actorPersona: 'anonymous', wireAuthCustody: custody })],
    })
    assert.equal(g.exchanges[0]!.canonicalActor, 'anonymous')
    assert.equal(g.exchanges[0]!.isAnonymous, false)
  })

  it('a malformed projected record seals as unattested, never as a partial attestation', () => {
    const blank = projected([atom('sid', '')], persona('alice', [SESSION]))
    const offWire = projected([atom('sid', SESSION)], persona('alice', ['hmac-not-on-wire']))
    const noHandle = projected([atom('sid', SESSION)], persona(' ', [SESSION]))
    const withheldOnWire = projected([atom('sid', SESSION)], UNBOUND, SESSION)
    const g = buildEvidenceFactGraph({
      exchanges: [blank, offWire, noHandle, withheldOnWire].map((c, i) =>
        ex(`x${i}`, i + 1, { wireAuthCustody: c }),
      ),
    })
    assert.deepEqual(
      g.exchanges.map(f => f.wireAuthCustody),
      [null, null, null, null],
    )
  })
})

describe('C104a W0-A1 seal principal axis: broker credential atom sets', () => {
  const alice = persona('alice', [SESSION])

  it('equal atom sets bind; disjoint sets contradict (clean twin)', () => {
    const same = [
      ex('a', 1, { wireAuthCustody: projected([atom('sid', SESSION)], alice) }),
      ex('b', 2, { wireAuthCustody: projected([atom('sid', SESSION)], alice) }),
    ]
    assert.equal(bindOutcome(same, ['principal']), 'bound')
    assert.equal(bindOutcome(same, ['principal', 'persona']), 'bound')
    const bob = persona('bob', ['hmac-session-bob'])
    const disjoint = [
      ex('a', 1, { wireAuthCustody: projected([atom('sid', SESSION)], alice) }),
      ex('b', 2, { wireAuthCustody: projected([atom('sid', 'hmac-session-bob')], bob) }),
    ]
    assert.equal(bindOutcome(disjoint, ['principal']), 'contradicted:principal_unbound')
  })

  it('a rotating CSRF cookie over the same session is unobserved, never a principal contrast', () => {
    const exchanges = [
      ex('a', 1, {
        wireAuthCustody: projected([atom('sid', SESSION), atom('csrf', 'hmac-csrf-1')], alice),
      }),
      ex('b', 2, {
        wireAuthCustody: projected([atom('sid', SESSION), atom('csrf', 'hmac-csrf-2')], alice),
      }),
    ]
    assert.equal(bindOutcome(exchanges, ['principal']), 'unobserved:principal_unobserved')
  })

  it('a liveness-ablation hop (broker withheld a persona atom) is unobserved', () => {
    const exchanges = [
      ex('a', 1, {
        wireAuthCustody: projected([atom('sid', SESSION), atom('rm', 'hmac-rm')], alice),
      }),
      ex('b', 2, { wireAuthCustody: projected([atom('sid', SESSION)], alice, 'hmac-rm') }),
    ]
    assert.equal(bindOutcome(exchanges, ['principal']), 'unobserved:principal_unobserved')
  })

  it('mixed attested / unattested custody is unobserved, never a header-string comparison', () => {
    const exchanges = [
      ex('a', 1, { wireAuthCustody: projected([atom('sid', SESSION)], alice) }),
      ex('b', 2),
    ]
    assert.equal(bindOutcome(exchanges, ['principal']), 'unobserved:principal_unobserved')
  })

  it('unattested legacy fixtures keep the credential-header comparison', () => {
    const same = { cookie: 'sid=s' }
    assert.equal(
      bindOutcome(
        [ex('a', 1, { requestHeaders: same }), ex('b', 2, { requestHeaders: same })],
        ['principal'],
      ),
      'bound',
    )
    assert.equal(
      bindOutcome(
        [ex('a', 1, { requestHeaders: same }), ex('b', 2, { requestHeaders: { cookie: 'sid=t' } })],
        ['principal'],
      ),
      'contradicted:principal_unbound',
    )
  })
})

describe('C104a W0-A1 seal persona axis: same handle AND only vault atoms on the wire', () => {
  const alice = persona('alice', [SESSION])

  it('raw cookie injection under a persona handle never binds the persona axis', () => {
    const exchanges = [
      ex('a', 1, { wireAuthCustody: projected([atom('sid', SESSION)], alice) }),
      ex('b', 2, {
        wireAuthCustody: projected([atom('sid', SESSION), atom('role', 'hmac-injected')], alice),
      }),
    ]
    assert.equal(bindOutcome(exchanges, ['persona']), 'unobserved:persona_unobserved')
    assert.notEqual(bindOutcome(exchanges, ['principal', 'persona']), 'bound')
  })

  it('a different persona handle contradicts', () => {
    const bob = persona('bob', [SESSION])
    assert.equal(
      bindOutcome(
        [
          ex('a', 1, { wireAuthCustody: projected([atom('sid', SESSION)], alice) }),
          ex('b', 2, { wireAuthCustody: projected([atom('sid', SESSION)], bob) }),
        ],
        ['persona'],
      ),
      'contradicted:persona_unbound',
    )
  })

  it('unbound or unattested custody carries no persona: unobserved, never bound', () => {
    const anon = projected([], UNBOUND)
    assert.equal(
      bindOutcome(
        [ex('a', 1, { wireAuthCustody: anon }), ex('b', 2, { wireAuthCustody: anon })],
        ['persona'],
      ),
      'unobserved:persona_unobserved',
    )
    assert.equal(
      bindOutcome([ex('a', 1), ex('b', 2)], ['persona']),
      'unobserved:persona_unobserved',
    )
  })
})

type PinSide = {
  readonly atoms: readonly (readonly [string, string])[]
  /** The persona atom the broker withheld on this (liveness-ablation) hop, `null` = none. */
  readonly withheld: string | null
  /** Persona handle the broker vault bound every listed atom to (`null` = host `unbound`). */
  readonly handle: string | null
}
type PrincipalPin = {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly a: PinSide
  readonly b: PinSide
  readonly expected: { readonly principal: string }
}
const CASE_ID = 'r305-c104a-w0-a1-isolated-atom-cross-ride-principal-fp'
const corpus = JSON.parse(
  readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly principalAxisPins: readonly PrincipalPin[]
}
const custodyOf = (s: PinSide): WireAuthCustodyPlane =>
  projected(
    s.atoms.map(([n, h]) => atom(n, h)),
    s.handle === null
      ? UNBOUND
      : persona(
          s.handle,
          s.atoms.map(([, h]) => h),
        ),
    s.withheld,
  )

describe('R3-05 C104a W0-A1: credential atom sets contrast only over disjoint wires', () => {
  it('the corpus case is a rejecting FP pin with fp and tp principal pins', () => {
    assert.equal(corpus.id, CASE_ID)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.principalAxisPins.some(p => p.side === 'fp'))
    assert.ok(corpus.principalAxisPins.some(p => p.side === 'tp'))
  })
  for (const pin of corpus.principalAxisPins) {
    it(`${pin.side} ${pin.id}: principal reads ${pin.expected.principal}`, () => {
      const exchanges = [
        ex('a', 1, { wireAuthCustody: custodyOf(pin.a) }),
        ex('b', 2, { wireAuthCustody: custodyOf(pin.b) }),
      ]
      const got = bindOutcome(exchanges, ['principal'])
      assert.equal(got, pin.expected.principal)
      if (pin.side === 'fp') assert.notEqual(got, 'contradicted:principal_unbound')
    })
  }
})

const GUEST_CASE_ID = 'r305-c104a-w0-a1-review2-credentialless-guest-reader-public-veto-fp'
const guestCase = JSON.parse(
  readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${GUEST_CASE_ID}.json`), 'utf8'),
) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
}

describe('R3-05 C104a W0-A1 review 2: a credentialless guest-labelled read stays a public observation', () => {
  const graphOf = (guestHeaders: Readonly<Record<string, string>>) =>
    buildEvidenceFactGraph({
      exchanges: [
        ex('seed', 1, { requestHeaders: { authorization: 'Bearer a' } }),
        ex('pub', 2, { actorPersona: 'guest', requestHeaders: guestHeaders }),
        ex('prb', 3, { actorPersona: 'mallory', requestHeaders: { authorization: 'Bearer m' } }),
      ],
    })
  it('the corpus case is a rejecting FP pin', () => {
    assert.equal(guestCase.id, GUEST_CASE_ID)
    assert.equal(guestCase.side, 'fp')
    assert.equal(guestCase.expected.confirmed, false)
  })
  it('fp: no label regex, yet the credentialless guest 2xx read still fires the public veto', () => {
    const g = graphOf({})
    assert.equal(g.exchanges[1]!.canonicalActor, 'guest')
    assert.ok(g.publicVetoes.some(v => v.exchangeId === 'pub'))
  })
  it('tp clean twin: a credentialed guest persona is a named reader, not a public observation', () => {
    const g = graphOf({ authorization: 'Bearer g' })
    assert.ok(!g.publicVetoes.some(v => v.exchangeId === 'pub'))
  })
})
