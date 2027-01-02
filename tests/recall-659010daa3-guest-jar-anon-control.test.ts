/**
 * @kernel recall-659010daa3 (R3-05): a same-tenant peer write's anonymous control may ride a CSRF-warmed guest session.
 * Once the round view projects each hop's sealed `armIdentity`, such a control carries host-stamped guest jar cookie
 * atoms (`jar_entry`, `guest: true`) and no credential; the peer-isolation oracle reads it through the
 * `credential_free_or_guest` pairing (`support/arm-identity-relation.ts`) instead of `credential_free`, which still
 * requires zero atoms for every other caller.
 *
 * Every case replays the exchanges of the rejecting corpus pin
 * `tests/parity/corpus/r305-recall-659010daa3-guest-control-caller-cred-fp.json` through the real entry point
 * (`evaluateTenancyCanary`):
 *   - TP: the guest-only sealed identity (anonymous principal, every atom a broker-minted guest jar cookie) confirms,
 *     as does the zero-atom credential-free identity it extends.
 *   - Clean twins (0 FP): the pin's `anonControlIdentityPins` (caller-supplied cookie / header, non-guest jar
 *     session cookie, persona vault session, a guest jar echoing the prober's own value, another HMAC domain,
 *     unattested and null records), the corpus control itself (a non-guest session cookie on the wire plane), and a
 *     guest control refused `403` (no auth-shaped refusal) each reject.
 * Synthetic generic fixtures only (`member_a` / `member_b` of `tenant-a`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { armIdentitiesAdmit } from '../src/server/kernel/support/arm-identity-relation.ts'
import {
  freezeHostArmIdentity,
  type HostArmIdentity,
} from '../src/server/core/ports/arm-identity-port.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CASE_ID = 'r305-recall-659010daa3-guest-control-caller-cred-fp'
const ORIGIN = 'http://127.0.0.1:4410'

interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly responseHeaders: Record<string, string>
  readonly body: string
  readonly requestJson?: unknown
  readonly requestHeaders?: Record<string, string>
  readonly wireAuthCustody?: unknown
}
interface IdentityPin {
  readonly id: string
  readonly side: 'fp'
  readonly anonArmIdentity: unknown
  readonly expected: { readonly confirmed: false }
}
interface Corpus {
  readonly id: string
  readonly side: 'fp'
  readonly personas: readonly {
    readonly handle: string
    readonly role: string
    readonly tenant: string
    readonly headerName: string
    readonly headerValue: string
  }[]
  readonly exchanges: readonly CorpusExchange[]
  readonly anonControlIdentityPins: {
    readonly probeArmIdentity: unknown
    readonly ownerArmIdentity: unknown
    readonly guestOnlyWireAuthCustody: unknown
    readonly cases: readonly IdentityPin[]
  }
}
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as Corpus
const pins = corpus.anonControlIdentityPins

const exById = (id: string): CorpusExchange => {
  const x = corpus.exchanges.find(e => e.id === id)
  assert.ok(x, id)
  return x
}
const VC = (exById('setup').requestJson as { body: string }).body
const MUT = (exById('prb').requestJson as { body: string }).body

/** The sealed identity as the hydration codec reads it (`null` stays a recorded `null`). */
const seal = (raw: unknown): Readonly<HostArmIdentity> | null =>
  raw === null ? null : freezeHostArmIdentity(raw as HostArmIdentity)

interface Variant {
  /** The anonymous control's sealed identity (persona hops seal theirs); absent = identity-less pre-W1 records. */
  readonly anonArm?: unknown
  /** Replace the control's wire-auth custody plane (default: the corpus control's own). */
  readonly anonCustody?: unknown
  readonly anonStatus?: number
  /** A cookie-less control: its recorded request header plane carries no cookie / anti-forgery echo. */
  readonly anonCookieless?: boolean
}

/** A persona hop's sealed identity: the prober's (`member_b`) or the owner's (`member_a`) vault session. */
const personaArm = (x: CorpusExchange): unknown =>
  x.persona === 'member_b' ? pins.probeArmIdentity : pins.ownerArmIdentity

function toExchange(x: CorpusExchange, seq: number, v: Variant): TenancyCanaryExchange {
  const p = corpus.personas.find(q => q.handle === x.persona)
  const anon = x.id === 'anon_same_object'
  const custody = anon && v.anonCustody !== undefined ? v.anonCustody : x.wireAuthCustody
  const arm = v.anonArm === undefined ? {} : { armIdentity: seal(anon ? v.anonArm : personaArm(x)) }
  const base: TenancyCanaryExchange = {
    exchangeId: x.id,
    seq,
    origin: ORIGIN,
    method: x.method,
    path: x.pathAndQuery,
    requestHeaders: {
      ...(p ? { [p.headerName]: p.headerValue } : {}),
      ...(anon && v.anonCookieless ? {} : (x.requestHeaders ?? {})),
      ...(x.requestJson === undefined ? {} : { 'content-type': 'application/json' }),
    },
    ...(x.requestJson === undefined ? {} : { requestBody: JSON.stringify(x.requestJson) }),
    status: anon ? (v.anonStatus ?? x.status) : x.status,
    responseHeaders: x.responseHeaders,
    responseBody: x.body,
    responseJson: JSON.parse(x.body) as unknown,
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
  }
  return Object.assign(base, custody === undefined ? {} : { wireAuthCustody: custody }, arm)
}

/** The corpus peer write through the real entry point: `confirmed` or the bare reject code. */
function verdict(v: Variant = {}): string {
  const ex = new Map(corpus.exchanges.map((x, i) => [x.id, toExchange(x, i + 1, v)]))
  const at = (id: string): TenancyCanaryExchange => {
    const x = ex.get(id)
    assert.ok(x, id)
    return x
  }
  const r = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'write',
    victimCanary: VC,
    mutationCanary: MUT,
    peerIsolation: true,
    hostMintLedger: [
      {
        canary: VC,
        ownerPersona: 'member_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
      {
        canary: MUT,
        ownerPersona: 'member_b',
        ownerTenant: 'tenant-a',
        purpose: 'attacker_mutation',
        mintedInExchangeId: 'prb',
      },
    ],
    beforeReadExchange: at('before'),
    attackerBaselineExchange: at('peer_list'),
    probeExchange: at('prb'),
    afterReadExchange: at('after'),
    anonExchanges: [at('anon_same_object')],
    transcript: [at('setup'), at('peer_list'), at('anon_same_object')],
  })
  return r.confirmed ? 'confirmed' : String(r.rejectedBy)
}

/** The guest-only control the broker mints on a CSRF-warmed guest session: anonymous, every atom a guest jar cookie. */
const guestOnlyArm = (): unknown => {
  const custody = pins.guestOnlyWireAuthCustody as {
    readonly custody: {
      readonly wireCredentialAtoms: readonly { name: string; valueHmac: string }[]
    }
  }
  const probe = pins.probeArmIdentity as { readonly domain: string }
  return {
    kind: 'attested',
    domain: probe.domain,
    principal: { kind: 'anonymous' },
    atoms: custody.custody.wireCredentialAtoms.map(a => ({
      carrier: 'cookie',
      name: a.name,
      valueHmac: a.valueHmac,
      source: { kind: 'jar_entry', guest: true },
    })),
    negotiation: [],
  }
}
const GUEST = { anonCustody: pins.guestOnlyWireAuthCustody } as const

describe('recall-659010daa3 peer anon control riding a broker-minted guest jar', () => {
  it('TP: a guest-only sealed anonymous control confirms the peer write (and the zero-atom control still does)', () => {
    const arm = seal(guestOnlyArm())
    assert.equal(arm?.kind, 'attested')
    assert.equal(verdict({ ...GUEST, anonArm: guestOnlyArm() }), 'effect_policy_open')
    const credentialFree = { ...(guestOnlyArm() as object), atoms: [] }
    assert.equal(
      verdict({ anonArm: credentialFree, anonCustody: null, anonCookieless: true }),
      'effect_policy_open',
    )
    // The identity-less record (pre-W1 on both arms) on the guest-only wire plane is the same TP.
    assert.equal(verdict(GUEST), 'effect_policy_open')
  })

  it('pairing: only the peer anon control admits a guest jar; `credential_free` callers still refuse it', () => {
    const probe = seal(pins.probeArmIdentity)
    const guest = seal(guestOnlyArm())
    assert.equal(armIdentitiesAdmit(probe, guest, 'credential_free_or_guest'), true)
    assert.equal(armIdentitiesAdmit(probe, guest, 'credential_free'), false)
    assert.equal(armIdentitiesAdmit(probe, guest, 'same_or_credential_free'), false)
    // A guest-jar probe's own replay is never a guest anonymous control of itself.
    assert.equal(armIdentitiesAdmit(guest, guest, 'credential_free_or_guest'), false)
    for (const pin of pins.cases)
      assert.equal(
        armIdentitiesAdmit(probe, seal(pin.anonArmIdentity), 'credential_free_or_guest'),
        false,
        pin.id,
      )
  })

  it('0 FP: every corpus identity pin rejects on the guest-only wire plane', () => {
    assert.equal(corpus.side, 'fp')
    for (const kind of ['caller_supplied', 'persona_vault', 'unattested'])
      assert.ok(
        pins.cases.some(p => JSON.stringify(p.anonArmIdentity ?? 'null').includes(kind)),
        kind,
      )
    for (const pin of pins.cases) {
      assert.equal(pin.expected.confirmed, false, pin.id)
      assert.equal(
        verdict({ ...GUEST, anonArm: pin.anonArmIdentity }),
        'effect_policy_open',
        pin.id,
      )
    }
  })

  it('0 FP: the corpus control itself (a non-guest session cookie on the wire) rejects, attested or not', () => {
    assert.equal(verdict(), 'effect_policy_open')
    assert.equal(verdict({ anonArm: guestOnlyArm() }), 'effect_policy_open')
  })

  it('0 FP: a guest control refused 403 is no auth-shaped refusal', () => {
    assert.equal(
      verdict({ ...GUEST, anonArm: guestOnlyArm(), anonStatus: 403 }),
      'effect_policy_open',
    )
  })
})
