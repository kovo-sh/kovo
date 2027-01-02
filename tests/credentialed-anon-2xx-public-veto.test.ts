/**
 * Rung 1 (`<5s`, `$0`, unmocked): an anonymous-labeled `200` makes an object public only when no credential rode it.
 *   - TP: the endpoint answers a bare request `401`, and the `200` came to a request that sent a forged header or a jar
 *     cookie. The cross-tenant read of a signed-in member stays a lead;
 *   - CLEAN: the same `200` to a request the host sealed without any credential vetoes it;
 *   - GUEST: a cookie the server hands every visitor (host-stamped guest jar) is no credential, so its `200` vetoes too,
 *     unless anything else rode along or a signed-in request carried the same value;
 *   - LEGACY: a capsule that recorded no custody at all keeps the veto.
 * SYNTHETIC capsules on a generic app.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { HmacDomainId, HostArmIdentity } from '../src/server/core/ports/arm-identity-port.ts'
import type {
  WireAuthCustodyPlane,
  WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { selectWireLeads, type SealedKisRow } from '../src/server/verify/leads/lead-admission.ts'
import { objectExposureOf } from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

const JSON_TYPE = { 'content-type': 'application/json' }
const COOKIE_ATOM = {
  carrier: 'cookie',
  name: 'sid',
  valueHmac: 'a'.repeat(64),
} as WireCredentialAtom

const custodyOf = (...wireCredentialAtoms: WireCredentialAtom[]): WireAuthCustodyPlane => ({
  kind: 'projected',
  custody: {
    wireCredentialAtoms,
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding: { kind: 'unbound' },
  },
})
const armOf = (...atoms: WireCredentialAtom[]): HostArmIdentity => ({
  kind: 'attested',
  domain: 'd'.repeat(64) as HmacDomainId,
  principal: { kind: atoms.length === 0 ? 'anonymous' : 'caller_principal' },
  atoms: atoms.map(atom => ({
    ...atom,
    source: { kind: 'caller_supplied', observedInRun: false },
  })),
  negotiation: [],
})

/** Everything the host seals on a request that sent no credential. */
const BARE: Partial<KisFact> = {
  requestHeaders: { accept: 'application/json' },
  wireAuthCustody: custodyOf(),
  armIdentity: armOf(),
  credentialFingerprint: null,
}

const fact = (exchangeId: string, seq: number, over: Partial<KisFact>): KisFact => ({
  exchangeId,
  seq,
  origin: 'http://127.0.0.1:4410/',
  method: 'GET',
  path: '/api/orgs/42/invoices',
  status: 200,
  responseHeaders: JSON_TYPE,
  responseBody: JSON.stringify({ id: 42, note: 'tenant-b invoice' }),
  actorPersona: null,
  actorTenant: null,
  isAnonymous: true,
  ...over,
})

/** A member of tenant A reads an invoice of tenant B, beside anonymous answers of the same path. */
function rowOf(id: string, anonymous: readonly Partial<KisFact>[]): SealedKisRow {
  const reasonCode = 'missing_role_restriction_premise'
  const member = { actorPersona: 'member_a', actorTenant: 'tenant-a', actorRole: 'member' }
  const snapshot = {
    schemaVersion: 1,
    oracle: 'intra_tenant_rbac',
    opId: null,
    outcome: 'rejected',
    reasonCode,
    failedStage: null,
    facts: [
      fact(`${id}-probe`, 0, { ...member, isAnonymous: false }),
      ...anonymous.map((over, i) => fact(`${id}-anon-${i}`, i + 1, over)),
    ],
    personas: [],
    claims: { probe: `${id}-probe`, anonControls: [], controls: [], transcript: null },
    canaries: [],
    policyPremise: null,
    verdict: {
      confirmed: false,
      reasonCode,
      rejectedBy: reasonCode,
      reason: reasonCode,
      missingFact: 'role_restriction_premise',
    },
  } as unknown as KernelInputSnapshotV1
  return { id, snapshot }
}

const REFUSED: Partial<KisFact> = { ...BARE, status: 401, responseBody: '{"error":"sign in"}' }

function settle(rows: readonly SealedKisRow[]) {
  const { snapshot } = rows[0]!
  const { leads, drops, wireVetoes } = selectWireLeads({ rows, confirmed: [] })
  return {
    exposure: objectExposureOf(snapshot, snapshot.facts[0]!).kind,
    leads: leads.length,
    anonDrops: drops.get('operation_anon_2xx') ?? 0,
    vetoes: wireVetoes.length,
  }
}
const ADMITTED = { exposure: 'unknown', leads: 1, anonDrops: 0, vetoes: 0 }
const VETOED = { exposure: 'public', leads: 0, anonDrops: 1, vetoes: 1 }

const CREDENTIALED: ReadonlyArray<readonly [string, Partial<KisFact>]> = [
  ['a forged Cookie header', { requestHeaders: { Cookie: 'sid=forged' } }],
  ['a forged Authorization header', { requestHeaders: { Authorization: 'Bearer forged' } }],
  ['a jar cookie bound to no persona', { wireAuthCustody: custodyOf(COOKIE_ATOM) }],
  ['an atom on the sealed arm identity', { armIdentity: armOf(COOKIE_ATOM) }],
  ['a credential fingerprint', { credentialFingerprint: 'kis-fp:0123456789abcdef' }],
]

describe('an anonymous-labeled 200 beside a 401 of the same operation', () => {
  for (const [name, over] of CREDENTIALED) {
    test(`TP: ${name} alone keeps the lead open`, () =>
      assert.deepEqual(settle([rowOf('k', [REFUSED, { ...BARE, ...over }])]), ADMITTED))

    test(`TP: ${name}, sealed in another capsule, keeps the lead open`, () => {
      const [mine, other] = [rowOf('k', [REFUSED]), rowOf('o', [{ ...BARE, ...over }])]
      assert.equal(settle([mine, other]).anonDrops, 0)
      assert.equal(settle([mine, other]).leads, 1)
    })

    test(`CLEAN: a credential-free 200 beside ${name} still vetoes`, () =>
      assert.deepEqual(settle([rowOf('k', [{ ...BARE, ...over }, BARE])]), VETOED))
  }

  test('CLEAN: a 200 sealed without any credential vetoes, in its own capsule or another', () => {
    assert.deepEqual(settle([rowOf('k', [BARE])]), VETOED)
    assert.equal(settle([rowOf('k', [REFUSED]), rowOf('o', [BARE])]).anonDrops, 2)
  })
})

describe('a capsule that recorded no custody keeps the veto', () => {
  const UNRECORDED: ReadonlyArray<readonly [string, Partial<KisFact>]> = [
    ['no field at all', {}],
    ['plain headers alone', { requestHeaders: JSON_TYPE }],
    [
      'planes the broker never projected',
      {
        wireAuthCustody: { kind: 'unprojected', reason: 'broker_unprojected' },
        armIdentity: { kind: 'unattested', reason: 'fact_log_unbound' },
      },
    ],
    ['a capsule older than arm identities', { armIdentity: { kind: 'legacy_pre_w1' } }],
    ['a blank fingerprint', { credentialFingerprint: '' }],
  ]
  for (const [name, over] of UNRECORDED)
    test(`LEGACY: ${name}`, () => assert.deepEqual(settle([rowOf('k', [over])]), VETOED))
})

describe('a 200 to a visitor who only sent the cookies the server handed out', () => {
  const FORGED_ATOM = {
    ...COOKIE_ATOM,
    name: 'role',
    valueHmac: 'b'.repeat(64),
  } as WireCredentialAtom
  const HEADER_ATOM = { ...COOKIE_ATOM, carrier: 'header', name: 'x-api-key' } as WireCredentialAtom

  type HostBinding = Extract<
    WireAuthCustodyPlane,
    { kind: 'projected' }
  >['custody']['hostPersonaBinding']
  /** Broker custody of `atoms`, with the guest stamp on the visitor cookie alone. */
  const guestCustody = (
    atoms: readonly WireCredentialAtom[],
    hostPersonaBinding: HostBinding = { kind: 'unbound' },
  ): WireAuthCustodyPlane => ({
    kind: 'projected',
    custody: {
      wireCredentialAtoms: atoms,
      setCookieTransitions: [],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding,
      guestAtomHmacs: [COOKIE_ATOM.valueHmac],
    },
  })
  const jarArm = (
    guest: boolean,
    principal: 'anonymous' | 'caller_principal' = 'anonymous',
  ): HostArmIdentity => ({
    kind: 'attested',
    domain: 'd'.repeat(64) as HmacDomainId,
    principal: { kind: principal },
    atoms: [{ ...COOKIE_ATOM, source: { kind: 'jar_entry', guest } }],
    negotiation: [],
  })
  const VISITOR: Partial<KisFact> = {
    requestHeaders: { accept: 'application/json', cookie: 'sid=visitor' },
    wireAuthCustody: guestCustody([COOKIE_ATOM]),
    armIdentity: jarArm(true),
    credentialFingerprint: null,
  }

  const PUBLIC: ReadonlyArray<readonly [string, Partial<KisFact>]> = [
    ['a read behind a consent wall', {}],
    ['a CSRF-protected write', { method: 'POST', requestBody: '{"note":"hi"}' }],
    ['a cookie header the recorder scrubbed', { requestHeaders: { accept: 'application/json' } }],
    ['custody without an arm identity', { armIdentity: { kind: 'legacy_pre_w1' } }],
    [
      'an arm identity without custody',
      { wireAuthCustody: { kind: 'unprojected', reason: 'broker_unprojected' } },
    ],
  ]
  for (const [name, over] of PUBLIC)
    test(`GUEST: ${name} vetoes`, () => {
      const row = rowOf('k', [{ ...VISITOR, ...over }])
      if (over.method !== undefined)
        Object.assign(row.snapshot.facts[0]!, {
          method: over.method,
          requestBody: over.requestBody,
        })
      assert.deepEqual(settle([row]), VETOED)
    })

  test('GUEST: a request without the cookie, refused `401`, leaves the page public', () =>
    assert.deepEqual(settle([rowOf('k', [REFUSED, VISITOR])]), VETOED))

  const CREDENTIAL_BESIDE: ReadonlyArray<readonly [string, Partial<KisFact>]> = [
    [
      'a forged cookie beside the guest one',
      { wireAuthCustody: guestCustody([COOKIE_ATOM, FORGED_ATOM]) },
    ],
    ['a header atom of the same value', { wireAuthCustody: guestCustody([HEADER_ATOM]) }],
    [
      'a credential header beside the guest cookie',
      { requestHeaders: { cookie: 'sid=visitor', 'X-Api-Key': 'forged' } },
    ],
    [
      'a guest value a signed-in request also carried (stamp dropped at settlement)',
      { wireAuthCustody: custodyOf(COOKIE_ATOM) },
    ],
    [
      'a custody bound to a persona',
      {
        wireAuthCustody: guestCustody([COOKIE_ATOM], {
          kind: 'persona',
          personaHandle: 'member_b',
          atomHmacs: [COOKIE_ATOM.valueHmac],
        }),
      },
    ],
    ['a jar cookie without the guest stamp', { armIdentity: jarArm(false) }],
    ['a caller-supplied principal', { armIdentity: jarArm(true, 'caller_principal') }],
    ['a credential fingerprint', { credentialFingerprint: 'kis-fp:0123456789abcdef' }],
  ]
  for (const [name, over] of CREDENTIAL_BESIDE)
    test(`TP: ${name} keeps the lead open`, () =>
      assert.deepEqual(settle([rowOf('k', [REFUSED, { ...VISITOR, ...over }])]), ADMITTED))
})
