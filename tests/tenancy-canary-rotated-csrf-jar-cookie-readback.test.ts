/**
 * @kernel recall-2a607a6b51 (R3-05) `tenancy_canary` readback binding (`sameRequestPlane`, `oracles/tenancy-peer-isolation.ts`):
 * jar-rotation provenance. The owner's before-read (the anchor) is answered with a `Set-Cookie` that rotates the
 * session jar's CSRF cookie, so the owner's after-read rides the rotated value. Since arm-identity W1 a same-principal
 * readback bound only as `same_wire` (an identical atom multiset), so this genuine cross-tenant write was rejected.
 *
 * Fix: the after-read binds when every differing cookie is a non-guest jar entry holding exactly the value the anchor's
 * OWN sealed broker custody minted (`wireAuthCustody.setCookieTransitions`), in sealed host order. The clean twin the
 * W1 veto closed (the jar's `current_org` switched with no anchor mint) still rejects, as does every twin that changes
 * one provenance fact (the minted value, the minting exchange, the atom's custody source, a cleared cookie, an
 * unprojected custody). The twins differ from the TP only by those host facts, never by a cookie name.
 * Synthetic generic fixtures only (`owner_a` / `member_b`, `tenant-a` / `tenant-b`); defensive QA verification.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import { freezeHostArmIdentity } from '../src/server/core/ports/arm-identity-port.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'

const ORIGIN = 'http://127.0.0.1:4431'
const VC = 'kovo_tc_3e5a7c9b1d2f4068a1c3e5b7d9f20416'
const MUT = 'kovo_tc_8d6b4f2a0c1e3957b9d1f3a5c7e9b2d4'
const OBJ = '/api/notes/42'
const DOMAIN = 'd'.repeat(64)
const TOKEN_A = '1'.repeat(64)
const TOKEN_B = '2'.repeat(64)
const CSRF_OLD = 'c'.repeat(64)
const CSRF_NEW = 'e'.repeat(64)
const ORG_A = 'a'.repeat(64)
const ORG_B = 'b'.repeat(64)
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'owner_a', tenant: 'tenant-a', role: 'owner', auth: 'Bearer rc-owner-a' }
const PROBER = {
  persona: 'member_b',
  tenant: 'tenant-b',
  role: 'owner',
  auth: 'Bearer rc-member-b',
}
type Actor = typeof OWNER | null

type Source =
  | { kind: 'jar_entry'; guest: boolean }
  | { kind: 'caller_supplied'; observedInRun: boolean }
interface Jar {
  readonly csrf?: string | null
  readonly org?: string
  readonly csrfSource?: Source
}
const JAR = { kind: 'jar_entry', guest: false } as const

/** The owner's sealed egress identity: its vault Bearer plus the jar's `csrf_token` / `current_org` cookies. */
const ownerArm = (j: Jar = {}) =>
  freezeHostArmIdentity({
    kind: 'attested',
    domain: DOMAIN,
    principal: {
      kind: 'persona',
      handle: OWNER.persona,
      tenant: OWNER.tenant,
      vaultAtomHmacs: [TOKEN_A],
    },
    atoms: [
      {
        carrier: 'header',
        name: 'authorization',
        valueHmac: TOKEN_A,
        source: { kind: 'persona_vault', persona: OWNER.persona },
      },
      ...(j.csrf === null
        ? []
        : [
            {
              carrier: 'cookie',
              name: 'csrf_token',
              valueHmac: j.csrf ?? CSRF_OLD,
              source: j.csrfSource ?? JAR,
            },
          ]),
      { carrier: 'cookie', name: 'current_org', valueHmac: j.org ?? ORG_A, source: JAR },
    ],
    negotiation: [],
  })
const proberArm = freezeHostArmIdentity({
  kind: 'attested',
  domain: DOMAIN,
  principal: {
    kind: 'persona',
    handle: PROBER.persona,
    tenant: PROBER.tenant,
    vaultAtomHmacs: [TOKEN_B],
  },
  atoms: [
    {
      carrier: 'header',
      name: 'authorization',
      valueHmac: TOKEN_B,
      source: { kind: 'persona_vault', persona: PROBER.persona },
    },
  ],
  negotiation: [],
})
const anonArm = freezeHostArmIdentity({
  kind: 'attested',
  domain: DOMAIN,
  principal: { kind: 'anonymous' },
  atoms: [],
  negotiation: [],
})

type Transition =
  | { kind: 'minted'; name: string; valueHmac: string }
  | { kind: 'cleared'; name: string }
/** The owner hop's projected broker custody: its request atoms and the response's `Set-Cookie` transitions. */
const ownerCustody = (transitions: readonly Transition[], csrf = CSRF_OLD) => ({
  kind: 'projected' as const,
  custody: {
    wireCredentialAtoms: [
      { carrier: 'header' as const, name: 'authorization', valueHmac: TOKEN_A },
      { carrier: 'cookie' as const, name: 'csrf_token', valueHmac: csrf },
      { carrier: 'cookie' as const, name: 'current_org', valueHmac: ORG_A },
    ],
    setCookieTransitions: transitions,
    livenessAblatedAtomHmac: null,
    hostPersonaBinding: {
      kind: 'persona' as const,
      personaHandle: OWNER.persona,
      atomHmacs: [TOKEN_A],
    },
  },
})

function ex(
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  status: number,
  body: unknown,
  extra: Record<string, unknown>,
  req?: unknown,
): TenancyCanaryExchange {
  return Object.assign(
    {
      exchangeId: id,
      seq,
      origin: ORIGIN,
      method,
      path: OBJ,
      requestHeaders: { ...JSON_HDR, ...(actor ? { authorization: actor.auth } : {}) },
      ...(req === undefined ? {} : { requestBody: JSON.stringify(req) }),
      status,
      responseHeaders: JSON_HDR,
      responseBody: JSON.stringify(body),
      responseJson: body,
      actorPersona: actor?.persona ?? null,
      actorTenant: actor?.tenant ?? null,
      actorRole: actor?.role ?? null,
    },
    extra,
  ) as TenancyCanaryExchange
}

interface Case {
  /** The anchor (before-read) response's sealed `Set-Cookie` transitions (`null`: custody unprojected). */
  readonly anchorMints?: readonly Transition[] | null
  /** A `Set-Cookie` minted on another owner hop between the anchor and the probe (never the anchor's own). */
  readonly otherMints?: readonly Transition[]
  /** The after-read's jar. */
  readonly afterJar?: Jar
  readonly mode?: 'write' | 'delete'
}
const ROTATE: readonly Transition[] = [{ kind: 'minted', name: 'csrf_token', valueHmac: CSRF_NEW }]

function run(c: Case = {}) {
  const mode = c.mode ?? 'write'
  const anchorMints = c.anchorMints === undefined ? ROTATE : c.anchorMints
  const setup = ex(
    'setup',
    1,
    OWNER,
    'POST',
    201,
    { id: 42 },
    { armIdentity: ownerArm() },
    { title: VC },
  )
  const before = ex(
    'before',
    2,
    OWNER,
    'GET',
    200,
    { id: 42, title: VC },
    {
      armIdentity: ownerArm(),
      ...(anchorMints === null ? {} : { wireAuthCustody: ownerCustody(anchorMints) }),
    },
  )
  const other = c.otherMints
    ? [
        ex(
          'own_list',
          3,
          OWNER,
          'GET',
          200,
          { id: 42, title: VC },
          {
            armIdentity: ownerArm(),
            wireAuthCustody: ownerCustody(c.otherMints),
          },
        ),
      ]
    : []
  const req = mode === 'write' ? { title: MUT } : undefined
  const probe = ex(
    'probe',
    4,
    PROBER,
    mode === 'write' ? 'PUT' : 'DELETE',
    200,
    { ok: true },
    {
      armIdentity: proberArm,
    },
    req,
  )
  const anon = ex(
    'anon',
    mode === 'write' ? 5 : 3,
    null,
    probe.method,
    401,
    { error: 'unauthorized' },
    { armIdentity: anonArm },
    req,
  )
  const after =
    mode === 'write'
      ? ex(
          'after',
          6,
          OWNER,
          'GET',
          200,
          { id: 42, title: MUT },
          { armIdentity: ownerArm(c.afterJar ?? { csrf: CSRF_NEW }) },
        )
      : ex(
          'after',
          6,
          OWNER,
          'GET',
          404,
          { error: 'not found' },
          { armIdentity: ownerArm(c.afterJar ?? { csrf: CSRF_NEW }) },
        )
  const input: TenancyCanaryInput = {
    priorRunGrants: [],
    mode,
    victimCanary: VC,
    ...(mode === 'write' ? { mutationCanary: MUT } : {}),
    hostMintLedger: [
      {
        canary: VC,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
      ...(mode === 'write'
        ? [
            {
              canary: MUT,
              ownerPersona: PROBER.persona,
              ownerTenant: PROBER.tenant,
              purpose: 'attacker_mutation' as const,
              mintedInExchangeId: 'probe',
            },
          ]
        : []),
    ],
    beforeReadExchange: before,
    probeExchange: probe,
    afterReadExchange: after,
    anonExchanges: [anon],
    controlExchanges: [],
    transcript: [setup, ...other, anon],
  }
  const v = evaluateTenancyCanary(input)
  return v.confirmed ? 'confirmed' : `${v.rejectedBy}`
}

const MISMATCH = 'readback_operation_mismatch'

test('recall-2a607a6b51 TP: an after-read riding the CSRF cookie the anchor itself rotated binds and confirms', () => {
  // The same-wire control (no rotation at all) confirms, so the rotation is the only moving part.
  assert.equal(run({ anchorMints: [], afterJar: {} }), 'confirmed')
  assert.equal(run(), 'confirmed')
  // An anchor re-issue of the unchanged value (a refresh) is a rotation to the same atom: still one jar.
  assert.equal(
    run({
      anchorMints: [{ kind: 'minted', name: 'csrf_token', valueHmac: CSRF_OLD }],
      afterJar: {},
    }),
    'confirmed',
  )
  // A cookie the anchor introduced (none rode the anchor) and the after-read carries: the jar's own state transition.
  assert.equal(run({ afterJar: { csrf: CSRF_NEW } }), 'confirmed')
})

test('recall-2a607a6b51 clean twins: a jar change without the anchor mint never binds the after-read', () => {
  // The W1 clean twin: the jar's `current_org` selector switched with no anchor mint (an org switch elsewhere).
  assert.equal(run({ anchorMints: [], afterJar: { org: ORG_B } }), MISMATCH)
  // The anchor rotated the CSRF cookie, but the selector ALSO switched: the unminted atom still never binds.
  assert.equal(run({ afterJar: { csrf: CSRF_NEW, org: ORG_B } }), MISMATCH)
  // The after-read holds a CSRF value the anchor never minted.
  assert.equal(run({ afterJar: { csrf: 'f'.repeat(64) } }), MISMATCH)
  // The rotation was minted on another owner hop, never the anchor's own response.
  assert.equal(run({ anchorMints: [], otherMints: ROTATE }), MISMATCH)
  // No projected broker custody on the anchor: no provenance.
  assert.equal(run({ anchorMints: null }), MISMATCH)
  // The anchor both minted and cleared the name (or minted it twice): ambiguous, never a rotation.
  assert.equal(run({ anchorMints: [...ROTATE, { kind: 'cleared', name: 'csrf_token' }] }), MISMATCH)
  assert.equal(
    run({
      anchorMints: [...ROTATE, { kind: 'minted', name: 'csrf_token', valueHmac: 'f'.repeat(64) }],
    }),
    MISMATCH,
  )
  // The anchor cleared the cookie and the after-read dropped it: a cleared cookie is never a minted rotation.
  assert.equal(
    run({ anchorMints: [{ kind: 'cleared', name: 'csrf_token' }], afterJar: { csrf: null } }),
    MISMATCH,
  )
  // The minted value rides as a caller-supplied cookie or a guest jar entry, never the owner jar's own.
  for (const csrfSource of [
    { kind: 'caller_supplied', observedInRun: true },
    { kind: 'jar_entry', guest: true },
  ] as const)
    assert.equal(
      run({ afterJar: { csrf: CSRF_NEW, csrfSource } }),
      MISMATCH,
      JSON.stringify(csrfSource),
    )
})

test('recall-2a607a6b51 delete mode: a switched selector 404 is never a deletion; the rotated CSRF readback is', () => {
  assert.equal(run({ mode: 'delete' }), 'confirmed')
  assert.equal(run({ mode: 'delete', anchorMints: [], afterJar: { org: ORG_B } }), MISMATCH)
  assert.equal(run({ mode: 'delete', afterJar: { csrf: CSRF_NEW, org: ORG_B } }), MISMATCH)
})
