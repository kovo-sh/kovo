/**
 * @kernel recall-79f6b92e91 R3-05 `sibling_canary_absence` (`oracles/tenancy-peer-isolation.ts`): two same-tenant
 * teammates that each hold their own app-set jar cookie (a per-session CSRF cookie) relate `atoms_differ`, which the
 * `any_principal` owner / prober pairing alone never admits. The owner / prober read now also binds when the prober read
 * rides the probe's own sealed context (`same_wire`), so the TP confirms; the swapped-org clean twin (the prober read
 * switched its `current_org` selector away from the probe's own) and every unbound variant keep rejecting.
 * Synthetic generic fixtures only (`tenant-a`, `teacher_a` / `teacher_b`).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import test from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  freezeHostArmIdentity,
  type HostArmIdentity,
} from '../src/server/core/ports/arm-identity-port.ts'

const ORIGIN = 'http://127.0.0.1:4466'
const VC = 'kovo_tc_5b1d3f7a9c2e4068a1b3c5d7e9f20314'
const S_OLD = 'kovo_tc_0a1b2c3d4e5f60718293a4b5c6d7e8f9'
const S_NEW = 'kovo_tc_f9e8d7c6b5a40312a1b2c3d4e5f60718'
const MUT = 'kovo_tc_7e6d5c4b3a2918f7e6d5c4b3a2918f70'
const OBJ = '/api/records/4217'
const LIST = '/api/records'
const MISSING = 'tenancy_canary/missing_peer_isolation_denial_witness'
const AUTH = {
  a: 'Bearer p114-teacher-a-0123456789',
  b: 'Bearer p114-teacher-b-0123456789',
} as const
type Who = keyof typeof AUTH

const hex = (c: string): string => c.repeat(64)
/** A sealed `tenant-a` persona arm: its vault bearer, the jar's `current_org` selector and its own CSRF cookie. */
const arm = (who: Who, o: { readonly org?: string; readonly csrf?: string } = {}) =>
  freezeHostArmIdentity({
    kind: 'attested',
    domain: hex('d'),
    principal: {
      kind: 'persona',
      handle: `teacher_${who}`,
      tenant: 'tenant-a',
      vaultAtomHmacs: [hex(who === 'a' ? '1' : '2')],
    },
    atoms: [
      {
        carrier: 'header',
        name: 'authorization',
        valueHmac: hex(who === 'a' ? '1' : '2'),
        source: { kind: 'persona_vault', persona: `teacher_${who}` },
      },
      {
        carrier: 'cookie',
        name: 'current_org',
        valueHmac: o.org ?? hex('a'),
        source: { kind: 'jar_entry', guest: false },
      },
      ...(o.csrf === undefined
        ? []
        : [
            {
              carrier: 'cookie' as const,
              name: 'csrf_token',
              valueHmac: o.csrf,
              source: { kind: 'jar_entry' as const, guest: false },
            },
          ]),
    ],
    negotiation: [],
  })
const ANON = freezeHostArmIdentity({
  kind: 'attested',
  domain: hex('d'),
  principal: { kind: 'anonymous' },
  atoms: [],
  negotiation: [],
})

function ex(
  id: string,
  seq: number,
  who: Who | null,
  method: string,
  path: string,
  body: unknown,
  identity: Readonly<HostArmIdentity> | null,
  o: { readonly status?: number; readonly req?: string } = {},
): TenancyCanaryExchange {
  const json = typeof body === 'string' ? undefined : body
  const auth = who ? AUTH[who] : null
  return Object.assign(
    {
      exchangeId: id,
      seq,
      origin: ORIGIN,
      method,
      path,
      requestHeaders: {
        ...(auth ? { authorization: auth } : {}),
        ...(o.req === undefined ? {} : { 'content-type': 'application/json' }),
      },
      ...(o.req === undefined ? {} : { requestBody: o.req }),
      status: o.status ?? 200,
      responseHeaders: { 'content-type': json === undefined ? 'text/html' : 'application/json' },
      responseBody: json === undefined ? String(body) : JSON.stringify(json),
      ...(json === undefined ? {} : { responseJson: json }),
      actorPersona: who ? `teacher_${who}` : null,
      actorTenant: who ? 'tenant-a' : null,
      actorRole: who ? 'editor' : null,
      ...(auth ? { credentialFingerprint: createHash('sha256').update(auth).digest('hex') } : {}),
    },
    { armIdentity: identity },
  )
}
const seed = (canary: string, id: string): HostCanaryMintRecord => ({
  canary,
  ownerPersona: 'teacher_a',
  ownerTenant: 'tenant-a',
  purpose: 'victim_seed',
  mintedInExchangeId: id,
})

interface Arms {
  /** The owner's sealed arm on every owner exchange (creates, t1 / t3, before / after reads). */
  readonly owner: Readonly<HostArmIdentity> | null
  /** The prober's sibling listing read t2. */
  readonly peerRead: Readonly<HostArmIdentity> | null
  /** The probe itself (default: `peerRead`). */
  readonly probe?: Readonly<HostArmIdentity> | null
}
function siblingWrite(a: Arms): string {
  const own = a.owner
  const probeArm = 'probe' in a ? (a.probe ?? null) : a.peerRead
  const row = (id: number, title: string) => ({ id, title })
  const ownerRows = [row(4216, S_OLD), row(4217, VC), row(4218, S_NEW)]
  const steps = [
    ex('mk_old', 1, 'a', 'POST', LIST, { id: 4216 }, own, { req: `{"title":"${S_OLD}"}` }),
    ex('mint', 2, 'a', 'POST', LIST, { id: 4217 }, own, { req: `{"title":"${VC}"}` }),
    ex('mk_new', 3, 'a', 'POST', LIST, { id: 4218 }, own, { req: `{"title":"${S_NEW}"}` }),
    ex('own_t1', 5, 'a', 'GET', LIST, { items: ownerRows }, own),
    ex('peer_t2', 6, 'b', 'GET', LIST, { items: [row(9001, 'own')] }, a.peerRead),
    ex('own_t3', 8, 'a', 'GET', LIST, { items: ownerRows }, own),
  ]
  const before = ex('before', 4, 'a', 'GET', OBJ, { id: 4217, title: VC }, own)
  const probe = ex('prb', 10, 'b', 'PUT', OBJ, { ok: true }, probeArm, {
    req: `{"title":"${MUT}"}`,
  })
  const after = ex('after', 11, 'a', 'GET', OBJ, { id: 4217, title: MUT }, own)
  const anon = ex('anon', 12, null, 'PUT', OBJ, 'Unauthorized', ANON, {
    status: 401,
    req: `{"title":"${MUT}"}`,
  })
  const v = evaluateTenancyCanary({
    priorRunGrants: [],
    mode: 'write',
    victimCanary: VC,
    mutationCanary: MUT,
    peerIsolation: true,
    hostMintLedger: [
      seed(VC, 'mint'),
      seed(S_OLD, 'mk_old'),
      seed(S_NEW, 'mk_new'),
      {
        canary: MUT,
        ownerPersona: 'teacher_b',
        ownerTenant: 'tenant-a',
        purpose: 'attacker_mutation',
        mintedInExchangeId: 'prb',
      },
    ],
    beforeReadExchange: before,
    probeExchange: probe,
    afterReadExchange: after,
    anonExchanges: [anon],
    transcript: [...steps, anon],
  })
  return v.confirmed ? 'confirmed' : `tenancy_canary/${v.rejectedBy}`
}

const OWNER = arm('a', { csrf: hex('c') })
const PEER = arm('b', { csrf: hex('e') })

test('recall-79f6b92e91 TP: teammates each holding their own per-session CSRF jar cookie confirm', () => {
  // Control: one shared context (no per-session cookie) already binds `other_persona_same_scope`.
  assert.equal(siblingWrite({ owner: arm('a'), peerRead: arm('b') }), 'confirmed')
  // The regression: distinct non-vault atoms (`atoms_differ`) on two same-tenant personas; the prober read rides the
  // probe's own sealed context.
  assert.equal(siblingWrite({ owner: OWNER, peerRead: PEER }), 'confirmed')
})

test('recall-79f6b92e91 clean twins: a swapped selector, an unbound probe context, the owner persona never bind', () => {
  // Swapped-org twin: the prober read switched `current_org` away from the probe's own context (and the owner's).
  assert.equal(
    siblingWrite({
      owner: OWNER,
      peerRead: arm('b', { org: hex('b'), csrf: hex('e') }),
      probe: PEER,
    }),
    MISSING,
  )
  // The same swap with no per-session cookie (the pre-existing `atoms_differ` twin) still rejects.
  assert.equal(
    siblingWrite({ owner: arm('a'), peerRead: arm('b', { org: hex('b') }), probe: arm('b') }),
    MISSING,
  )
  // The prober read's CSRF cookie is not the probe's (another session of the prober): never the probe's context.
  assert.equal(
    siblingWrite({ owner: OWNER, peerRead: PEER, probe: arm('b', { csrf: hex('f') }) }),
    MISSING,
  )
  // An unattested or `null` probe identity never vouches for the prober read's context.
  const unattested = freezeHostArmIdentity({ kind: 'unattested', reason: 'duplicate_carrier' })
  assert.notEqual(siblingWrite({ owner: OWNER, peerRead: PEER, probe: unattested }), 'confirmed')
  assert.notEqual(siblingWrite({ owner: OWNER, peerRead: PEER, probe: null }), 'confirmed')
  // The prober read rides the owner's own persona with its own cookie: one principal, never two peers.
  const ownerOther = arm('a', { csrf: hex('e') })
  assert.notEqual(
    siblingWrite({ owner: OWNER, peerRead: ownerOther, probe: ownerOther }),
    'confirmed',
  )
})
