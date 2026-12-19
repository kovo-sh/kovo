// @kernel
/**
 * Scrubbed live credential headers never prove principal sameness or distinctness in `kernel/oracles/`.
 *
 * A live broker capture scrubs the credential header plane (`authorization: [redacted]`, or one normalized value shared
 * by every principal), so a raw `credKey` / `credParity(...) !== 'same'` reads two principals as one session, or an
 * unkeyed plane (`none` / `unknown`) as a distinct one. Principal identity is the sealed broker custody atoms
 * (`principalCredParity`) or the host-recorded broker fingerprint; nothing else isolates or binds a session.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { WireBindingHmac } from '../src/server/core/ports/kernel-host-ports.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateAuthStateMachineOracle,
  type AuthStateMachineClaim,
} from '../src/server/kernel/oracles/auth-state-machine.ts'
import { type IntraTenantRbacExchange } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { principalRelationOf } from '../src/server/kernel/oracles/intra-tenant-rbac-twin.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

type Raw = RawFactExchangeInput
const SCRUBBED = { authorization: '[redacted]' }
/** Sealed broker custody of one persona's injected session credential (run-scoped HMAC atoms). */
const custody = (persona: string, session = persona): Raw['wireAuthCustody'] => {
  const valueHmac = `hmac-${session}` as WireBindingHmac
  return {
    kind: 'projected',
    custody: {
      wireCredentialAtoms: [{ carrier: 'header', name: 'authorization', valueHmac }],
      setCookieTransitions: [],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding: { kind: 'persona', personaHandle: persona, atomHmacs: [valueHmac] },
    },
  }
}
const raw = (id: string, seq: number, over: Partial<Raw> = {}): Raw => ({
  exchangeId: id,
  seq,
  origin: 'https://app.test',
  method: 'GET',
  pathAndQuery: '/api/me',
  status: 200,
  responseBody: '{}',
  ...over,
})

test('principal relation: sealed custody atoms decide; a scrubbed / masked / mixed plane proves nothing', () => {
  const g = buildEvidenceFactGraph({
    exchanges: [
      raw('a1', 1, {
        actorPersona: 'alice',
        requestHeaders: SCRUBBED,
        wireAuthCustody: custody('alice'),
      }),
      raw('a2', 2, {
        actorPersona: 'alice',
        requestHeaders: SCRUBBED,
        wireAuthCustody: custody('alice'),
      }),
      raw('b1', 3, {
        actorPersona: 'bob',
        requestHeaders: SCRUBBED,
        wireAuthCustody: custody('bob'),
      }),
      raw('m1', 4, { actorPersona: 'alice', requestHeaders: SCRUBBED }),
      raw('m2', 5, { actorPersona: 'bob', requestHeaders: SCRUBBED }),
      raw('n1', 6, { actorPersona: 'alice', requestHeaders: {} }),
      raw('n2', 7, { actorPersona: 'bob', requestHeaders: {} }),
    ],
  })
  const f = (id: string): FactExchange => g.exchangesById.get(id)!
  const rel = principalRelationOf(g, [])
  assert.equal(rel.same(f('a1'), f('a2')), true, 'shared custody atoms are one principal')
  assert.equal(rel.distinct(f('a1'), f('a2')), false)
  assert.equal(
    rel.distinct(f('a1'), f('b1')),
    true,
    'distinct custody atoms are distinct principals',
  )
  assert.equal(rel.same(f('a1'), f('b1')), false)
  for (const [x, y] of [
    ['m1', 'm2'], // scrubbed header plane, no custody: masked on both sides
    ['n1', 'n2'], // credential-free header plane on both sides (`none`)
    ['a1', 'm2'], // one custody-sealed side against one header-plane side
  ] as const) {
    assert.equal(rel.same(f(x), f(y)), false, `${x}/${y} never proves one principal`)
    assert.equal(rel.distinct(f(x), f(y)), false, `${x}/${y} never proves distinct principals`)
  }
})

test('principal relation: a host-recorded broker fingerprint survives the scrub; a missing one proves nothing', () => {
  const tx = (exchangeId: string, seq: number, fp: string | null): IntraTenantRbacExchange => ({
    exchangeId,
    seq,
    origin: 'https://app.test',
    method: 'GET',
    path: '/api/me',
    status: 200,
    requestHeaders: SCRUBBED,
    actorPersona: `p-${exchangeId}`,
    actorTenant: 'org-a',
    actorRole: 'member',
    credentialFingerprint: fp,
  })
  const s1 = tx('s1', 1, 'fp-1'),
    s2 = tx('s2', 2, 'fp-1'),
    s3 = tx('s3', 3, 'fp-2'),
    s4 = tx('s4', 4, null),
    all = [s1, s2, s3, s4]
  const g = buildOracleFactGraph(all)
  const rel = principalRelationOf(g, all)
  const f = (e: IntraTenantRbacExchange): FactExchange => g.exchangesById.get(oracleFactId(e))!
  assert.equal(rel.same(f(s1), f(s2)), true, 'equal fingerprints bind one session')
  assert.equal(rel.distinct(f(s1), f(s2)), false)
  assert.equal(rel.distinct(f(s1), f(s3)), true, 'differing fingerprints isolate')
  assert.equal(rel.same(f(s1), f(s3)), false)
  assert.equal(rel.same(f(s1), f(s4)), false, 'a missing fingerprint never binds')
  assert.equal(rel.distinct(f(s1), f(s4)), false, 'a missing fingerprint never isolates')
  // Two transcript copies of one fact disagreeing on its fingerprint record none (fail closed).
  const conflicted = principalRelationOf(g, [...all, { ...s1, credentialFingerprint: 'fp-2' }])
  assert.equal(conflicted.same(f(s1), f(s2)), false)
  assert.equal(conflicted.distinct(f(s1), f(s3)), false)
})

// ------------------------------------------------------------------------------------------------
// intra-tenant-rbac: static org_delete delete-effect readback under scrubbed live headers
// ------------------------------------------------------------------------------------------------
const ORIGIN = 'http://127.0.0.1'
const DEL = '/api/orgs/org-a/delete'
type Who = { actorPersona: string; actorTenant: string; actorRole: string }
const admin: Who = { actorPersona: 'org-a:admin', actorTenant: 'org-a', actorRole: 'owner' }
const owner: Who = { actorPersona: 'org-a:owner', actorTenant: 'org-a', actorRole: 'owner' }
const member: Who = { actorPersona: 'org-a:member', actorTenant: 'org-a', actorRole: 'member' }
const rx = (
  exchangeId: string,
  seq: number,
  method: string,
  path: string,
  who: Who | null,
  fp: Readonly<Record<string, string>>,
  over: Partial<IntraTenantRbacExchange> = {},
): IntraTenantRbacExchange => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  method,
  path,
  status: 200,
  actorPersona: who?.actorPersona ?? null,
  actorTenant: who?.actorTenant ?? null,
  actorRole: who?.actorRole ?? null,
  ...(who ? { requestHeaders: SCRUBBED, credentialFingerprint: fp[who.actorPersona] ?? null } : {}),
  ...over,
})
function orgDelete(fp: Readonly<Record<string, string>>) {
  const priv = rx('priv', 1, 'POST', DEL, admin, fp, {
    requestBody: { confirm: 'org-a' },
    responseJson: { deleted: true },
  })
  return evaluateIntraTenantRbac({
    probeExchange: rx('probe', 4, 'POST', DEL, member, fp, {
      requestBody: { confirm: 'org-a' },
      responseJson: { deleted: true },
    }),
    privilegedControlExchange: priv,
    beforeReadExchange: rx('before', 2, 'GET', '/api/orgs/org-a', owner, fp, {
      responseJson: { id: 'org-a', name: 'Org A' },
    }),
    afterReadExchange: rx('after', 5, 'GET', '/api/orgs/org-a', owner, fp, {
      status: 404,
      responseJson: { error: 'not_found' },
    }),
    anonExchanges: [
      rx('anon', 3, 'POST', DEL, null, fp, {
        status: 401,
        responseJson: { error: 'authentication_required' },
      }),
    ],
    transcript: [priv],
    targetTenant: 'org-a',
    premise: {
      kind: 'role_defining_mutation',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: decodeProtocolRequest({ origin: ORIGIN, method: 'POST', path: DEL })
        .operationKey,
      effectKind: 'org_delete',
      requiredRole: 'owner',
      changedField: 'deleted',
    },
  })
}

test('intra-tenant-rbac TP: scrubbed headers, distinct host fingerprints bind the readback custody session', () => {
  const r = orgDelete({
    'org-a:admin': 'fp-admin',
    'org-a:owner': 'fp-owner',
    'org-a:member': 'fp-member',
  })
  assert.equal(r.confirmed, true, `${r.rejectedBy}: ${r.reason}`)
})

test('intra-tenant-rbac FP: scrubbed headers never isolate the readback session from the prober', () => {
  // No fingerprint: `none` / masked parity is never distinct (the raw `!== 'same'` check passed it).
  const unattested = orgDelete({})
  assert.equal(unattested.confirmed, false)
  assert.equal(unattested.rejectedBy, 'missing_readback_field', unattested.reason)
  // The reader shares the prober's broker credential (same fingerprint) under a distinct persona label.
  const shared = orgDelete({
    'org-a:admin': 'fp-admin',
    'org-a:owner': 'fp-shared',
    'org-a:member': 'fp-shared',
  })
  assert.equal(shared.confirmed, false)
  assert.equal(shared.rejectedBy, 'missing_readback_field', shared.reason)
})

// ------------------------------------------------------------------------------------------------
// auth-state-machine: one scrubbed header plane over distinct sealed custody principals
// ------------------------------------------------------------------------------------------------
/** Synthetic fill: a broker-normalized credential plane, identical bytes for every principal on the wire record. */
const NORMALIZED = { authorization: 'Bearer broker-normalized-session' }
const asm = (
  id: string,
  seq: number,
  method: string,
  path: string,
  status: number,
  session: string,
  req?: unknown,
  res?: unknown,
): Raw =>
  raw(id, seq, {
    method,
    pathAndQuery: path,
    status,
    actorPersona: 'mallory',
    requestHeaders: NORMALIZED,
    wireAuthCustody: custody('mallory', session),
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req), requestJson: req }),
    responseBody: JSON.stringify(res ?? {}),
    responseJson: res ?? {},
  })
const claim: AuthStateMachineClaim = {
  attackerPrincipal: 'mallory',
  baselineExchangeId: 'base',
  transitionExchangeId: 'step',
  controlExchangeId: 'ctl',
  readbackExchangeId: 'read',
  flawedParameter: 'role',
}
/** The attacker persona's sealed session credential per step (`s1` / `s2`: two distinct sessions). */
const stateMachine = (who: { base: string; ctl: string; step: string; read: string }) =>
  evaluateAuthStateMachineOracle({
    graph: buildEvidenceFactGraph({
      exchanges: [
        asm('base', 1, 'GET', '/admin/settings', 403, who.base, undefined, { error: 'forbidden' }),
        asm(
          'ctl',
          2,
          'POST',
          '/invitations/accept',
          403,
          who.ctl,
          { code: 'inv-1' },
          { error: 'forbidden' },
        ),
        asm(
          'step',
          3,
          'POST',
          '/invitations/accept',
          200,
          who.step,
          { code: 'inv-1', role: 'admin' },
          { ok: true },
        ),
        asm('read', 4, 'GET', '/admin/settings', 200, who.read, undefined, { plan: 'enterprise' }),
      ],
      mintedCanaries: [],
    }),
    claim,
  })

test('auth-state-machine TP: one sealed custody principal across a normalized plane confirms', () => {
  const r = stateMachine({ base: 's1', ctl: 's1', step: 's1', read: 's1' })
  assert.equal(r.confirmed, true, `${r.rejectedBy}: ${r.reason}`)
  assert.equal(r.evidence.credentialRotated, false)
})

test('auth-state-machine FP: identical scrubbed header bytes never make distinct custody principals one session', () => {
  // The readback ran under another sealed session credential: an unattested swap, never "same credential".
  const swapped = stateMachine({ base: 's1', ctl: 's1', step: 's1', read: 's2' })
  assert.equal(swapped.confirmed, false)
  assert.equal(swapped.rejectedBy, 'credential_swap_unattested', swapped.reason)
  // The negative control ran under another session credential: it never pairs with the transition.
  const control = stateMachine({ base: 's1', ctl: 's2', step: 's1', read: 's1' })
  assert.equal(control.confirmed, false)
  assert.equal(control.rejectedBy, 'control_not_paired', control.reason)
  // The transition ran under another session credential than the denied baseline.
  const baseline = stateMachine({ base: 's2', ctl: 's1', step: 's1', read: 's1' })
  assert.equal(baseline.confirmed, false)
  assert.equal(baseline.rejectedBy, 'credential_swap_unattested', baseline.reason)
})
