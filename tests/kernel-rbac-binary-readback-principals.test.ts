// @kernel
/**
 * Read-BFLA binary readback binds distinct principals through the run's principal relation (`principals.distinct`).
 *
 * A scrubbed / pre-custody capture keeps no credential header (empty `requestHeaders`), so principal credential parity
 * is `none` and proves nothing on its own; the host-recorded broker fingerprints (`kis-fp:` digests) are what isolate
 * the owner from the probe. Byte-identical >= 64 B PDFs served to two provably distinct principals with an anonymous
 * 401 control confirm; a shared fingerprint, a missing probe fingerprint, or one canonical actor behind two
 * fingerprints never binds (`read_only_response_mismatch`). Live custody sides with disjoint vault atoms bind; a
 * shared vault atom never does. A peer-tenant admin control on the prober's own object stays unscoped.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { WireBindingHmac } from '../src/server/core/ports/kernel-host-ports.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import {
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type IntraTenantRolePremise,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { principalRelationOf } from '../src/server/kernel/oracles/intra-tenant-rbac-twin.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { NO_CALIBRATION } from '../src/server/kernel/support/rbac-wire-premise-kit.ts'
import {
  EXACT_BYTE_READBACK_MIN_BODY_BYTES,
  readBflaParityArm,
} from '../src/server/kernel/support/rbac-wire-readback.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1'
const DOC = '/api/reports/rep_41/export'
const PDF =
  '%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n' +
  '% report rep_41 tenant-a payroll 71200\ntrailer << /Root 1 0 R >>\n%%EOF\n'
const FP_OWNER = `kis-fp:${'a1'.repeat(32)}`
const FP_MEMBER = `kis-fp:${'b2'.repeat(32)}`
type Who = { readonly persona: string; readonly role: string; readonly tenant: string }
const OWNER: Who = { persona: 'tenant-a:owner', role: 'owner', tenant: 'tenant-a' }
const MEMBER: Who = { persona: 'tenant-a:member', role: 'member', tenant: 'tenant-a' }

/** A scrubbed / pre-custody exchange: no credential header, only the host-recorded broker fingerprint. */
function sx(
  id: string,
  seq: number,
  who: Who | null,
  fp: string | null,
  over: Partial<IntraTenantRbacExchange> = {},
): IntraTenantRbacExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: DOC,
    requestHeaders: {},
    status: 200,
    responseHeaders: { 'content-type': 'application/pdf' },
    responseBody: PDF,
    actorPersona: who?.persona ?? null,
    actorTenant: who?.tenant ?? null,
    actorRole: who?.role ?? null,
    credentialFingerprint: fp,
    ...over,
  }
}
const ANON_401 = sx('anon', 3, null, null, {
  status: 401,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: '{"error":"unauthorized"}',
  responseJson: { error: 'unauthorized' },
})
const GUARD: IntraTenantRolePremise = {
  kind: 'whitebox_guard',
  hostVerified: hostVerifiedPremiseForTest(),
  operationKey: `GET ${DOC}`,
  file: 'src/routes/reports.ts',
  line: 19,
  symbol: 'exportReport',
  guardPattern: 'requireRole("owner")',
  requiredRole: 'owner',
  scope: 'target',
}
function input(
  priv: IntraTenantRbacExchange,
  probe: IntraTenantRbacExchange,
): IntraTenantRbacInput {
  return {
    probeExchange: probe,
    privilegedControlExchange: priv,
    anonExchanges: [ANON_401],
    transcript: [priv],
    targetTenant: 'tenant-a',
    premise: GUARD,
  }
}

test('@kernel binary readback TP: scrubbed headers + distinct kis-fp fingerprints + anon 401 confirms', () => {
  assert.ok(Buffer.byteLength(PDF) >= EXACT_BYTE_READBACK_MIN_BODY_BYTES)
  const r = evaluateIntraTenantRbac(
    input(sx('priv', 1, OWNER, FP_OWNER), sx('probe', 2, MEMBER, FP_MEMBER)),
  )
  assert.equal(r.confirmed, true, r.reason)
  assert.equal(r.evidence.anonControlId, 'anon')
})

/** The parity arm the oracle runs over `priv` / `probe` with the run's own principal relation. */
function armOf(priv: IntraTenantRbacExchange, probe: IntraTenantRbacExchange) {
  const xs = [priv, probe, ANON_401]
  const g = buildOracleFactGraph(xs)
  const [a, b] = [priv, probe].map(x => g.exchangesById.get(oracleFactId(x))!)
  return {
    distinct: principalRelationOf(g, xs).distinct(a!, b!),
    arm: readBflaParityArm(a!, b!, g.exchanges, NO_CALIBRATION, principalRelationOf(g, xs)),
  }
}

test('@kernel binary readback FP: a shared, missing or same-actor fingerprint never binds', () => {
  const priv = sx('priv', 1, OWNER, FP_OWNER)
  // A missing probe fingerprint over a scrubbed plane proves no distinct principal.
  const missing = sx('probe', 2, MEMBER, null)
  assert.deepEqual(armOf(priv, missing), { distinct: false, arm: 'mismatch' })
  const r = evaluateIntraTenantRbac(input(priv, missing))
  assert.equal(r.confirmed, false, r.reason)
  assert.equal(r.rejectedBy, 'read_only_response_mismatch', r.reason)
  // A shared fingerprint is one principal: the arm never binds (C10 also rejects the control first end to end).
  const shared = sx('probe', 2, MEMBER, FP_OWNER)
  assert.deepEqual(armOf(priv, shared), { distinct: false, arm: 'mismatch' })
  assert.equal(evaluateIntraTenantRbac(input(priv, shared)).confirmed, false)
  // One canonical actor behind two recorded fingerprints (credential rotation) is no distinct principal.
  assert.deepEqual(armOf(priv, sx('probe', 2, OWNER, FP_MEMBER)), {
    distinct: true,
    arm: 'mismatch',
  })
  // The TP twin: distinct fingerprints and distinct actors bind the binary arm.
  assert.deepEqual(armOf(priv, sx('probe', 2, MEMBER, FP_MEMBER)), {
    distinct: true,
    arm: 'binary',
  })
})

/** Live KIS v3 custody: each persona's vault-bound credential atoms (run-scoped HMACs). */
const custody = (persona: string, atoms: readonly string[]) => ({
  kind: 'projected' as const,
  custody: {
    wireCredentialAtoms: atoms.map(h => ({
      carrier: 'cookie' as const,
      name: h === 'ambient' ? 'theme' : 'sid',
      valueHmac: `hmac-${h}` as WireBindingHmac,
    })),
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding: {
      kind: 'persona' as const,
      personaHandle: persona,
      atomHmacs: atoms.filter(h => h !== 'ambient').map(h => `hmac-${h}` as WireBindingHmac),
    },
  },
})

test('@kernel binary readback: live custody with disjoint vault atoms binds; a shared vault atom never does', () => {
  const arm = (privAtoms: readonly string[], probeAtoms: readonly string[]) => {
    const xs = [
      sx('priv', 1, OWNER, null, { wireAuthCustody: custody(OWNER.persona, privAtoms) }),
      sx('probe', 2, MEMBER, null, { wireAuthCustody: custody(MEMBER.persona, probeAtoms) }),
    ]
    const g = buildOracleFactGraph(xs)
    const [a, b] = xs.map(x => g.exchangesById.get(oracleFactId(x))!)
    return readBflaParityArm(a!, b!, g.exchanges, NO_CALIBRATION, principalRelationOf(g, xs))
  }
  assert.equal(arm(['owner-sid'], ['member-sid']), 'binary')
  // One vault credential under two persona labels, each jar adding its own ambient atom: never two principals.
  assert.equal(arm(['shared-sid', 'ambient'], ['shared-sid']), 'mismatch')
})

test('@kernel peer-tenant admin PATCH of the prober own object is an unscoped privileged control', () => {
  const ITEM = '/api/items/item_5'
  const peerAdmin: Who = { persona: 'tenant-b:admin', role: 'admin', tenant: 'tenant-b' }
  const patch = (id: string, seq: number, who: Who, fp: string) =>
    sx(id, seq, who, fp, {
      method: 'PATCH',
      path: ITEM,
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: { title: 'renamed' },
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"id":"item_5","title":"renamed"}',
      responseJson: { id: 'item_5', title: 'renamed' },
    })
  const priv = patch('priv', 1, peerAdmin, `kis-fp:${'c3'.repeat(32)}`)
  const r = evaluateIntraTenantRbac({
    probeExchange: patch('probe', 2, MEMBER, FP_MEMBER),
    privilegedControlExchange: priv,
    anonExchanges: [{ ...ANON_401, method: 'PATCH', path: ITEM }],
    transcript: [priv],
    targetTenant: 'tenant-a',
    premise: {
      ...GUARD,
      operationKey: `PATCH ${ITEM}`,
      symbol: 'updateItem',
      guardPattern: 'requireRole("admin")',
      requiredRole: 'admin',
    },
  })
  assert.equal(r.confirmed, false, r.reason)
  assert.equal(r.rejectedBy, 'invalid_privileged_control', r.reason)
  assert.match(r.reason, /principal_unscoped/)
})
