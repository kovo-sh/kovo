// @kernel
/**
 * R3-05 P0 3027895eb7: the read-BFLA binary arm never binds over an `unknown` principal credential plane.
 *
 * Owner and member persona labels whose jar-only custody (`hostPersonaBinding: unbound`) shares one session-cookie
 * atom, the probe jar adding one ambient cookie: the broker fingerprints differ only by the ambient atom, so they
 * prove no second principal. A byte-identical PDF served under both labels with an anonymous 401 must reject
 * (`read_only_response_mismatch`), as must projected custody with zero atoms on both hops (anonymous wire); disjoint
 * jar atoms (`distinct`) and the scrubbed (unprojected) `none` plane keep binding.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { WireBindingHmac } from '../src/server/core/ports/kernel-host-ports.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import type {
  IntraTenantRbacExchange,
  IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { principalRelationOf } from '../src/server/kernel/oracles/intra-tenant-rbac-twin.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { NO_CALIBRATION } from '../src/server/kernel/support/rbac-wire-premise-kit.ts'
import { readBflaParityArm } from '../src/server/kernel/support/rbac-wire-readback.ts'
import { principalCredParity } from '../src/server/kernel/support/request-credentials.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'

const DOC = '/api/reports/rep_77/export'
const PDF =
  '%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n' +
  '% report rep_77 tenant-a payroll 90400\ntrailer << /Root 1 0 R >>\n%%EOF\n'
const OWNER = { persona: 'tenant-a:owner', role: 'owner' }
const MEMBER = { persona: 'tenant-a:member', role: 'member' }

/** Jar-only broker custody: cookie atoms with no persona-vault binding. */
const jar = (atoms: readonly string[]) => ({
  kind: 'projected' as const,
  custody: {
    wireCredentialAtoms: atoms.map(h => ({
      carrier: 'cookie' as const,
      name: h === 'ambient' ? 'theme' : 'sid',
      valueHmac: `hmac-${h}` as WireBindingHmac,
    })),
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding: { kind: 'unbound' as const },
  },
})

function ex(
  id: string,
  seq: number,
  who: { persona: string; role: string } | null,
  fp: string | null,
  atoms: readonly string[] | null,
  over: Partial<IntraTenantRbacExchange> = {},
): IntraTenantRbacExchange {
  return {
    exchangeId: id,
    seq,
    origin: 'http://127.0.0.1',
    method: 'GET',
    path: DOC,
    requestHeaders: {},
    status: 200,
    responseHeaders: { 'content-type': 'application/pdf' },
    responseBody: PDF,
    actorPersona: who?.persona ?? null,
    actorTenant: who ? 'tenant-a' : null,
    actorRole: who?.role ?? null,
    credentialFingerprint: fp,
    ...(atoms ? { wireAuthCustody: jar(atoms) } : {}),
    ...over,
  }
}
const ANON = ex('anon', 3, null, null, null, {
  status: 401,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: '{"error":"unauthorized"}',
  responseJson: { error: 'unauthorized' },
})
const FP_OWNER = `kis-fp:${'d4'.repeat(32)}`
const FP_PROBE = `kis-fp:${'e5'.repeat(32)}`

function arm(priv: IntraTenantRbacExchange, probe: IntraTenantRbacExchange) {
  const xs = [priv, probe, ANON]
  const g = buildOracleFactGraph(xs)
  const [a, b] = [priv, probe].map(x => g.exchangesById.get(oracleFactId(x))!)
  const rel = principalRelationOf(g, xs)
  return {
    parity: principalCredParity(a!, b!),
    distinct: rel.distinct(a!, b!),
    arm: readBflaParityArm(a!, b!, g.exchanges, NO_CALIBRATION, rel),
  }
}
function evaluate(priv: IntraTenantRbacExchange, probe: IntraTenantRbacExchange) {
  const input: IntraTenantRbacInput = {
    probeExchange: probe,
    privilegedControlExchange: priv,
    anonExchanges: [ANON],
    transcript: [priv],
    targetTenant: 'tenant-a',
    premise: {
      kind: 'whitebox_guard',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: `GET ${DOC}`,
      file: 'src/routes/reports.ts',
      line: 23,
      symbol: 'exportReport',
      guardPattern: 'requireRole("owner")',
      requiredRole: 'owner',
      scope: 'target',
    },
  }
  return evaluateIntraTenantRbac(input)
}

test('@kernel binary readback FP: one shared jar session plus an ambient cookie never binds', () => {
  const priv = ex('priv', 1, OWNER, FP_OWNER, ['shared-sid'])
  const probe = ex('probe', 2, MEMBER, FP_PROBE, ['shared-sid', 'ambient'])
  // The fingerprints differ only by label and the ambient atom; custody parity is `unknown` over the shared atom, so
  // the persona-salted fingerprints never prove two principals (c60-1b9cb7045d).
  assert.deepEqual(arm(priv, probe), { parity: 'unknown', distinct: false, arm: 'mismatch' })
  const r = evaluate(priv, probe)
  assert.equal(r.confirmed, false, r.reason)
  assert.equal(r.rejectedBy, 'read_only_response_mismatch', r.reason)
})

test('@kernel binary readback FP: one-sided custody (unknown plane) never binds by fingerprints', () => {
  const priv = ex('priv', 1, OWNER, FP_OWNER, ['owner-sid'])
  const probe = ex('probe', 2, MEMBER, FP_PROBE, null)
  assert.deepEqual(arm(priv, probe), { parity: 'unknown', distinct: true, arm: 'mismatch' })
  assert.equal(evaluate(priv, probe).confirmed, false)
})

test('@kernel binary readback TP twins: disjoint jar atoms and the scrubbed none plane still bind', () => {
  const disjoint = arm(
    ex('priv', 1, OWNER, FP_OWNER, ['owner-sid']),
    ex('probe', 2, MEMBER, FP_PROBE, ['member-sid']),
  )
  assert.deepEqual(disjoint, { parity: 'distinct', distinct: true, arm: 'binary' })
  const scrubbed = [
    ex('priv', 1, OWNER, FP_OWNER, null),
    ex('probe', 2, MEMBER, FP_PROBE, null),
  ] as const
  assert.deepEqual(arm(...scrubbed), { parity: 'none', distinct: true, arm: 'binary' })
  const r = evaluate(...scrubbed)
  assert.equal(r.confirmed, true, r.reason)
})

test('@kernel binary readback FP: projected custody with zero atoms on both hops is anonymous wire, never `none`', () => {
  // Parity is `none`, but no header plane was scrubbed: the broker attests neither hop carried a credential atom.
  const priv = ex('priv', 1, OWNER, FP_OWNER, [])
  const probe = ex('probe', 2, MEMBER, FP_PROBE, [])
  assert.deepEqual(arm(priv, probe), { parity: 'none', distinct: true, arm: 'mismatch' })
  const r = evaluate(priv, probe)
  assert.equal(r.confirmed, false, r.reason)
  assert.equal(r.rejectedBy, 'read_only_response_mismatch', r.reason)
})
