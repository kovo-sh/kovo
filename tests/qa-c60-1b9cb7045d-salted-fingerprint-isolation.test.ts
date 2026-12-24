// @kernel
/**
 * c60-1b9cb7045d: the host credential fingerprint (`computeWireCredentialFingerprint`) salts the persona label, so one
 * credential `T` sent under two persona labels records two different fingerprints. When both sides carry keyed
 * credential planes of one kind (sealed custody atoms, or unscrubbed request headers) that share a value, principal
 * parity is `unknown` and the differing fingerprints prove only two labels: `principalsProvablyDistinct` never
 * isolates the reader from the prober. Noisy TP twins: disjoint planes, and the fully scrubbed plane (where the
 * fingerprints are the only recorded evidence), still isolate.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { WireBindingHmac } from '../src/server/core/ports/kernel-host-ports.ts'
import { type IntraTenantRbacExchange } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  buildOracleFactGraph,
  oracleFactId,
} from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { readerIsolatedFromProber } from '../src/server/kernel/support/rbac-markup-readback.ts'
import { principalCredParity } from '../src/server/kernel/support/request-credentials.ts'

/** Synthetic fill: an unbound session-jar custody plane over the named run-scoped HMAC atoms. */
const jar = (atoms: readonly string[]): IntraTenantRbacExchange['wireAuthCustody'] => ({
  kind: 'projected',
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
type Plane = { readonly headers: Record<string, string> } | { readonly atoms: readonly string[] }
const ex = (id: string, persona: string, fp: string, plane: Plane): IntraTenantRbacExchange => ({
  exchangeId: id,
  seq: id === 'probe' ? 1 : 2,
  origin: 'http://127.0.0.1',
  method: 'GET',
  path: '/boards/1',
  status: 200,
  actorPersona: persona,
  actorTenant: 'org-a',
  actorRole: persona,
  credentialFingerprint: fp,
  ...('headers' in plane
    ? { requestHeaders: plane.headers }
    : { requestHeaders: {}, wireAuthCustody: jar(plane.atoms) }),
})
function relation(readerPlane: Plane, probePlane: Plane) {
  const reader = ex('read', 'admin', 'fp-admin', readerPlane),
    probe = ex('probe', 'member', 'fp-member', probePlane)
  const g = buildOracleFactGraph([reader, probe])
  const [rf, pf] = [reader, probe].map(x => g.exchangesById.get(oracleFactId(x))!)
  return {
    parity: principalCredParity(rf!, pf!),
    isolated: readerIsolatedFromProber(reader, rf!, probe, pf!),
  }
}

test('FP: one self-minted token under two labels plus an ambient atom never isolates (sealed custody)', () => {
  assert.deepEqual(relation({ atoms: ['tok-t'] }, { atoms: ['tok-t', 'ambient'] }), {
    parity: 'unknown',
    isolated: false,
  })
})

test('FP: one shared header credential beside a differing cookie never isolates (header plane)', () => {
  const t = 'Bearer self-minted-t'
  assert.deepEqual(
    relation(
      { headers: { authorization: t, cookie: 'csrf=a' } },
      { headers: { authorization: t, cookie: 'csrf=b' } },
    ),
    { parity: 'unknown', isolated: false },
  )
})

test('TP twins: disjoint planes and the scrubbed plane with recorded fingerprints still isolate', () => {
  assert.deepEqual(relation({ atoms: ['admin-sid'] }, { atoms: ['member-sid'] }), {
    parity: 'distinct',
    isolated: true,
  })
  assert.deepEqual(
    relation(
      { headers: { authorization: 'Bearer admin' } },
      { headers: { authorization: 'Bearer member' } },
    ),
    { parity: 'distinct', isolated: true },
  )
  const scrubbed = { headers: { authorization: '[redacted]' } }
  assert.deepEqual(relation(scrubbed, scrubbed), { parity: 'unknown', isolated: true })
})
