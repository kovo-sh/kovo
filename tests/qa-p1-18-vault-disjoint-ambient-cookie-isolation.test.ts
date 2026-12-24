// @kernel
/**
 * QA p1-18 (recall-51f7facdff): two personas whose sealed broker custody binds disjoint vault credentials but whose jars
 * share one ambient cookie value (a locale) leave custody parity `unknown`; the host vault still attests two principals,
 * so `principalsProvablyDistinct` isolates the reader. Rejecting twins: one shared vault token, a liveness-ablated hop,
 * a caller-supplied credential header, one persona handle under two labels, an unbound side, and the header plane
 * (where no vault attests which cookie is the session).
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

const hm = (h: string): WireBindingHmac => `hmac-${h}` as WireBindingHmac
/** Synthetic fill: a sealed custody plane; `vault` atoms ride the `sid` cookie, the rest the `locale` cookie. */
interface Custody {
  readonly handle: string | null
  readonly vault: readonly string[]
  readonly ambient: readonly string[]
  readonly ablated?: string
}
const custody = (c: Custody): IntraTenantRbacExchange['wireAuthCustody'] => ({
  kind: 'projected',
  custody: {
    wireCredentialAtoms: [
      ...c.vault.map(h => ({ carrier: 'cookie' as const, name: 'sid', valueHmac: hm(h) })),
      ...c.ambient.map(h => ({ carrier: 'cookie' as const, name: 'locale', valueHmac: hm(h) })),
    ],
    setCookieTransitions: [],
    livenessAblatedAtomHmac: c.ablated === undefined ? null : hm(c.ablated),
    hostPersonaBinding:
      c.handle === null
        ? { kind: 'unbound' as const }
        : { kind: 'persona' as const, personaHandle: c.handle, atomHmacs: c.vault.map(hm) },
  },
})
type Plane =
  | { readonly headers: Record<string, string> }
  | { readonly custody: Custody; readonly headers?: Record<string, string> }
const ex = (id: string, persona: string, plane: Plane): IntraTenantRbacExchange => ({
  exchangeId: id,
  seq: id === 'probe' ? 1 : 2,
  origin: 'http://127.0.0.1',
  method: 'GET',
  path: '/boards/1',
  status: 200,
  actorPersona: persona,
  actorTenant: 'org-a',
  actorRole: persona,
  credentialFingerprint: `fp-${persona}`,
  requestHeaders: plane.headers ?? {},
  ...('custody' in plane ? { wireAuthCustody: custody(plane.custody) } : {}),
})
function relation(readerPlane: Plane, probePlane: Plane) {
  const reader = ex('read', 'admin', readerPlane),
    probe = ex('probe', 'member', probePlane)
  const g = buildOracleFactGraph([reader, probe])
  const [rf, pf] = [reader, probe].map(x => g.exchangesById.get(oracleFactId(x))!)
  return {
    parity: principalCredParity(rf!, pf!),
    isolated: readerIsolatedFromProber(reader, rf!, probe, pf!),
  }
}
const admin = (over: Partial<Custody> = {}): Plane => ({
  custody: { handle: 'admin', vault: ['admin-sid'], ambient: ['locale-en'], ...over },
})
const member = (over: Partial<Custody> = {}): Plane => ({
  custody: { handle: 'member', vault: ['member-sid'], ambient: ['locale-en'], ...over },
})

test('TP: disjoint persona-vault custody beside one shared ambient cookie isolates the reader', () => {
  assert.deepEqual(relation(admin(), member()), { parity: 'unknown', isolated: true })
})

test('FP: one shared vault token under two personas never isolates (clean twin)', () => {
  assert.deepEqual(relation(admin({ vault: ['tok-t'] }), member({ vault: ['tok-t'] })), {
    parity: 'same',
    isolated: false,
  })
})

test('FP: a vault atom of one persona on the other wire, a liveness-ablated hop or one handle never isolates', () => {
  assert.equal(relation(admin(), member({ ambient: ['admin-sid'] })).isolated, false)
  assert.equal(relation(admin({ ablated: 'admin-old-sid' }), member()).isolated, false)
  assert.equal(relation(admin(), member({ handle: 'admin' })).isolated, false)
  assert.equal(relation(admin(), member({ handle: null })).isolated, false)
})

test('FP: a caller-supplied credential header beside the vault custody never isolates', () => {
  const caller = { authorization: 'Bearer self-minted-t' }
  assert.equal(
    relation({ ...admin(), headers: caller }, { ...member(), headers: caller }).isolated,
    false,
  )
})

test('FP: a shared locale cookie on the header plane stays a veto (no vault attests the session)', () => {
  assert.deepEqual(
    relation(
      { headers: { cookie: 'sid=admin; locale=en' } },
      { headers: { cookie: 'sid=member; locale=en' } },
    ),
    { parity: 'unknown', isolated: false },
  )
})
