/**
 * Rung-1 (<5s, $0) stored-writer privilege (`storedWriterPrivilegeOf`, `prove-persona-privilege.ts`): the 4-state
 * declared privilege of the principal that planted a stored payload. A configured elevated / member persona keeps its
 * declared tier, an unknown persona id is `undeclared` (never `anon`), and an unauthenticated writer is `anon` only when
 * the broker attests the write carried zero wire credentials: a jar-cookie, header-carrying, or unrecorded anonymous
 * write fails closed to `undeclared`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import type {
  HostWireAuthCustody,
  WireBindingHmac,
  WireCredentialAtom,
  WireCredentialProvenance,
} from '../src/server/core/ports/kernel-host-ports.ts'
import {
  personaPrivilegeLookup,
  storedWriterPrivilegeOf,
  writerAuthorityPrivilege,
  type StoredWriteWire,
} from '../src/server/verify/coding-prove/prove-persona-privilege.ts'

const personas = [
  { id: 'boss', role: 'admin@acme', authenticated: true },
  { id: 'bob', role: 'member@acme', authenticated: true },
  { id: 'opaque', role: 'Billing Manager', authenticated: true },
  { id: 'anonymous', role: null, authenticated: false },
]

const credentialFree: WireCredentialProvenance = {
  authenticated: false,
  source: 'none',
  sources: [],
  personaHandle: null,
  session: 'round-1',
  headerNames: [],
  cookieNames: [],
  vaultCookieNames: [],
  jarCookieNames: [],
  vaultHeaderNames: [],
  callerAuthHeaderNames: [],
  authMutated: false,
}

const personaWire: WireCredentialProvenance = {
  ...credentialFree,
  authenticated: true,
  sources: ['persona_vault'],
  cookieNames: ['sid'],
  vaultCookieNames: ['sid'],
}

const BARE: HostWireAuthCustody = {
  wireCredentialAtoms: [],
  setCookieTransitions: [],
  livenessAblatedAtomHmac: null,
  hostPersonaBinding: { kind: 'unbound' },
  vaultSecretAbsent: true,
}

/** A write whose custody is bare, beside `wire` as its credential record. */
const recorded = (wire: WireCredentialProvenance): StoredWriteWire => ({
  wireAuthCustody: BARE,
  wireCredentialProvenance: wire,
})

describe('stored writer privilege (4-state, fail closed)', () => {
  it('admin persona is privileged; member persona is low; opaque role is undeclared', () => {
    assert.equal(storedWriterPrivilegeOf(personas, 'boss', recorded(personaWire)), 'privileged')
    assert.equal(storedWriterPrivilegeOf(personas, 'bob', recorded(personaWire)), 'low')
    assert.equal(storedWriterPrivilegeOf(personas, 'opaque', recorded(personaWire)), 'undeclared')
  })

  it('a wire-credential-free unauthenticated write is anon (configured or bare alias)', () => {
    assert.equal(storedWriterPrivilegeOf(personas, 'anonymous', recorded(credentialFree)), 'anon')
    assert.equal(storedWriterPrivilegeOf([], 'anonymous', recorded(credentialFree)), 'anon')
  })

  it('a credential-carrying or unrecorded anonymous write is never anon', () => {
    const carrying: readonly WireCredentialProvenance[] = [
      {
        ...credentialFree,
        sources: ['session_jar'],
        cookieNames: ['sid'],
        jarCookieNames: ['sid'],
      },
      { ...credentialFree, cookieNames: ['sid'] },
      {
        ...credentialFree,
        headerNames: ['authorization'],
        callerAuthHeaderNames: ['authorization'],
      },
      { ...credentialFree, headerNames: ['x-api-key'] },
      { ...credentialFree, authenticated: true },
      { ...credentialFree, authMutated: true },
      { ...credentialFree, personaHandle: 'bob' },
    ]
    for (const wire of carrying) {
      assert.equal(storedWriterPrivilegeOf(personas, 'anonymous', recorded(wire)), 'undeclared')
    }
    assert.equal(storedWriterPrivilegeOf(personas, 'anonymous', null), 'undeclared')
  })

  it('the custody alone attests it: the host records no credential names of an anonymous hop', () => {
    assert.equal(storedWriterPrivilegeOf(personas, 'anonymous', { wireAuthCustody: BARE }), 'anon')
    const hmac = 'a'.repeat(64) as unknown as WireBindingHmac
    const atom = (carrier: 'cookie' | 'header', name: string) =>
      ({ carrier, name, valueHmac: hmac }) as unknown as WireCredentialAtom
    const notBare: readonly HostWireAuthCustody[] = [
      { ...BARE, wireCredentialAtoms: [atom('cookie', 'sid')] },
      { ...BARE, wireCredentialAtoms: [atom('header', 'authorization')] },
      { ...BARE, hostPersonaBinding: { kind: 'persona', personaHandle: 'bob', atomHmacs: [] } },
      { ...BARE, livenessAblatedAtomHmac: hmac },
      { ...BARE, vaultSecretAbsent: false },
    ]
    for (const wireAuthCustody of notBare)
      assert.equal(
        storedWriterPrivilegeOf(personas, 'anonymous', { wireAuthCustody }),
        'undeclared',
      )
    // A recorded exchange the broker projected no custody for, with or without a credential record.
    assert.equal(storedWriterPrivilegeOf(personas, 'anonymous', {}), 'undeclared')
    const named = { wireCredentialProvenance: credentialFree }
    assert.equal(storedWriterPrivilegeOf(personas, 'anonymous', named), 'undeclared')
  })

  it('an unknown persona id is undeclared, never anon, even on a credential-free wire', () => {
    assert.equal(
      storedWriterPrivilegeOf(personas, 'stranger', recorded(credentialFree)),
      'undeclared',
    )
    assert.equal(storedWriterPrivilegeOf(personas, 'stranger', null), 'undeclared')
    assert.equal(personaPrivilegeLookup(personas)('stranger'), 'undeclared')
    assert.equal(personaPrivilegeLookup([])('anonymous'), 'anon')
  })

  it('protocol_state writer authority: only a declared low persona is low_priv', () => {
    assert.equal(writerAuthorityPrivilege(personas[1]!), 'low_priv')
    for (const p of [personas[0]!, personas[2]!, personas[3]!]) {
      assert.equal(writerAuthorityPrivilege(p), 'elevated', p.id)
    }
  })
})
