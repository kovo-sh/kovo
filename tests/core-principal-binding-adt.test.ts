/**
 * Council c79 W0-B: `PrincipalBinding` / `SessionScope` ADT pins. The recorded wire credential plane decides the
 * binding (never a persona label alone), `samePrincipal` never answers `same` across an `unbound` side, and the
 * broker's round-jar / upstream-login session keys round-trip through the one `SessionScope` codec with isolation
 * parity (round jars and the baseline never mint an isolated upstream login; a minted isolated session that reuses
 * another persona's credential fails closed).
 */
import { ASKED_BY_HOST } from '../src/server/boundary/auth/sign-in-marks.ts'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'

import {
  classifyPrincipalBinding,
  samePrincipal,
  sessionScopeKey,
  sessionScopeOf,
} from '../src/server/core/auth/principal-binding.ts'
import type { PrincipalBinding, WireCredential } from '../src/server/core/auth/principal-binding.ts'
import {
  IsolatedSessionCache,
  isUpstreamLoginSessionKey,
  resolveIsolatedSessionKey,
  roundJarSessionHandle,
  roundSessionBrokerHandle,
  upstreamLoginSessionKey,
} from '../src/server/broker-session-isolation.ts'
import { CANONICAL_LOGIN, loginIn } from '../src/server/broker-session-isolation.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'

const ABSENT: WireCredential = { kind: 'absent' }
const digest = (s: string): string => createHash('sha256').update(s).digest('hex')
const present = (secret: string): WireCredential => ({
  kind: 'present',
  fingerprint: digest(secret),
})
const bind = (handle: string, credential: WireCredential): PrincipalBinding =>
  classifyPrincipalBinding({ handle, credential })

describe('classifyPrincipalBinding', () => {
  it('two empty handles are unbound and samePrincipal is undecidable, never same', () => {
    const a = bind('', present('tok-a'))
    const b = bind('   ', ABSENT)
    assert.deepEqual(a, { kind: 'unbound', reason: 'empty_handle' })
    assert.deepEqual(b, { kind: 'unbound', reason: 'empty_handle' })
    assert.equal(samePrincipal(a, b), 'undecidable')
    assert.equal(samePrincipal(a, a), 'undecidable')
  })

  it('guest with an observed credential is authenticated, not anonymous', () => {
    const guest = bind('guest', present('guest-cookie'))
    assert.equal(guest.kind, 'authenticated')
    assert.ok(guest.kind === 'authenticated')
    assert.equal(guest.principalId, 'guest')
    assert.equal(guest.credentialDigest, digest('guest-cookie'))
    assert.equal(samePrincipal(guest, bind('anonymous', ABSENT)), 'distinct')
  })

  it('a named persona with an absent credential is unbound (fail-closed)', () => {
    assert.deepEqual(bind('alice', ABSENT), { kind: 'unbound', reason: 'missing_credential' })
    assert.deepEqual(bind('guest', ABSENT), { kind: 'unbound', reason: 'missing_credential' })
    assert.equal(samePrincipal(bind('alice', ABSENT), bind('alice', present('x'))), 'undecidable')
  })

  it('only an unauthenticated alias with an absent credential is anonymous', () => {
    for (const handle of ['anonymous', 'anon', ' Unauthenticated ']) {
      assert.deepEqual(bind(handle, ABSENT), { kind: 'anonymous' })
      assert.deepEqual(bind(handle, present('leaked')), {
        kind: 'unbound',
        reason: 'ambiguous_credential',
      })
    }
    assert.equal(samePrincipal(bind('anon', ABSENT), bind('anonymous', ABSENT)), 'same')
  })

  it('a scrubbed credential plane is ambiguous for every handle', () => {
    for (const handle of ['alice', 'guest', 'anonymous']) {
      assert.deepEqual(bind(handle, { kind: 'scrubbed_unknown' }), {
        kind: 'unbound',
        reason: 'ambiguous_credential',
      })
    }
  })

  it('a non-digest fingerprint keeps the binding but drops the digest', () => {
    const b = bind('alice', { kind: 'present', fingerprint: 'not-a-sha256' })
    assert.ok(b.kind === 'authenticated')
    assert.equal(b.credentialDigest, null)
    assert.ok(bind('alice', { kind: 'present', fingerprint: null }).kind === 'authenticated')
  })

  it('handles are trimmed but never case-folded', () => {
    assert.equal(samePrincipal(bind(' alice ', present('a')), bind('alice', present('b'))), 'same')
    assert.equal(
      samePrincipal(bind('Alice', present('a')), bind('alice', present('b'))),
      'distinct',
    )
  })
})

describe('samePrincipal', () => {
  it('same id is same even across a credential rotation', () => {
    assert.equal(samePrincipal(bind('alice', present('v1')), bind('alice', present('v2'))), 'same')
  })

  it('distinct ids behind the same credential digest are undecidable', () => {
    assert.equal(
      samePrincipal(bind('alice', present('shared')), bind('bob', present('shared'))),
      'undecidable',
    )
    assert.equal(samePrincipal(bind('alice', present('a')), bind('bob', present('b'))), 'distinct')
    const noDigest: WireCredential = { kind: 'present', fingerprint: null }
    assert.equal(samePrincipal(bind('alice', noDigest), bind('bob', noDigest)), 'distinct')
  })
})

describe('SessionScope codec', () => {
  it('round-trips every scope kind through its session key', () => {
    const scopes = [
      { kind: 'baseline' },
      { kind: 'round_jar', jarId: 'abc123' },
      { kind: 'upstream_login', origin: 'r1:7' },
    ] as const
    for (const scope of scopes) assert.deepEqual(sessionScopeOf(sessionScopeKey(scope)), scope)
    assert.deepEqual(sessionScopeOf(undefined), { kind: 'baseline' })
    assert.deepEqual(sessionScopeOf(''), { kind: 'baseline' })
    assert.equal(sessionScopeOf('control-1'), null)
  })

  it('broker round keys decode onto round_jar / upstream_login scopes', () => {
    const jar = roundJarSessionHandle('explore:3')
    assert.match(jar, /^[a-z0-9_-]{1,32}$/)
    assert.equal(sessionScopeOf(jar)?.kind, 'round_jar')
    const login = upstreamLoginSessionKey('r1:7')
    assert.deepEqual(sessionScopeOf(login), { kind: 'upstream_login', origin: 'r1:7' })
    assert.equal(isUpstreamLoginSessionKey(login), true)
    assert.equal(isUpstreamLoginSessionKey('r1:7'), false)
    assert.equal(roundSessionBrokerHandle('r1:7'), roundJarSessionHandle('r1:7'))
    assert.equal(sessionScopeOf(roundSessionBrokerHandle(login)), null)
  })

  it('round-jar and baseline scopes never isolate; named and upstream-login sessions do', () => {
    const opts = { personaHandle: 'alice' }
    assert.equal(
      resolveIsolatedSessionKey({ session: roundJarSessionHandle('explore:3') }, opts),
      null,
    )
    assert.equal(resolveIsolatedSessionKey({ session: 'default' }, opts), null)
    assert.equal(resolveIsolatedSessionKey({ session: '' }, opts), null)
    assert.equal(
      resolveIsolatedSessionKey({ session: 'control-1' }, opts),
      'session:default:control-1',
    )
    const login = upstreamLoginSessionKey('r1:7')
    assert.equal(resolveIsolatedSessionKey({ session: login }, opts), `session:default:${login}`)
    assert.equal(resolveIsolatedSessionKey({ session: 'control-1' }, { personaHandle: '' }), null)
  })
})

describe('IsolatedSessionCache principal binding', () => {
  const origin = 'http://127.0.0.1:9'

  it('refuses an isolated session that reuses another persona credential', async () => {
    const cache = new IsolatedSessionCache()
    const mint = async () =>
      mintedLogin({ headers: { Authorization: 'Bearer shared_iso_token_123' } })
    const alice = await cache.getOrMint(
      { runId: 'r', sessionKey: 'control:a', personaHandle: 'alice', origin },
      loginIn(mint, CANONICAL_LOGIN, ASKED_BY_HOST),
    )
    assert.equal(alice.kind, 'session')
    const bob = await cache.getOrMint(
      { runId: 'r', sessionKey: 'control:a', personaHandle: 'bob', origin },
      loginIn(mint, CANONICAL_LOGIN, ASKED_BY_HOST),
    )
    assert.equal(bob.kind, 'mint_failed')
    assert.ok(bob.kind === 'mint_failed')
    assert.match(bob.error, /^PrincipalBindingError: .*alice/)
    assert.equal(cache.countForRun('r'), 1)
    const again = await cache.getOrMint(
      { runId: 'r', sessionKey: 'control:b', personaHandle: 'alice', origin },
      loginIn(mint, CANONICAL_LOGIN, ASKED_BY_HOST),
    )
    assert.equal(again.kind, 'session')
  })

  it('an unauthenticated persona label never yields an isolated session', async () => {
    const cache = new IsolatedSessionCache()
    const mint = async () =>
      mintedLogin({ headers: { Authorization: 'Bearer anon_iso_token_456' } })
    const out = await cache.getOrMint(
      { runId: 'r', sessionKey: 'control:a', personaHandle: 'anonymous', origin },
      loginIn(mint, CANONICAL_LOGIN, ASKED_BY_HOST),
    )
    assert.ok(out.kind === 'mint_failed')
    assert.match(out.error, /^PrincipalBindingError: .*no authenticated principal/)
    assert.equal(cache.countForRun('r'), 0)
  })
})
