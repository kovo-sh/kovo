/**
 * C92 M1: frozen per-login session generations.
 *
 *  - Own credential values are masked by PROVENANCE (every value the login minted, minus the shared never-credential
 *    wire grammar), never by a header-name wordlist; each isolated login is a frozen generation (`G0`, re-login `G1`).
 *  - Isolation is structural (`control` role, `upstream_login` scope, role-less named session): label text is never read.
 */
import { ASKED_BY_HOST } from '../src/server/boundary/auth/sign-in-marks.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { BrokerDenied } from '../src/server/boundary/transport/broker-types.ts'
import {
  mintSessionGeneration,
  sessionOwnSecrets,
} from '../src/server/boundary/transport/broker-session-generations.ts'
import {
  IsolatedSessionCache,
  resolveIsolatedSessionKey,
  upstreamLoginSessionKey,
} from '../src/server/broker-session-isolation.ts'
import { CANONICAL_LOGIN, loginIn } from '../src/server/broker-session-isolation.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'

const values = (headers: Record<string, string>): string[] =>
  sessionOwnSecrets('t', headers).map(secret => secret.value)

describe('provenance-masked own credential values', () => {
  test('every minted credential-capable header is own custody, whatever its name', () => {
    assert.deepEqual(values({ 'Private-Token': 'pt-1234567890' }), ['pt-1234567890'])
    assert.deepEqual(values({ apikey: 'k-abcdef' }), ['k-abcdef'])
    assert.deepEqual(values({ Authorization: 'Bearer tok-abcdef12' }), [
      'Bearer tok-abcdef12',
      'tok-abcdef12',
    ])
    assert.deepEqual(values({ Cookie: 'sid=sess-0123456789; theme=dark' }), ['sess-0123456789'])
  })

  test('clean twin: never-credential wire grammar (tenant / CSRF / negotiation) is never own custody', () => {
    assert.deepEqual(
      values({
        'X-Tenant-Id': 'tenant-acme-01',
        'X-CSRF-Token': 'csrf-nonce-1',
        Accept: 'application/json',
      }),
      [],
    )
  })
})

describe('frozen per-login generations', () => {
  test('a generation is frozen and labelled by its login ordinal', () => {
    const g0 = mintSessionGeneration({
      ordinal: 0,
      personaHandle: 'alice',
      mintedAt: 1,
      headers: { Authorization: 'Bearer g0-token-aaaa' },
      loginObserved: [],
    })
    assert.equal(g0.label, 'G0')
    assert.ok(
      Object.isFrozen(g0) && Object.isFrozen(g0.ownSecrets) && Object.isFrozen(g0.ownSecrets[0]),
    )
    assert.match(g0.ownSecrets[0]!.placeholder, /^\[redacted:isolated:alice:G0:authorization\]$/)
    assert.throws(
      () =>
        mintSessionGeneration({
          ...{ ordinal: -1, personaHandle: 'a', mintedAt: 1, headers: {}, loginObserved: [] },
        }),
      RangeError,
    )
  })

  test('cache: first login is G0, a re-mint after eviction is G1, run disposal restarts at G0', async () => {
    const cache = new IsolatedSessionCache()
    let n = 0
    const mint = async () =>
      mintedLogin({ headers: { Authorization: `Bearer login-${++n}-token` } })
    const key = {
      runId: 'run-gen',
      sessionKey: 'session:a1:x',
      personaHandle: 'alice',
      origin: 'https://a.test',
    }
    const label = async (): Promise<string> => {
      const outcome = await cache.getOrMint(key, loginIn(mint, CANONICAL_LOGIN, ASKED_BY_HOST))
      assert.equal(outcome.kind, 'session')
      return outcome.kind === 'session' ? outcome.lookup.generation.label : ''
    }
    assert.equal(await label(), 'G0')
    assert.equal(await label(), 'G0', 'a cache hit is the same frozen generation')
    cache.evictEntry(key.runId, key.sessionKey, key.personaHandle, key.origin)
    assert.equal(await label(), 'G1')
    cache.disposeRun(key.runId)
    assert.equal(await label(), 'G0')
  })
})

describe('structural isolation (no label wordlist)', () => {
  const opts = { personaHandle: 'alice' }
  test('a role-bound named session never isolates on its label text', () => {
    assert.equal(
      resolveIsolatedSessionKey({ sessionGroupRole: 'probe', session: 'control-1' }, opts),
      null,
    )
    assert.equal(
      resolveIsolatedSessionKey({ sessionGroupRole: 'setup', session: 'fresh_iso' }, opts),
      null,
    )
  })
  test('control role, upstream-login scope and role-less named sessions isolate', () => {
    const login = upstreamLoginSessionKey('r1:2')
    assert.equal(
      resolveIsolatedSessionKey({ sessionGroupRole: 'probe', session: login }, opts),
      `session:default:${login}`,
    )
    assert.equal(
      resolveIsolatedSessionKey({ sessionGroupRole: 'cleanup', session: login }, opts),
      null,
    )
    assert.ok(resolveIsolatedSessionKey({ sessionGroupRole: 'control', session: 'x' }, opts))
    assert.equal(
      resolveIsolatedSessionKey({ session: 'anything' }, opts),
      'session:default:anything',
    )
  })
})
