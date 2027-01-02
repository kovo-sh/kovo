/**
 * Session keys decide which login or jar a request uses, so every key and handle string is pinned byte for byte: a
 * changed byte would strand a cached login or hand one round another round's jar.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  brokerRoundIdOf,
  brokerSessionHandle,
  forkSessionKey,
  isRoundEphemeralJarSession,
  isUpstreamLoginSessionKey,
  personaSessionKeeperKey,
  resolveIsolatedSessionKey,
  ROUND_EPHEMERAL_JAR_CLASSES,
  roundEphemeralJarSessionKey,
  roundJarSessionHandle,
  roundReadbackJarSessionKey,
  roundSessionBrokerHandle,
  upstreamLoginSessionKey,
} from '../src/server/boundary/auth/broker-session-keys.ts'

const ROUND = 'r1:7'
const LOGIN = 'upstream-login:r1:7'
const FROZEN = 'frz-b42c35df556964b22fa4048c0e5a'

test('keeper keys separate the shared session from each isolated one', () => {
  assert.equal(personaSessionKeeperKey('run', 'p', null), 'run\0p\0shared')
  assert.equal(personaSessionKeeperKey('run', 'p', 'k'), 'run\0p\0isolated\0k')
})

test('round keys map to pinned broker handles', () => {
  assert.equal(roundJarSessionHandle('explore:3'), 'jar-e4e19a4e71e0d0f1ef1b645c3786')
  assert.equal(brokerSessionHandle(ROUND), 'b42c35df556964b22fa4048c0e5a8baf')
  assert.equal(roundReadbackJarSessionKey(ROUND), FROZEN)
  assert.equal(upstreamLoginSessionKey(ROUND), LOGIN)
  const handles = [
    [ROUND, 'jar-b42c35df556964b22fa4048c0e5a'],
    [LOGIN, '4c53b0bfb7b8294a96d6c4579206ba85'],
    [FROZEN, FROZEN],
    // A class prefix with a blank round is not an ephemeral jar key: it hashes as a plain round.
    ['jar:control\0 ', 'jar-5751c577f071cef41ec9fabaa3be'],
  ] as const
  for (const [session, handle] of handles) {
    assert.equal(roundSessionBrokerHandle(session), handle)
    assert.equal(brokerRoundIdOf({ kind: 'round', session }), handle)
    assert.equal(isRoundEphemeralJarSession(session), false)
    assert.equal(isUpstreamLoginSessionKey(session), session === LOGIN)
  }
  assert.equal(brokerRoundIdOf({ kind: 'no_round', reason: 'test' }), null)
})

test('ephemeral jar keys and their handles are pinned per class', () => {
  const handles = {
    control: 'jar-control-f2c259c5496aa7cb2f7b',
    unarmed: 'jar-unarmed-b3f5ae465cd82be38005',
    closure: 'jar-closure-c414cd99ba6fe7d56e0c',
    absent: 'jar-absent-c209a47351f96d6b7f59',
    guest: 'jar-guest-fcf93723c2728d27dfef',
  }
  assert.deepEqual(ROUND_EPHEMERAL_JAR_CLASSES, Object.keys(handles))
  for (const jarClass of ROUND_EPHEMERAL_JAR_CLASSES) {
    const key = roundEphemeralJarSessionKey(ROUND, jarClass)
    assert.equal(key, `jar:${jarClass}\0r1:7`)
    assert.equal(roundSessionBrokerHandle(key), handles[jarClass])
    assert.equal(isRoundEphemeralJarSession(key), true)
    assert.equal(isRoundEphemeralJarSession(handles[jarClass]), true)
  }
  assert.equal(isRoundEphemeralJarSession(undefined), false)
  assert.equal(isRoundEphemeralJarSession('jar-control-0123456789abcdef012'), false)
  assert.equal(isRoundEphemeralJarSession('jar-control-0123456789abcdef012g'), false)
})

test('a blank key is refused', () => {
  const round = { name: 'TypeError', message: 'round session key must be a non-empty string.' }
  for (const blank of ['', ' ']) {
    assert.throws(() => roundJarSessionHandle(blank), round)
    assert.throws(() => roundReadbackJarSessionKey(blank), round)
    assert.throws(() => upstreamLoginSessionKey(blank), round)
    assert.throws(() => roundEphemeralJarSessionKey(blank, 'control'), round)
    assert.throws(() => brokerSessionHandle(blank), {
      name: 'TypeError',
      message: 'session key must be a non-empty string.',
    })
  }
})

test('only a control, a named session or an upstream login gets an isolated key', () => {
  const p = { personaHandle: 'p' }
  assert.equal(
    resolveIsolatedSessionKey({ sessionGroupRole: 'control' }, p),
    'control:default:default',
  )
  assert.equal(
    resolveIsolatedSessionKey(
      { sessionGroupRole: 'control', session: ' s ', assignmentId: ' a::w:1 ' },
      p,
    ),
    'control:a%3A%3Aw%3A1:s',
  )
  assert.equal(
    resolveIsolatedSessionKey({ session: 's', assignmentId: ' ' }, p),
    'session:default:s',
  )
  for (const sessionGroupRole of [undefined, 'probe'])
    assert.equal(
      resolveIsolatedSessionKey(
        { session: LOGIN, ...(sessionGroupRole ? { sessionGroupRole } : {}) },
        p,
      ),
      `session:default:${LOGIN}`,
    )
  assert.equal(resolveIsolatedSessionKey({ session: 's', sessionGroupRole: 'probe' }, p), null)
  assert.equal(resolveIsolatedSessionKey({ session: LOGIN, sessionGroupRole: 'cleanup' }, p), null)
  assert.equal(resolveIsolatedSessionKey({ session: roundJarSessionHandle(ROUND) }, p), null)
  assert.equal(resolveIsolatedSessionKey({ session: FROZEN }, p), null)

  const control = { sessionGroupRole: 'control' }
  assert.equal(resolveIsolatedSessionKey(control), null)
  assert.equal(resolveIsolatedSessionKey(control, { ...p, raceBurst: true }), null)
  assert.equal(resolveIsolatedSessionKey({ ...control, authMutation: {} }, p), null)
  assert.equal(resolveIsolatedSessionKey({ ...control, forkFromRound: ROUND }, p), null)
})

test('fork session keys never collide with a live key', () => {
  assert.equal(forkSessionKey('f:1', null), 'fork:f%3A1:shared')
  assert.equal(forkSessionKey('f:1', 'session:default:s'), 'fork:f%3A1:session:default:s')
})
