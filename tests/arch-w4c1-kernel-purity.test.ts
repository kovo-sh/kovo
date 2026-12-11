// @kernel @fixes R3-05
/**
 * W4-C1 — Tier-A kernel purity & I/O extraction (behavioral suite, no source-text reads).
 *
 *  1. `NonceLedger` is a pure synchronous kernel over an injected persistence port + clock.
 *  2. The persistence port keeps cited-only persistence, restart re-verification, `deleteRun`,
 *     and owner-wired per-run disposal.
 *  3. `oracle-invariants.ts` persona fallback diagnostics are per-call / per-counter (no global state)
 *     and GraphQL variable matching is stateless across repeated calls.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { NonceLedger, type NonceStamp } from '../src/server/nonce-ledger.ts'
import {
  isObjectScopedRequest,
  resolvePersonaIdentity,
  type PersonaIdentityFallbackCounter,
} from '../src/server/oracle-invariants.ts'
import { registerRunDisposer, runAllRunDisposers } from '../src/server/run-disposers.ts'
import { InMemoryNonceStore } from './helpers/in-memory-nonce-persistence.ts'

const ORIGIN = 'https://app.example.test'

/* ───────────────────────── 1. Pure NonceLedger over an in-memory port ───────────────────────── */

const probeBinding = { runId: 'run-pure', oracleId: 'timing' as const, armRole: 'probe', origin: ORIGIN, method: 'GET', route: '/api/report', param: 'q' }
const probeExpected = { runId: 'run-pure', oracleId: 'timing' as const, armRole: 'probe', origin: ORIGIN, method: 'GET', route: '/api/report', param: 'q' }

test('W4-C1: NonceLedger is a pure synchronous kernel with injected clock and persistence port', () => {
  let tick = 5_000
  const store = new InMemoryNonceStore()
  const ledger = new NonceLedger({ persistence: store, now: () => tick })

  const stamp = ledger.mintStamp(probeBinding, { challengeId: 'c-1', delayMs: 2_000 }, { stampId: 'c-1' })
  assert.equal(stamp.mintedAtMs, 5_000, 'mintedAtMs comes from the injected clock')
  assert.deepEqual(store.calls, [], 'hot-path mint never touches the persistence port')
  assert.equal(ledger.verifyStamp(stamp, probeExpected)?.stampId, 'c-1')

  const bound = ledger.bindStampToExchange(stamp, 'ex-1')
  assert.ok(bound)
  assert.equal(bound.stampId, 'c-1@ex-1')
  assert.equal(bound.mintedAtMs, 5_000, 'child stamps inherit the parent mint time')
  assert.equal(ledger.verifyStamp(bound, { ...probeExpected, exchangeId: 'ex-1' })?.stampId, 'c-1@ex-1')
  assert.equal(ledger.verifyStamp(bound, { ...probeExpected, exchangeId: 'ex-2' }), null, 'cross-exchange citation fails closed')
  assert.equal(ledger.verifyStamp(stamp, { ...probeExpected, runId: 'run-other' }), null, 'cross-run citation fails closed')
  assert.equal(ledger.verifyStamp(stamp, { ...probeExpected, oracleId: 'boolean' }), null, 'cross-oracle citation fails closed')
  assert.equal(ledger.verifyStamp(stamp, { ...probeExpected, origin: 'https://other.example.test' }), null, 'cross-origin citation fails closed')
  const flipped = (stamp.mac[0] === 'a' ? 'b' : 'a') + stamp.mac.slice(1)
  assert.equal(ledger.verifyStamp({ ...stamp, mac: flipped }, probeExpected), null, 'tampered MAC fails closed')
  assert.equal(ledger.verifyStamp({ ...stamp, route: '/api/other' } as NonceStamp, probeExpected), null, 'tampered binding fails closed')
  assert.equal(store.calls.length, 0, 'verification without citation stays off the persistence port')

  tick = 9_000
  assert.equal(ledger.citeStamp(bound), true)
  assert.deepEqual(store.calls, ['saveRunKeyIfAbsent:run-pure', 'saveCitedStamp:c-1@ex-1'], 'only the cited stamp + run key are persisted')
  assert.equal(store.stamps.get('c-1@ex-1')?.citedAtMs, 9_000, 'citedAtMs comes from the injected clock')
  assert.equal(store.keys.get('run-pure')?.createdAtMs, 9_000)
  assert.equal(ledger.citeStamp('c-1', { citedAtMs: 12_345 }), true)
  assert.equal(store.stamps.get('c-1')?.citedAtMs, 12_345, 'explicit citedAtMs overrides the clock')

  // Restart: a fresh ledger over the same port re-verifies cited stamps only.
  const restarted = new NonceLedger({ persistence: store })
  assert.equal(restarted.verifyStamp(bound, { ...probeExpected, exchangeId: 'ex-1' })?.stampId, 'c-1@ex-1')
  assert.equal(restarted.verifyStamp(bound, { ...probeExpected, exchangeId: 'ex-1', runId: 'run-other' }), null)

  // A tampered persisted payload is rejected before hydration.
  const tamperStore = new InMemoryNonceStore()
  const tamperLedger = new NonceLedger({ persistence: tamperStore })
  const t1 = tamperLedger.mintStamp({ ...probeBinding, runId: 'run-tamper' }, { challengeId: 't-1' }, { stampId: 't-1', mintedAtMs: 1 })
  tamperLedger.citeStamp(t1)
  const rec = tamperStore.stamps.get('t-1')!
  tamperStore.stamps.set('t-1', { ...rec, payloadJson: JSON.stringify({ challengeId: 't-2' }) })
  assert.equal(new NonceLedger({ persistence: tamperStore }).verifyStamp(t1, { ...probeExpected, runId: 'run-tamper' }), null)
})

test('W4-C1: NonceLedger default clock is deterministic and independent ledgers never share run state', () => {
  const a = new NonceLedger()
  const b = new NonceLedger()
  const stampA = a.mintStamp(probeBinding, { challengeId: 'c-a' }, { stampId: 'c-a' })
  assert.equal(stampA.mintedAtMs, 0, 'default clock is the deterministic zero clock (no wall-clock reads)')
  assert.equal(b.verifyStamp(stampA, probeExpected), null, 'a ledger cannot verify another ledger\'s stamp')
  assert.equal(a.inMemoryStampCount('run-pure'), 1)
  assert.equal(b.inMemoryStampCount('run-pure'), 0)
  a.disposeRun('run-pure')
  assert.equal(a.inMemoryStampCount('run-pure'), 0)
  assert.equal(a.verifyStamp(stampA, probeExpected), null, 'disposed run keys/stamps no longer verify')
})

test('W4-C1: NonceLedger in-memory ceiling evicts only uncited stamps; cited stamps stay verifiable', () => {
  const CEILING = 4096 // MAX_IN_MEMORY_STAMPS_PER_RUN (module-private kernel ceiling)
  const ledger = new NonceLedger()
  const cited = ledger.mintStamp(probeBinding, { challengeId: 'cited' }, { stampId: 'cited' })
  const child = ledger.bindStampToExchange(cited, 'ex-cited')
  assert.ok(child)
  assert.equal(ledger.citeStamp(cited), true)
  assert.equal(ledger.citeStamp(child), true)
  // Identical re-mint of the cited deterministic child must not downgrade it to evictable.
  assert.equal(ledger.bindStampToExchange(cited, 'ex-cited')?.mac, child.mac)
  const firstUncited = ledger.mintStamp(probeBinding, { challengeId: 'u-0' }, { stampId: 'u-0' })
  for (let i = 1; i <= CEILING; i += 1) {
    ledger.mintStamp(probeBinding, { challengeId: `u-${i}` }, { stampId: `u-${i}` })
  }
  assert.equal(ledger.inMemoryStampCount('run-pure'), CEILING, 'ceiling still bounds the run map')
  assert.equal(ledger.verifyStamp(cited, probeExpected)?.stampId, 'cited', 'cited root survives eviction')
  assert.equal(
    ledger.verifyStamp(child, { ...probeExpected, exchangeId: 'ex-cited' })?.stampId,
    'cited@ex-cited',
    'cited child survives eviction',
  )
  assert.equal(ledger.verifyStamp(firstUncited, probeExpected), null, 'oldest uncited stamp is evicted')
  const newest = ledger.mintStamp(probeBinding, { challengeId: 'newest' }, { stampId: 'newest' })
  assert.equal(ledger.verifyStamp(newest, probeExpected)?.stampId, 'newest', 'fresh mint is never self-evicted')
})

/* ───────────────────────── 2. Persistence port: restart, deleteRun, owner-wired disposal ───────────────────────── */

test('W4-C1: NonceLedger persistence port keeps cited-only persistence, restart re-verification, deleteRun, and owner-wired disposal', () => {
  const persistence = new InMemoryNonceStore()
  assert.equal(persistence.loadRunKey('run-port'), null)
  assert.equal(persistence.loadCitedStamp('missing'), null)
  assert.deepEqual(persistence.listCitedStampsForRun('run-port'), [])

  const ledger = new NonceLedger({ persistence, now: () => 42 })
  const unregister = registerRunDisposer('w4c1-test:nonce-ledger', runId => ledger.disposeRun(runId))
  try {
    const hot = ledger.mintStamp({ ...probeBinding, runId: 'run-port' }, { challengeId: 'hot' }, { stampId: 'hot' })
    const cited = ledger.mintStamp({ ...probeBinding, runId: 'run-port' }, { challengeId: 'cited' }, { stampId: 'cited' })
    assert.deepEqual(persistence.calls, [], 'hot-path mints never write the persistence port')
    assert.equal(ledger.citeStamp(cited), true)
    assert.deepEqual(persistence.listCitedStampsForRun('run-port').map(r => r.stamp.stampId), ['cited'], 'only cited stamps persist')
    assert.equal(persistence.listCitedStampsForRun('run-port')[0]!.citedAtMs, 42)

    const restarted = new NonceLedger({ persistence })
    const expected = { ...probeExpected, runId: 'run-port' }
    assert.equal(restarted.verifyStamp(cited, expected)?.stampId, 'cited', 'cited stamp re-verifies after restart')
    assert.equal(restarted.verifyStamp(hot, expected), null, 'uncited hot-path stamp is gone after restart')

    assert.equal(ledger.inMemoryStampCount('run-port'), 2)
    const drained = runAllRunDisposers('run-port')
    assert.equal(drained.errors.length, 0)
    assert.equal(ledger.inMemoryStampCount('run-port'), 0, 'owner-registered disposer clears per-run memory')

    persistence.deleteRun('run-port')
    assert.deepEqual(persistence.listCitedStampsForRun('run-port'), [])
    assert.equal(persistence.loadRunKey('run-port'), null)
    assert.equal(new NonceLedger({ persistence }).verifyStamp(cited, expected), null, 'deleted runs never re-verify')
  } finally {
    unregister()
  }
})

/* ───────────────────────── 3. oracle-invariants stateless diagnostics ───────────────────────── */

function makeCounter(): PersonaIdentityFallbackCounter {
  let count = 0
  return { get count() { return count }, record() { count += 1 } }
}

test('W4-C1: resolvePersonaIdentity fallback diagnostics are per-call and per-counter (no global state)', () => {
  const a = makeCounter()
  const b = makeCounter()
  let callbacks = 0
  const legacy = resolvePersonaIdentity({ roleLabel: 'owner (acme)' }, { counter: a, onLabelFallback: () => { callbacks += 1 } })
  assert.equal(legacy.usedLabelFallback, true)
  assert.equal(legacy.privilege, 'owner')
  assert.equal(legacy.tenant, 'acme')
  assert.equal(a.count, 1)
  assert.equal(b.count, 0, 'independent counters never observe each other')
  assert.equal(callbacks, 1)

  const typed = resolvePersonaIdentity({ roleLabel: 'User A', tenantRef: 'org_a', privilege: 'member' }, { counter: b, onLabelFallback: () => { callbacks += 1 } })
  assert.equal(typed.usedLabelFallback, false)
  assert.equal(b.count, 0)
  assert.equal(callbacks, 1, 'typed resolution never triggers fallback diagnostics')

  const empty = resolvePersonaIdentity({ roleLabel: 'Account Alpha' }, { counter: b })
  assert.equal(empty.source, 'empty')
  assert.equal(empty.usedLabelFallback, false)
  assert.equal(b.count, 0)

  // Without injected diagnostics the resolver is a pure function of its input.
  assert.deepEqual(resolvePersonaIdentity({ roleLabel: 'owner (acme)' }), legacy)
  assert.deepEqual(resolvePersonaIdentity({ roleLabel: 'owner (acme)' }), resolvePersonaIdentity({ roleLabel: 'owner (acme)' }))
  assert.equal(a.count, 1, 'uninstrumented calls never touch a previously used counter')
})

test('W4-C1: isObjectScopedRequest GraphQL variable matching is stateless across repeated calls', () => {
  const step = (variables: Record<string, unknown>) => ({
    method: 'POST',
    route: '/graphql',
    pathAndQuery: '/graphql',
    requestJson: { query: 'query Docs($first: ID!, $second: ID!) { a: doc(id: $first) { title } b: doc(id: $second) { title } }', variables },
  })
  const secondOnly = step({ first: '', second: '42' })
  const neither = step({ first: '', second: '' })
  const results = [secondOnly, secondOnly, neither, secondOnly, neither, neither, secondOnly].map(s => isObjectScopedRequest(s))
  assert.deepEqual(results, [true, true, false, true, false, false, true], 'every repeated match scans the full query from the start')
})

/* ───────────────────────── 6. R3-05 Independent Review Adversarial Hardening ───────────────────────── */

test('W4-C1 R3-05 review: NonceLedger rejects malformed persisted keys, cross-run stampId collisions, forged citeStamp objects, and un-trimmed disposeRun', () => {
  // 1. Malformed persisted run key from a custom adapter must fail closed (never derive a 0-byte HMAC key).
  const badKeyStore = new InMemoryNonceStore()
  const goodLedger = new NonceLedger({ persistence: badKeyStore, now: () => 100 })
  const legit = goodLedger.mintStamp({ ...probeBinding, runId: 'run-bad-key' }, { ok: true }, { stampId: 'bk-1' })
  assert.equal(goodLedger.citeStamp(legit), true)
  badKeyStore.keys.set('run-bad-key', { keyHex: 'not-a-64-char-hex-key', createdAtMs: 100 })
  const restartedBadKey = new NonceLedger({ persistence: badKeyStore })
  assert.equal(restartedBadKey.verifyStamp(legit, { ...probeExpected, runId: 'run-bad-key' }), null, 'malformed persisted key must fail closed')

  // 2. Same deterministic stampId across two different runs is isolated per-run (no clobbering, no cross-run verification, isolated disposal, fail-closed on ambiguous un-scoped lookup).
  const memLedger = new NonceLedger()
  const stampA = memLedger.mintStamp({ ...probeBinding, runId: 'run-A' }, { n: 1 }, { stampId: 'shared-id' })
  const stampB = memLedger.mintStamp({ ...probeBinding, runId: 'run-B' }, { n: 2 }, { stampId: 'shared-id' })
  assert.equal(memLedger.verifyStamp(stampA, { ...probeExpected, runId: 'run-A' })?.stampId, 'shared-id', 'run-A verifies its own stamp')
  assert.equal(memLedger.verifyStamp(stampB, { ...probeExpected, runId: 'run-B' })?.stampId, 'shared-id', 'run-B verifies its own stamp')
  assert.equal(memLedger.verifyStamp(stampA, { ...probeExpected, runId: 'run-B' }), null, 'run-A stamp fails closed under run-B')
  assert.equal(memLedger.verifyStamp(stampB, { ...probeExpected, runId: 'run-A' }), null, 'run-B stamp fails closed under run-A')
  assert.deepEqual(memLedger.getVerifiedPayload('shared-id', 'run-A'), { n: 1 })
  assert.deepEqual(memLedger.getVerifiedPayload('shared-id', 'run-B'), { n: 2 })
  assert.equal(memLedger.getVerifiedPayload('shared-id'), null, 'ambiguous stampId without runId fails closed')
  assert.equal(memLedger.citeStamp('shared-id'), false, 'ambiguous string citeStamp without runId fails closed')
  assert.equal(memLedger.inMemoryStampCount(), 2)
  memLedger.disposeRun('run-A')
  assert.equal(memLedger.verifyStamp(stampA, { ...probeExpected, runId: 'run-A' }), null, 'disposed run-A stamp fails closed')
  assert.equal(memLedger.verifyStamp(stampB, { ...probeExpected, runId: 'run-B' })?.stampId, 'shared-id', 'disposing run-A leaves run-B intact')

  // 3. Cross-run stampId collision against a persisted stamp (after restart) is rejected at citeStamp without clobbering run-A's persisted record.
  const persistStore = new InMemoryNonceStore()
  const ledgerRunA = new NonceLedger({ persistence: persistStore, now: () => 10 })
  const citedA = ledgerRunA.mintStamp({ ...probeBinding, runId: 'run-A' }, { owner: 'A' }, { stampId: 'persisted-id' })
  assert.equal(ledgerRunA.citeStamp(citedA), true)
  const ledgerRunB = new NonceLedger({ persistence: persistStore, now: () => 20 })
  const forgedB = ledgerRunB.mintStamp({ ...probeBinding, runId: 'run-B' }, { owner: 'B' }, { stampId: 'persisted-id' })
  assert.equal(ledgerRunB.citeStamp(forgedB), false, 'citeStamp must refuse overwriting another run\'s persisted stampId')
  assert.equal(persistStore.loadCitedStamp('persisted-id')?.stamp.runId, 'run-A', 'run-A persisted stamp must remain untouched')

  // 4. Forged/tampered NonceStamp object passed to citeStamp must fail closed.
  const citeStore = new InMemoryNonceStore()
  const citeLedger = new NonceLedger({ persistence: citeStore, now: () => 50 })
  const realStamp = citeLedger.mintStamp({ ...probeBinding, runId: 'run-cite' }, { x: 1 }, { stampId: 'cs-1' })
  const badMac = (realStamp.mac[0] === '0' ? '1' : '0') + realStamp.mac.slice(1)
  assert.equal(citeLedger.citeStamp({ ...realStamp, mac: badMac }), false, 'tampered MAC passed to citeStamp must be rejected')
  assert.equal(citeLedger.citeStamp({ ...realStamp, route: '/api/evil' }), false, 'tampered body passed to citeStamp must be rejected')
  assert.equal(citeStore.calls.length, 0, 'rejected forged citeStamp must not persist anything')

  // 5. Whitespace-padded runId is normalized in inMemoryStampCount and disposeRun.
  const padLedger = new NonceLedger()
  padLedger.mintStamp({ ...probeBinding, runId: 'run-pad' }, { x: 1 }, { stampId: 'pad-1' })
  assert.equal(padLedger.inMemoryStampCount('  run-pad  '), 1)
  padLedger.disposeRun('  run-pad  ')
  assert.equal(padLedger.inMemoryStampCount('run-pad'), 0)
})
