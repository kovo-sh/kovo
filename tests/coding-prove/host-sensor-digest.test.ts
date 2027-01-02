/**
 * The four-sensor digest of one round (`prove-host-sensor-digest.ts`; <5s, $0): each sensor's silent, effect and
 * unattributed readings, with a clean twin beside every effect, and one real proof round over loopback that counts them.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { HostDbMutationWitness } from '../../src/server/host-db-snapshot-log.ts'
import type { HostExchangeFact } from '../../src/server/host-fact-log.ts'
import {
  buildHostSensorDigest,
  type HostSensorReadings,
  type SensedExchange,
} from '../../src/server/verify/coding-prove/prove-host-sensor-digest.ts'
import type { ProveOobCallback } from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from '../helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const SILENT: HostSensorReadings = {
  exchanges: [],
  oob: { mints: [], custody: null, facts: [] },
  browser: { nonces: [], navigations: [] },
  fsSentinels: [],
  dbWrite: { kind: 'unbracketed' },
}
const digest = (over: Partial<HostSensorReadings>) =>
  buildHostSensorDigest({ ...SILENT, ...over }, live => live)
const exchange = (exchangeId: string, over: Partial<SensedExchange> = {}): SensedExchange => ({
  ...{ exchangeId, actorPersona: 'alice', responseBody: '', sentPlaintexts: new Set<string>() },
  ...over,
})

test('a round that armed no sensor reads four quiet sensors, and nothing else', () => {
  assert.deepEqual(digest({}), {
    oob: { kind: 'none' },
    browserExec: { kind: 'none' },
    fsSentinel: { kind: 'none' },
    dbDiff: { kind: 'none' },
  })
})

test('the digest never reads the transcript for authorization: a leaked body and a denial move no sensor', () => {
  const exchanges = [
    exchange('own', { responseBody: '{"id":1,"ssn":"x"}' }),
    exchange('foreign', { actorPersona: 'bob', responseBody: '{"id":1,"ssn":"x"}' }),
    exchange('denied', { actorPersona: 'bob', responseBody: '{"error":"forbidden"}' }),
  ]
  assert.deepEqual(digest({ exchanges }), digest({}))
})

describe('oob', () => {
  const mint = (token: string, carrier: 'live' | 'inert' = 'live') => ({
    ...{ token, carrier, value: `http://127.0.0.1:9/${token}` },
  })
  const carrying = (exchangeId: string, token: string) =>
    ({
      ...{ exchangeId, pathAndQuery: `/fetch?url=http://127.0.0.1:9/${token}` },
      requestHeaders: {},
    }) as unknown as HostExchangeFact
  const hit = (token: string, over: Partial<ProveOobCallback> = {}): ProveOobCallback => ({
    ...{ token, protocol: 'http', receivedAtMs: 1, echoScan: 'whole' },
    ...over,
  })
  const oob = (
    hits: readonly ProveOobCallback[],
    facts: readonly HostExchangeFact[],
    receipts: readonly string[] = [],
  ): Partial<HostSensorReadings> => ({
    oob: {
      mints: [mint('live'), mint('calm', 'inert')],
      facts,
      custody: {
        runId: 'run',
        targetScope: { kind: 'direct' },
        callbacksOn: tokens => hits.filter(h => tokens.includes(h.token)),
        custodyOf: () => ({
          kind: 'held',
          custody: {
            ...{ role: 'live', issuedAtMs: 0, sends: 1, observedUntilMs: 2, hits: [] },
            receipts: receipts.map(kind => ({
              ...{ kind, protocol: 'http', receivedAtMs: 1, servedSecretSha256: 'a' },
            })),
          },
        }),
      },
    },
  })

  test('a callback lands on the exchange that carried its token', () => {
    const sent = [carrying('p', 'live')]
    assert.deepEqual(digest(oob([hit('live')], sent)).oob, {
      kind: 'landed',
      hits: [{ exchangeId: 'p', tier: 'external_blind' }],
    })
    assert.deepEqual(digest(oob([hit('live')], sent, ['internal_hit'])).oob, {
      kind: 'landed',
      hits: [{ exchangeId: 'p', tier: 'broker_custody' }],
    })
  })

  test('clean twins: no callback, a callback on the inert control, and a forged peer are silence', () => {
    const silent = { kind: 'minted_silent', liveCount: 1 }
    const sent = [carrying('p', 'live')]
    const forged = hit('live', { peerAttestation: { kind: 'unattested', reason: 'forged' } })
    for (const hits of [[], [hit('calm')], [forged]])
      assert.deepEqual(digest(oob(hits, sent)).oob, silent)
  })

  test('a callback no single exchange explains is neither credited nor called silence', () => {
    for (const sent of [[], [carrying('p', 'live'), carrying('q', 'live')]])
      assert.deepEqual(digest(oob([hit('live')], sent)).oob, { kind: 'landed_unattributed' })
  })
})

test('browserExec: fires only on a counted callback of a nonce this round minted', () => {
  const nonces = [{ nonce: 'n1' }]
  const nav = (attestationNonce: string, callbackCount: number) => ({
    ...{ navigationId: `nav-${attestationNonce}`, attestationNonce, callbackCount },
  })
  const read = (...navigations: ReturnType<typeof nav>[]) =>
    digest({ browser: { nonces, navigations } }).browserExec
  assert.deepEqual(read(nav('n1', 1)), { kind: 'fired', navigationIds: ['nav-n1'] })
  assert.deepEqual(read(nav('n1', 0), nav('foreign', 3)), { kind: 'minted_silent' })
  // No page armed with the round's own nonce was read: nothing was silent.
  assert.deepEqual(read(), { kind: 'unobserved' })
  assert.deepEqual(read(nav('foreign', 3)), { kind: 'unobserved' })
})

test('fsSentinel: a served secret is a disclosure; an echo of the request is not', () => {
  const fsSentinels = [{ secret: 'f00d', nonce: 'beef', snapshots: [] }]
  const read = (...exchanges: SensedExchange[]) => digest({ exchanges, fsSentinels }).fsSentinel
  assert.deepEqual(read(exchange('p', { responseBody: 'root:f00d' })), {
    kind: 'disclosed',
    exchangeIds: ['p'],
  })
  const echo = exchange('p', { responseBody: 'no f00d', sentPlaintexts: new Set(['f00d']) })
  assert.deepEqual(read(echo, exchange('q')), { kind: 'planted' })
  const listed = [{ secret: 'f00d', nonce: 'beef', snapshots: [{ seq: 1, atMs: 1, entries: [] }] }]
  assert.deepEqual(digest({ fsSentinels: listed }).fsSentinel, { kind: 'planted' })
})

describe('dbDiff', () => {
  type Capture = HostDbMutationWitness['capture']
  type Row = Extract<Capture, { readonly kind: 'complete' }>['rows'][number]
  const owned = (principal: string) => ({ kind: 'owned', principal, tenant: 't' }) as const
  const row = (over: Partial<Row>): Row => ({
    ...{ table: 'notes', pk: '1', mutation: 'updated', changedCells: [] },
    ...{ beforeOwner: owned('bob'), afterOwner: owned('bob') },
    ...over,
  })
  const read = (
    capture: Capture,
    ambientTables: readonly string[] = [],
    wholeScopeUnchanged = false,
  ) =>
    digest({
      exchanges: [exchange('p')],
      dbWrite: {
        ...{ kind: 'sealed', wholeScopeUnchanged },
        mutation: { probeExchangeId: 'p', ambientTables, capture },
      },
    }).dbDiff
  const unavailable = (reason: string) => ({ kind: 'unavailable', reason })
  const rows = (...r: Row[]): Capture => ({ kind: 'complete', rows: r, omittedTables: [] })

  test("a change to another principal's row names the probe", () => {
    const mutated = { kind: 'mutated', foreignActorExchangeIds: ['p'] }
    assert.deepEqual(read(rows(row({}))), mutated)
    // Taking a row over: it was bob's before the probe, and is the actor's own after it.
    assert.deepEqual(read(rows(row({ afterOwner: owned('alice') }))), mutated)
    const absent = { kind: 'no_owner_fk' } as const
    assert.deepEqual(read(rows(row({ mutation: 'inserted', beforeOwner: absent }))), mutated)
  })

  test("clean twins: the actor's own row, a shared row and an empty delta are not a foreign write", () => {
    const own = row({ beforeOwner: owned('alice'), afterOwner: owned('alice') })
    const shared = row({
      beforeOwner: { kind: 'no_owner_fk' },
      afterOwner: { kind: 'no_owner_fk' },
    })
    for (const r of [own, shared]) assert.deepEqual(read(rows(r)), { kind: 'mutated_unattributed' })
    assert.deepEqual(read(rows(), [], true), { kind: 'no_mutation' })
    // The bracket alone never read the other tables.
    assert.deepEqual(read(rows()), { kind: 'bracket_unchanged' })
  })

  test('a delta that is not whole, or moved without the probe, is unavailable, never "no mutation"', () => {
    assert.deepEqual(
      read({ kind: 'truncated', cause: 'row_ceiling' }),
      unavailable('capture_incomplete'),
    )
    assert.deepEqual(read(rows(row({})), ['notes']), unavailable('ambient_only'))
    const omittedTables = [{ table: 'audit', reason: 'no_primary_key' }] as const
    assert.deepEqual(
      read({ kind: 'complete', rows: [], omittedTables }),
      unavailable('tables_omitted'),
    )
    assert.deepEqual(digest({ dbWrite: { kind: 'unsealed' } }).dbDiff, unavailable('unsealed'))
  })
})

test('a real proof round seals one digest of its own sensors', async t => {
  const personas: readonly LoopbackPersona[] = ['a', 'b'].map(x => ({
    ...{ handle: `org_${x}`, tenant: `tenant-${x}`, role: 'admin', token: `sess-org-${x}-4b1f0c` },
  }))
  const origin = await startJsonFixture(t, personas, () => [200, { ok: true }])
  const { host, counters } = loopbackProveHost(t, origin, personas, {})
  const out = await host.runProofScript({
    ...{ oracle: 'missing_authentication', mode: 'read' },
    script: `
      kovo.mint('browserExecNonce')
      await kovo.user('org_a').fetch('/api/notes/1')
      await kovo.probe(() => kovo.users.anon.fetch('/api/notes/1'))
    `,
  })
  assert.equal(out.confirmed, false, JSON.stringify(out))
  const count = (name: string) => counters.get(`coding_prove.sensors.${name}`) ?? 0
  assert.ok(count('digest_sealed') > 0)
  // The script minted a nonce and opened no page, and its read opened no write bracket.
  assert.equal(count('browser_exec.unobserved'), count('digest_sealed'))
  assert.equal(count('db_diff.none'), count('digest_sealed'))
  assert.equal(count('oob.none'), count('digest_sealed'))
})
