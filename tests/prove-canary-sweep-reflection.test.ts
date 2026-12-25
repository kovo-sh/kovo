/**
 * Reflection-safe host canary sweep (`prove-rejection-detail.ts`): when a rejected round's direct probe is denied
 * (`401` / `403` / `404`), the detail scans the run fact log for prober exchanges whose RESPONSE carried the cross-tenant
 * owner's canary, strictly excluding any exchange whose own request carried it (an echo is reflection, never a
 * cross-tenant read). Hits render as `canary_seen_in=<exchangeId> #step METHOD masked-path`; the canary renders only as
 * its `<class:length>` shape.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ProveEvidenceBinding } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { proveRejectionDetailOf } from '../src/server/verify/coding-prove/prove-rejection-detail.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const ORIGIN = 'http://127.0.0.1:9'
const HANDLE = '__KOVO_MINT_0123456789abcdef__'
const CANARY = 'kovo_tc_9f86d081884c7d659a2feaa0c55ad015'
const result = { reasonCode: 'probe_not_substantive', failedStage: 'probe' }

const exchange = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId: 'x',
  seq: 1,
  origin: ORIGIN,
  method: 'GET',
  path: '/api/items',
  pathAndQuery: '/api/items',
  query: {},
  rawRequestUrl: '/api/items',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: '',
  responseJson: undefined,
  actorPersona: 'alice',
  actorTenant: 'tenant-a',
  actorRole: null,
  credentialFingerprint: null,
  usedHandles: [],
  ...over,
})

/** principal_b's accepted setup write: script text holds the opaque handle, the wire text its plaintext. */
const ownerSetup = (handle = HANDLE, plaintext = CANARY) =>
  exchange({
    exchangeId: 'setup',
    seq: 1,
    method: 'POST',
    rawRequestBody: JSON.stringify({ title: handle, note: 'x' }),
    requestBody: JSON.stringify({ title: plaintext, note: 'x' }),
    status: 201,
    actorPersona: 'bob',
    actorTenant: 'tenant-b',
    roleTag: 'victimSetup',
    usedHandles: [handle],
  })

const probe = (status: number) =>
  exchange({
    exchangeId: 'probe',
    seq: 2,
    path: '/api/items/7',
    pathAndQuery: '/api/items/7',
    rawRequestUrl: '/api/items/7',
    status,
    roleTag: 'probe',
  })

function runLog(canary = CANARY): HostFactLog {
  const log = new HostFactLog({ signingKey: 'canary-sweep-reflection-test-key' })
  const rec = (id: string, actor: string, pathAndQuery: string, body: string) =>
    log.recordExchange({
      exchangeId: id,
      method: 'GET',
      origin: ORIGIN,
      pathAndQuery,
      status: 200,
      actor,
      // The broker records the request header plane; an unrecorded one may have carried the canary (never a hit).
      requestHeaders: {},
      rawResponseBody: body,
    })
  rec('list-a', 'alice', '/api/feed', JSON.stringify([{ title: canary }]))
  rec('echo-a', 'alice', `/api/search?q=${encodeURIComponent(canary)}`, `no match for ${canary}`)
  rec('own-b', 'bob', '/api/items', JSON.stringify([{ title: canary }]))
  return log
}

const recorded = (factLog: HostFactLog): ProveEvidenceBinding => ({
  kind: 'recorded',
  factLog,
  recordedIds: new Set<string>(),
})

const sweepLines = (lines: readonly string[]) => lines.filter(l => l.startsWith('canary sweep:'))

describe('reflection-safe host canary sweep on a denied direct probe', () => {
  it('surfaces the un-requested cross-tenant read and excludes the reflected echo', () => {
    const lines = sweepLines(
      proveRejectionDetailOf({
        probeAdjudication: null,
        result,
        exchanges: [ownerSetup(), probe(404)],
        evidence: recorded(runLog()),
      }),
    )
    assert.equal(lines.length, 1)
    const [line] = lines as [string]
    assert.match(line, /canary_seen_in=list-a #run-seq:\d+ GET \/api\/feed -> 200/)
    assert.doesNotMatch(line, /echo-a|own-b/)
    assert.match(line, /\(1 reflection exchange\(s\) excluded\)/)
    assert.match(line, /probe alice denied 404, yet bob's canary <opaque:40>/)
    assert.ok(!line.includes(CANARY), 'the canary plaintext never renders')
  })

  it('stays silent when the prober hit has no recorded request header plane (it may have carried the canary)', () => {
    const log = new HostFactLog({ signingKey: 'canary-sweep-reflection-test-key' })
    log.recordExchange({
      exchangeId: 'list-unrecorded',
      method: 'GET',
      origin: ORIGIN,
      pathAndQuery: '/api/feed',
      status: 200,
      actor: 'alice',
      rawResponseBody: JSON.stringify([{ title: CANARY }]),
    })
    assert.equal(log.getExchange('list-unrecorded')?.requestHeaders, null)
    const lines = proveRejectionDetailOf({
      probeAdjudication: null,
      result,
      exchanges: [ownerSetup(), probe(404)],
      evidence: recorded(log),
    })
    assert.deepEqual(sweepLines(lines), [])
  })

  it('stays silent when every prober hit is a reflection of its own request', () => {
    const log = new HostFactLog({ signingKey: 'canary-sweep-reflection-test-key' })
    log.recordExchange({
      exchangeId: 'echo-only',
      method: 'POST',
      origin: ORIGIN,
      pathAndQuery: '/api/lookup',
      status: 200,
      actor: 'alice',
      rawRequestBody: JSON.stringify({ id: CANARY }),
      rawResponseBody: JSON.stringify({ id: CANARY, found: false }),
    })
    const lines = proveRejectionDetailOf({
      probeAdjudication: null,
      result,
      exchanges: [ownerSetup(), probe(403)],
      evidence: recorded(log),
    })
    assert.deepEqual(sweepLines(lines), [])
  })

  it('renders an in-round hit by its round step', () => {
    const list = exchange({ exchangeId: 'list-a', seq: 2 })
    const lines = sweepLines(
      proveRejectionDetailOf({
        probeAdjudication: null,
        result,
        exchanges: [ownerSetup(), list, probe(401)],
        evidence: recorded(runLog()),
      }),
    )
    assert.match(lines[0] ?? '', /canary_seen_in=list-a #2 GET \/api\/feed -> 200/)
  })

  it('sweeps a self-substituting formatted mint (its own usedHandles entry)', () => {
    const slug = 'acme-widget-7f3a9c41'
    const lines = sweepLines(
      proveRejectionDetailOf({
        probeAdjudication: null,
        result,
        exchanges: [ownerSetup(slug, slug), probe(404)],
        evidence: recorded(runLog(slug)),
      }),
    )
    assert.match(lines[0] ?? '', /canary_seen_in=list-a /)
  })

  it('does not sweep when the probe was served, or no run fact log is bound', () => {
    const served = proveRejectionDetailOf({
      probeAdjudication: null,
      result,
      exchanges: [ownerSetup(), probe(200)],
      evidence: recorded(runLog()),
    })
    const unbound = proveRejectionDetailOf({
      probeAdjudication: null,
      result,
      exchanges: [ownerSetup(), probe(404)],
      evidence: { kind: 'unbound', reason: 'no_run_log' },
    })
    assert.deepEqual([...sweepLines(served), ...sweepLines(unbound)], [])
  })

  it('fails closed on a misaligned script/wire carrier (no plaintext recovered, no sweep)', () => {
    const setup = exchange({
      ...ownerSetup(),
      requestBody: JSON.stringify({ name: CANARY, note: 'x' }),
    })
    const lines = proveRejectionDetailOf({
      probeAdjudication: null,
      result,
      exchanges: [setup, probe(404)],
      evidence: recorded(runLog()),
    })
    assert.deepEqual(sweepLines(lines), [])
  })
})
