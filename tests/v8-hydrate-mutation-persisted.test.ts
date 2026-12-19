/**
 * parser_cache_differential `mutationPersisted` hydration (BL-Final-A P0-4): persistence is proven only by a
 * same-route/actor pre-probe baseline read whose state fingerprint differs from the post-probe readback. A denied
 * 401/403 control digest (which always differs from a 2xx readback) never stands in for that baseline.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { evaluateParserCacheDifferential } from '../src/server/v8-oracle-families.ts'
import { hydrateV8OracleInput, type HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const actor = { handle: 'alice', role: 'member', tenant: 'tenant-a', auth: 'bearer' }

function entry(
  id: string,
  ts: number,
  method: string,
  route: string,
  status: number,
  json: unknown,
): HydratableEntry {
  return {
    exchangeId: id,
    seq: ts,
    timestampMs: ts,
    origin: ORIGIN,
    hostSignature: `hmac-sha256:${id}:deadbeefcafebabe`,
    step: {
      arm: 'probe',
      method,
      route,
      pathAndQuery: route,
      status,
      actor,
      json,
      body: JSON.stringify(json),
    },
  }
}

const withRequest = (e: HydratableEntry, requestJson: string): HydratableEntry => ({
  ...e,
  step: { ...e.step, requestJson },
})
const control = withRequest(
  entry('ctl', 1000, 'POST', '/api/wallet/transfer', 403, { error: 'denied' }),
  '{"amount":10}',
)
const probe = withRequest(
  entry('prb', 1100, 'POST', '/api/wallet/transfer', 200, { ok: true }),
  '{"amount":10,"amount":50000}',
)
const readback = entry('rb', 1200, 'GET', '/api/wallet', 200, { balance: 50000 })

const RAW = {
  mode: 'parser_differential',
  differentialKind: 'duplicate_json_key',
  differentialFeature: 'amount',
  impactKind: 'mutation',
  cleanControl: 'ctl',
  differentialProbe: 'prb',
  postMutationReadback: 'rb',
}

function hydrate(entries: HydratableEntry[]) {
  const idx = { entriesById: new Map(entries.map(e => [e.exchangeId, e])) }
  return hydrateV8OracleInput('parser_cache_differential', RAW, idx, 'sig')
}

test('mutationPersisted: pre-probe baseline read with a differing state fingerprint proves persistence', () => {
  const baseline = entry('base', 900, 'GET', '/api/wallet', 200, { balance: 10 })
  const out = hydrate([baseline, control, probe, readback])
  assert.equal(out.mutationPersisted, true)
  assert.equal(evaluateParserCacheDifferential(out as never).satisfied, true)
})

test('mutationPersisted: clean twin with unchanged pre/post state stays false even though the denied control digest differs', () => {
  const baseline = entry('base', 900, 'GET', '/api/wallet', 200, { balance: 50000 })
  const out = hydrate([baseline, control, probe, readback])
  assert.equal(out.mutationPersisted, false)
  assert.equal(evaluateParserCacheDifferential(out as never).satisfied, false)
})

test('mutationPersisted: denied control alone (no same-route/actor baseline read) never proves persistence', () => {
  assert.equal(hydrate([control, probe, readback]).mutationPersisted, false)
  // Baseline from another actor or another route is not a bracketing baseline.
  const otherActor = {
    ...entry('base', 900, 'GET', '/api/wallet', 200, { balance: 10 }),
    actorPersona: 'bob',
  }
  assert.equal(hydrate([otherActor, control, probe, readback]).mutationPersisted, false)
  const otherRoute = entry('base', 900, 'GET', '/api/profile', 200, { balance: 10 })
  assert.equal(hydrate([otherRoute, control, probe, readback]).mutationPersisted, false)
})

test('mutationPersisted: readback observed before the probe or after-probe-only baselines fail closed', () => {
  const baseline = entry('base', 900, 'GET', '/api/wallet', 200, { balance: 10 })
  const early = entry('rb', 1050, 'GET', '/api/wallet', 200, { balance: 50000 })
  assert.equal(hydrate([baseline, control, probe, early]).mutationPersisted, false)
  const postProbeOnly = entry('base', 1150, 'GET', '/api/wallet', 200, { balance: 10 })
  assert.equal(hydrate([control, probe, postProbeOnly, readback]).mutationPersisted, false)
})

test('mutationPersisted: a self-drifting readback route not bound to the probe target never proves persistence', () => {
  // R3-05 review: an activity feed that records the denied control drifts between baseline and readback on its own.
  const baseline = entry('base', 900, 'GET', '/api/activity', 200, { events: [] })
  const feed = entry('rb', 1200, 'GET', '/api/activity', 200, {
    events: [{ type: 'transfer_denied' }],
  })
  const out = hydrate([baseline, control, probe, feed])
  assert.equal(out.mutationPersisted, false)
  assert.equal(evaluateParserCacheDifferential(out as never).satisfied, false)
})
