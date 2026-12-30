/**
 * @kernel
 * C60-SOURCE-ATTESTED-TIER1: a. A seed file spells a public capability link the app hands out by design, and a worker
 * registers that line as a route. The file does contain the word, so `source_attested` holds, but the word is an issued
 * token: Tier 1 takes route words from a spec the host parsed, never from a worker's reading of the source.
 *
 * Real seams: a loopback app <- `CodingProveHost` <- the real source route sink and surface ledger.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { evaluateAnonymousPrivateRead } from '../src/server/kernel/oracles/missing-authentication-unauth-read.ts'
import {
  declaredProbeRouteOf,
  declaredRouteReaderOf,
  type HeldRoute,
} from '../src/server/verify/policy-corroboration/declared-route-words.ts'
import { hydrateTenancyCanaryInput } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { heldAfter, proveAnonymousRead, startDocumentApp } from './helpers/declared-route-round.ts'

/** The letters-only token of a public link, issued by the seed and shown by the create response. */
const TOKEN = 'alphabeticcapabilitytoken'
const ISSUED = 'unauth_capability_provenance_unproven'
const LINK = `/api/documents/:id/${TOKEN}`
const STATEMENT = '/api/documents/:id/statement'
const FILES = {
  'db/seed.js': `links.insert({ public: true, url: '/api/documents/101/${TOKEN}' })\n`,
  'src/routes.js': `app.get('${STATEMENT}', statement)\napp.get('/api/documents/:id/:key', byKey)\n`,
}

/** Prove the anonymous read of `last`, with `rows` registered by a worker and `spec` declared by a parsed spec. */
async function roundOf(
  t: TestContext,
  last: string,
  rows: readonly string[],
  spec: readonly string[],
) {
  const origin = await startDocumentApp(t, TOKEN)
  const inSource = heldAfter(t, origin, FILES, rows)()
  assert.equal(inSource.length, rows.length, 'the host found every word of the route in its file')
  const inSpec = spec.map((pathTemplate): HeldRoute => ({
    origin,
    method: 'GET',
    pathTemplate,
    provenance: 'declared',
  }))
  const held = [...inSpec, ...inSource]
  const { out, capsules, counters } = await proveAnonymousRead({
    ...{ origin, path: `/api/documents/101/${last}`, held: () => held },
  })
  const judged = capsules.at(-1)
  assert.ok(judged, 'the kernel judged the round')
  const input = hydrateTenancyCanaryInput(judged)
  assert.equal(evaluateAnonymousPrivateRead(input).rejectedBy, judged.verdict.rejectedBy, 'replay')
  const probe = judged.facts.find(f => f.exchangeId === input.probeExchange.exchangeId)
  assert.ok(probe)
  return { out, rejectedBy: judged.verdict.rejectedBy, counters, held, probe }
}

test('CLEAN: a public link a seed file spells never confirms, with or without the real spec', async t => {
  const rows = [`GET ${LINK} db/seed.js:1`]
  for (const spec of [[], ['/api/documents/:id/:key']]) {
    const { out, rejectedBy } = await roundOf(t, TOKEN, rows, spec)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(rejectedBy, ISSUED)
  }
})

test('a missing sign-in check on a route only the source spells is no Tier 1 finding; Tier 2 reads it', async t => {
  const rows = [`GET ${STATEMENT} src/routes.js:1`]
  const { out, rejectedBy, counters, held, probe } = await roundOf(t, 'statement', rows, [])
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(rejectedBy, ISSUED)
  assert.ok(counters.includes('coding_prove.tenancy.declared_probe_route.unattested'))
  assert.deepEqual(declaredProbeRouteOf(probe, held), { kind: 'unattested' })
  assert.equal(declaredRouteReaderOf(held)(probe), STATEMENT)
})

test('TP: the same missing sign-in check confirms in Tier 1 once a parsed spec declares the route', async t => {
  const rows = [`GET ${STATEMENT} src/routes.js:1`]
  const { out, rejectedBy, counters } = await roundOf(t, 'statement', rows, [STATEMENT])
  assert.equal(out.confirmed, true, JSON.stringify(out))
  assert.equal(rejectedBy, null)
  assert.ok(counters.includes('coding_prove.tenancy.declared_probe_route.attested'))
})
