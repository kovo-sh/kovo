/**
 * @kernel
 * K1b: an anonymous read of a private object rides a path whose static words look like issued capabilities. The host
 * seals the words the app's own spec declares; the kernel then passes them and still refuses a token in a parameter. A route
 * a worker read in the source (`source_attested`) seals nothing (C60-SOURCE-ATTESTED-TIER1: a).
 *
 * The end-to-end rounds run on real seams: a loopback app <- `CodingProveHost` <- the spec's routes and the real source
 * route sink and surface ledger, then the capsule's JSON replay. Kernel pins: `tests/parity/corpus/k1b-*.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { evaluateAnonymousPrivateRead } from '../src/server/kernel/oracles/missing-authentication-unauth-read.ts'
import { unissuedCapabilityGap } from '../src/server/kernel/oracles/missing-authentication-unauth-tokens.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import type {
  DeclaredProbeRoute,
  TenancyCanaryExchange,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  declaredProbeRouteOf,
  type HeldRoute,
} from '../src/server/verify/policy-corroboration/declared-route-words.ts'
import {
  captureTenancyCanarySnapshot,
  hydrateTenancyCanaryInput,
  kisFactOf,
  readKernelInputSnapshot,
  sanitizeKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { heldAfter, proveAnonymousRead, startDocumentApp } from './helpers/declared-route-round.ts'

const ORIGIN = 'http://127.0.0.1:4730'
/** A letters-only capability: only a declared route tells it from a static word. */
const TOKEN = 'alphabeticcapabilitytoken'
const ISSUED = 'unauth_capability_provenance_unproven'
const UNDECLARED = 'unauth_path_segment_undeclared'
const UNATTESTED: DeclaredProbeRoute = { kind: 'unattested' }

const ex = (
  exchangeId: string,
  who: string | null,
  method: string,
  path: string,
  body: unknown,
): TenancyCanaryExchange => ({
  ...{ exchangeId, origin: ORIGIN, method, path, status: 200 },
  requestHeaders: who === null ? {} : { authorization: `Bearer ${who}-credential` },
  responseHeaders: { 'content-type': 'application/json' },
  ...{ responseBody: JSON.stringify(body), responseJson: body },
  ...{ actorPersona: who, actorTenant: who === null ? null : 'tenant-a' },
})
const route = (
  pathTemplate: string,
  provenance: HeldRoute['provenance'] = 'declared',
  method = 'GET',
): HeldRoute => ({ origin: ORIGIN, method, pathTemplate, provenance })
const sealedFor = (path: string, routes: readonly HeldRoute[]): DeclaredProbeRoute =>
  declaredProbeRouteOf(kisFactOf(ex('prb', null, 'GET', path, {})), routes)

/** The gap of an anonymous `path` probe for object `42`, whose create response also served `shown`. */
function gapOf(path: string, declared: DeclaredProbeRoute, shown: readonly string[] = []) {
  const probe = ex('prb', null, 'GET', path, {})
  const probeFact = buildOracleFactGraph([probe]).exchangesById.get(oracleFactId(probe))
  assert.ok(probeFact)
  const setup = ex('setup', 'owner', 'POST', '/api/items', { id: '42', shown })
  return unissuedCapabilityGap(probeFact, { text: '' }, [setup], '42', 'tenant-a', declared)
}

describe('unissuedCapabilityGap honours the sealed declared route (@kernel)', () => {
  test('TP: static words pass the issuance check and the check after the id', () => {
    const summary = '/api/export/summary?id=42'
    assert.equal(gapOf(summary, sealedFor(summary, [route('/api/export/summary')])), null)

    const before = '/api/workspaces/42'
    const spelled = sealedFor(before, [route('/api/workspaces/:id')])
    assert.equal(gapOf(before, UNATTESTED, ['workspaces']), ISSUED)
    assert.equal(gapOf(before, spelled, ['workspaces']), null)

    const after = '/api/items/42/export/summary'
    assert.equal(gapOf(after, UNATTESTED), UNDECLARED)
    const spec = [route('/api/items/:id/export/summary')]
    assert.equal(gapOf(after, sealedFor(after, spec)), null)
  })

  test('CLEAN: a token in a parameter rejects, served or not', () => {
    const share = `/share/${TOKEN}?id=42`
    assert.equal(gapOf(share, sealedFor(share, [route('/share/:token')]), [TOKEN]), ISSUED)
    const trailing = `/api/items/42/${TOKEN}`
    const sealed = sealedFor(trailing, [route('/api/items/:id/:key')])
    assert.deepEqual(sealed, { kind: 'attested', segments: ['api', 'items', null, null] })
    assert.equal(gapOf(trailing, sealed), UNDECLARED)
    assert.equal(gapOf(trailing, sealed, [TOKEN]), ISSUED)
  })

  test('CLEAN: a word clears its own position only, and never a query value or a listing', () => {
    const swapped: DeclaredProbeRoute = { kind: 'attested', segments: [TOKEN, null] }
    assert.equal(gapOf(`/share/${TOKEN}?id=42`, swapped, [TOKEN]), ISSUED)
    const longer: DeclaredProbeRoute = { kind: 'attested', segments: ['share', TOKEN, 'x'] }
    assert.equal(gapOf(`/share/${TOKEN}?id=42`, longer, [TOKEN]), ISSUED)
    const words: DeclaredProbeRoute = { kind: 'attested', segments: ['share', TOKEN] }
    assert.equal(gapOf(`/share/${TOKEN}?id=42&key=${TOKEN}`, words, [TOKEN]), ISSUED)
    const listing = '/api/explore/feed'
    assert.equal(gapOf(listing, sealedFor(listing, [route(listing)])), ISSUED)
  })
})

describe('the host seals only words the app wrote', () => {
  const path = `/share/${TOKEN}`

  const attested = (...segments: (string | null)[]) => ({ kind: 'attested', segments })

  test('a spec attests; a source, recorded or placeholder path, another method or origin does not', () => {
    assert.deepEqual(sealedFor(path, [route(path)]), attested('share', TOKEN))
    for (const held of [
      route(path, 'source_attested'),
      route('/share/:token', 'source_attested'),
      route(path, 'captured'),
      route(path, 'placeholder'),
      route(path, 'declared', 'POST'),
      { ...route(path), origin: 'http://127.0.0.1:4731' },
    ])
      assert.deepEqual(sealedFor(path, [held]), UNATTESTED)
  })

  test('CLEAN: a token a worker registered as a source route still rejects, short or long', () => {
    for (const last of ['xkqvb', TOKEN]) {
      const sent = `/api/items/42/${last}`
      const held = [route(`/api/items/:id/${last}`, 'source_attested')]
      assert.equal(gapOf(sent, sealedFor(sent, held)), UNDECLARED)
    }
    const served = `/api/items/42/${TOKEN}`
    const claimed = sealedFor(served, [route(`/api/items/:id/${TOKEN}`, 'source_attested')])
    assert.equal(gapOf(served, claimed, [TOKEN]), ISSUED)
  })

  test('a word another declared route takes as a parameter is not attested', () => {
    const routes = [route(path), route('/share/:token')]
    assert.deepEqual(sealedFor(path, routes), attested('share', null))
  })

  test('a source route neither adds a word to a spec nor takes one away', () => {
    const parameter = [route('/share/:token'), route(path, 'source_attested')]
    assert.deepEqual(sealedFor(path, parameter), attested('share', null))
    const word = [route(path), route('/share/:token', 'source_attested')]
    assert.deepEqual(sealedFor(path, word), attested('share', TOKEN))
  })
})

describe('the capsule replays the sealed route', () => {
  const pinned = (id: string) =>
    corpusTenancyInput(
      JSON.parse(
        readFileSync(join(import.meta.dirname, 'parity/corpus', `${id}.json`), 'utf8'),
      ) as PinnedCorpusCase,
    )
  const tp = pinned('k1b-unauth-declared-route-words-tp')
  const stored = (input = tp): KernelInputSnapshotV1 =>
    captureTenancyCanarySnapshot(input, evaluateAnonymousPrivateRead(input))

  test('TP: it confirms live and replayed, and only because of the sealed route', () => {
    const read = readKernelInputSnapshot(JSON.stringify(stored()), KIS_INLINE_ONLY)
    assert.ok(read.ok)
    const replayed = hydrateTenancyCanaryInput(read.snapshot)
    assert.deepEqual(replayed.declaredProbeRoute, tp.declaredProbeRoute)
    assert.equal(evaluateAnonymousPrivateRead(replayed).confirmed, true)

    const legacy = stored({ ...tp, declaredProbeRoute: UNATTESTED })
    assert.equal(Object.hasOwn(legacy.claims, 'declaredProbeRoute'), false)
    const unsealed = hydrateTenancyCanaryInput(legacy)
    assert.deepEqual(unsealed.declaredProbeRoute, UNATTESTED)
    assert.equal(evaluateAnonymousPrivateRead(unsealed).rejectedBy, ISSUED)
  })

  test('CLEAN: both token twins reject on their own code', () => {
    const codeOf = (id: string) => evaluateAnonymousPrivateRead(pinned(id)).rejectedBy
    assert.equal(codeOf('k1b-unauth-share-token-in-parameter-fp'), ISSUED)
    assert.equal(codeOf('k1b-unauth-unserved-trailing-token-fp'), UNDECLARED)
  })

  test('a token spelled like a declared word stays bound to its issuance once sanitized', () => {
    const { victimSetupExchange: setup } = tp
    assert.ok(setup)
    const issued = { ...(setup.responseJson as object), access_token: 'documents' }
    const reply = { responseJson: issued, responseBody: JSON.stringify(issued) }
    const word = { ...tp, victimSetupExchange: { ...setup, ...reply } }
    const twin = pinned('r305-k1b-declared-literal-reused-in-param-slot-fp')
    // Under this field name only the token's match with the path refuses the round: a split one would confirm.
    const named = { ...twin, victimSetupExchange: { ...twin.victimSetupExchange!, ...reply } }
    for (const [name, input, rejectedBy] of [
      ['TP: only the declared position holds it', word, null],
      ['CLEAN: a parameter holds it too', twin, ISSUED],
      ['CLEAN: the same under another field name', named, ISSUED],
    ] as const) {
      assert.equal(evaluateAnonymousPrivateRead(input).rejectedBy, rejectedBy, name)
      const sanitized = sanitizeKernelInputSnapshot(stored(input))
      const replayed = evaluateAnonymousPrivateRead(hydrateTenancyCanaryInput(sanitized))
      assert.equal(replayed.rejectedBy, rejectedBy, name)
    }
  })

  test('a malformed route refuses the capsule', () => {
    const s = stored()
    for (const bad of ['share', [], [1], ['share'], [null], [true, 'share'], null]) {
      const claims = { ...s.claims, declaredProbeRoute: bad }
      const read = readKernelInputSnapshot(JSON.stringify({ ...s, claims }), KIS_INLINE_ONLY)
      assert.deepEqual(read, { ok: false, reason: 'invalid_capsule' }, JSON.stringify(bad))
    }
  })
})

const ROUTES_FILE = 'src/routes.js'
const ROUTES_SOURCE = `app.post('/api/items', create)
app.get('/api/documents/:id/statement', statement)
app.get('/api/documents/:id/:key', byKey)
`

describe('CodingProveHost seals the route the spec declares, never one a worker read in the source', () => {
  const STATEMENT = '/api/documents/:id/statement'
  for (const { name, last, spec, rows, sealed, rejectedBy } of [
    {
      name: 'TP: a declared read with no sign-in check confirms',
      ...{ last: 'statement', spec: [STATEMENT], rows: [] },
      ...{ sealed: 'attested', rejectedBy: null },
    },
    {
      name: 'the same read confirms no Tier 1 finding on the source route alone',
      ...{ last: 'statement', spec: [], rows: [`GET ${STATEMENT} ${ROUTES_FILE}:2`] },
      ...{ sealed: 'unattested', rejectedBy: ISSUED },
    },
    {
      name: 'CLEAN: a capability link on the declared parameter rejects',
      ...{ last: TOKEN, spec: ['/api/documents/:id/:key'], rows: [] },
      ...{ sealed: 'attested', rejectedBy: ISSUED },
    },
    {
      name: 'CLEAN: a link a worker registered as a route its file never spells rejects',
      ...{ last: TOKEN, spec: [], rows: [`GET /api/documents/:id/${TOKEN} ${ROUTES_FILE}:3`] },
      ...{ sealed: 'unattested', rejectedBy: ISSUED },
    },
  ])
    test(name, async t => {
      const origin = await startDocumentApp(t, TOKEN)
      const inSource = heldAfter(t, origin, { [ROUTES_FILE]: ROUTES_SOURCE }, rows)
      const inSpec = spec.map(pathTemplate => ({ ...route(pathTemplate), origin }))
      const { out, capsules, counters } = await proveAnonymousRead({
        ...{ origin, path: `/api/documents/101/${last}` },
        held: () => [...inSpec, ...inSource()],
      })
      assert.equal(out.confirmed, rejectedBy === null, JSON.stringify(out))
      const judged = capsules.at(-1)
      assert.ok(judged, 'the kernel judged the round')
      assert.equal(judged.verdict.rejectedBy, rejectedBy)
      assert.ok(counters.includes(`coding_prove.tenancy.declared_probe_route.${sealed}`))
      const replayed = evaluateAnonymousPrivateRead(hydrateTenancyCanaryInput(judged))
      assert.equal(replayed.rejectedBy, rejectedBy)
    })
})
