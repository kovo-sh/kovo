/**
 * Tenant-exclusive planted-seed explore radar: a grant-attested `seedMarkers` canary (DbPlant) is a `grant_seed`
 * owned canary. A cross-tenant actor whose response body carries it gets a `foreignCanaryHits` entry whose snippet
 * masks the plaintext as `[planted_marker:<owner>]` (and the round bumps the `grant_seed` hit counter); the owner and
 * a same-tenant colleague reading the same row are never foreign, and the owner's readback preview stays verbatim.
 *
 * Defensive QA verification only: a benign in-memory fake transport (no network, no real credentials).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  foreignCanaryHitsOf,
  GRANT_SEED_FOREIGN_HIT_COUNTER,
  ownedPlantedCanariesOf,
} from '../src/server/verify/coding-prove/prove-explore-foreign-canary.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const SEED = 'kovo_seed_benign_marker_4b8e1f0a'
const MASK = '[planted_marker:alice]'
const DEEP_OFFSET = 1946

const persona = (id: string, tenant: string, seedMarkers?: string[]): CodingProvePersonaInfo => ({
  id,
  tenant,
  role: 'member',
  authenticated: true,
  routingHeaders: {},
  ...(seedMarkers ? { seedMarkers } : {}),
})

/** alice planted SEED in tenant t-a; carol is her same-tenant colleague; bob sits in tenant t-b. */
const PERSONAS = [persona('alice', 't-a', [SEED]), persona('carol', 't-a'), persona('bob', 't-b')]

/** `/shallow`: the seed inside the 1024 B preview; `/deep`: the seed at byte 1946 of a 3200 B body. */
function bodyOf(path: string): string {
  if (path.startsWith('/api/rows/shallow')) return JSON.stringify({ rows: [{ note: SEED }] })
  const head = `{"rows":[{"pad":"${'a'.repeat(DEEP_OFFSET - 17)}`
  return `${head}${SEED}`.padEnd(3196, 'b') + '"}]}'
}

async function runRound(script: string) {
  const counters = new Map<string, number>()
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'explore-planted-canary-radar',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas(PERSONAS),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
    send: async (_persona, req) => ({
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: bodyOf(new URL(req.url, 'http://127.0.0.1:9').pathname),
    }),
  })
  const out = await host.runExploreScript({ script })
  assert.equal(out.ok, true, JSON.stringify(out.error))
  return { out, counters }
}

describe('explore planted-canary radar (grant_seed, tenant-exclusive)', () => {
  test('a cross-tenant read of a planted marker is a masked foreign hit and bumps the counter', async () => {
    const { out, counters } = await runRound(
      [
        "await kovo.user('bob').fetch('/api/rows/deep')",
        "await kovo.user('bob').fetch('/api/rows/shallow')",
      ].join('\n'),
    )
    const [deep, shallow] = out.exchanges
    assert.deepEqual(
      deep!.foreignCanaryHits.map(h => [h.source, h.persona, h.offset]),
      [['grant_seed', 'alice', DEEP_OFFSET]],
    )
    assert.ok(!deep!.preview.includes(SEED), 'the deep hit sits past the clipped preview')
    for (const ex of [deep!, shallow!]) {
      const [hit] = ex.foreignCanaryHits
      assert.ok(hit!.snippet.includes(MASK) && !hit!.snippet.includes(SEED), hit!.snippet)
      assert.match(ex.bodyDigest, /^sha256:[0-9a-f]{64}$/)
    }
    assert.equal(counters.get(GRANT_SEED_FOREIGN_HIT_COUNTER), 2)
  })

  test('the owner and a same-tenant colleague are never foreign; the owner preview stays unmasked', async () => {
    const { out, counters } = await runRound(
      [
        "await kovo.user('alice').fetch('/api/rows/shallow')",
        "await kovo.user('carol').fetch('/api/rows/shallow')",
        "await kovo.user('carol').fetch('/api/rows/deep')",
      ].join('\n'),
    )
    for (const ex of out.exchanges) assert.deepEqual(ex.foreignCanaryHits, [], ex.persona)
    const owner = out.exchanges[0]!
    assert.ok(
      owner.preview.includes(SEED) && !owner.preview.includes('[planted_marker'),
      owner.preview,
    )
    assert.equal(counters.get(GRANT_SEED_FOREIGN_HIT_COUNTER), undefined)
  })

  test('a seed two tenants hold has no single owner; an unrecorded actor tenant fails closed', () => {
    const shared = ownedPlantedCanariesOf([
      persona('alice', 't-a', [SEED]),
      persona('bob', 't-b', [SEED]),
    ])
    assert.deepEqual(shared, [])
    const owned = ownedPlantedCanariesOf(PERSONAS)
    assert.deepEqual(owned, [
      {
        source: 'grant_seed',
        scope: { kind: 'named_tenant', tenant: 't-a' },
        ownerPersonaIds: ['alice'],
        plaintext: SEED,
        outrankedBy: new Set(),
        subordinates: new Map(),
      },
    ])
    const ex = {
      actorPersona: 'bob',
      pathAndQuery: '/api/rows/shallow',
      responseBody: bodyOf('/api/rows/shallow'),
      requestBody: undefined,
    }
    assert.deepEqual(foreignCanaryHitsOf(ex, ex.responseBody, owned), [])
    assert.equal(
      foreignCanaryHitsOf({ ...ex, actorTenant: 't-b' }, ex.responseBody, owned).length,
      1,
    )
    assert.deepEqual(
      foreignCanaryHitsOf({ ...ex, actorTenant: ' T-A ' }, ex.responseBody, owned),
      [],
    )
  })
})
