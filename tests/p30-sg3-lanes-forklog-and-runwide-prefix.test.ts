/**
 * P30 smoking gun PR 2 (`<3s`, `$0`), over the real prove host and lane pool:
 *  1. A roster with fewer than two disjoint tenant pairs never partitions into a one-lane cage; `>= 4` tenants do.
 *  2. An explore round whose fork checkout fails logs the redacted root cause once.
 *  3. The advisory `literal id` lint reads shared numeric mount prefixes off the run's fact log, not one round alone.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'

import {
  createTenantLanePool,
  workerLaneBriefLine,
} from '../src/server/engine/coding-swarm/seam-worker-identity.ts'
import type {
  ProveEvidenceBinding,
  ProveForkUniversePort,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  attestedPersonas,
  proveHostTestPorts,
  testProvePersona,
} from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const OTHER_ORIGIN = 'http://127.0.0.1:4200'

const rosterOf = (tenants: number) =>
  Array.from({ length: tenants }, (_, i) => ({ authenticated: true, tenant: `tenant-${i}` }))

describe('createTenantLanePool: no one-lane cage', () => {
  for (const tenants of [0, 1, 2, 3])
    it(`${tenants} tenants: every worker shares the roster, none is lanes_exhausted`, () => {
      const pool = createTenantLanePool(rosterOf(tenants))
      const lanes = [pool.acquire(), pool.acquire(), pool.acquire()]
      for (const lane of lanes) {
        assert.deepEqual(lane, { kind: 'shared_fallback', reason: 'no_tenant_pair' })
        assert.equal(workerLaneBriefLine(lane), null)
      }
    })

  it('4 tenants: two disjoint lanes, then lanes_exhausted', () => {
    const pool = createTenantLanePool(rosterOf(4))
    const lanes = [pool.acquire(), pool.acquire(), pool.acquire()]
    assert.deepEqual(
      lanes.map(l => (l.kind === 'tenant_pair' ? l.tenants : l.reason)),
      [['tenant-0', 'tenant-1'], ['tenant-2', 'tenant-3'], 'lanes_exhausted'],
    )
  })
})

const PERSONAS = attestedPersonas([
  testProvePersona('alice', 'tenant-a'),
  testProvePersona('bob', 'tenant-b'),
])

/** Run two concurrent explore hops over a lab whose every checkout goes through `fork`; the warnings + counters. */
async function exploreOver(
  t: TestContext,
  fork: Extract<ProveForkUniversePort, { kind: 'bound' }>['port']['fork'],
) {
  const warn = t.mock.method(console, 'warn', () => {})
  const counters: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    forkUniverse: { kind: 'bound', port: { fork } },
    runId: 'p30-sg3-fork',
    targetOrigin: ORIGIN,
    personas: PERSONAS,
    onCounter: name => void counters.push(name),
    send: async () => ({ status: 200, headers: {}, body: '{}' }),
  })
  const out = await host.runExploreScript({
    script: `await Promise.all([kovo.http('alice', '/a'), kovo.http('alice', '/b')])`,
  })
  assert.equal(out.ok, true, JSON.stringify(out.error))
  const warnings = warn.mock.calls
    .map(c => String(c.arguments[0]))
    .filter(line => line.includes('explore fork unavailable'))
  return { warnings, counters }
}

describe('explore_unavailable: redacted root cause', () => {
  it('a thrown checkout logs every aggregated cause once, with its secrets masked', async t => {
    const { warnings, counters } = await exploreOver(t, async () => {
      throw new AggregateError(
        [
          new Error('port 41001 already allocated'),
          new Error(
            'connect postgres://app:dsn-pw-1@db:5432/x refused; POSTGRES_PASSWORD=env-pw-2',
          ),
          new Error(`answered "CREATE USER 'app'@'%' IDENTIFIED BY 'sql-pw-3'"`),
        ],
        'S_0 freeze failed',
      )
    })
    assert.equal(warnings.length, 1, 'concurrent first hops share one warning')
    const line = warnings[0]!
    assert.match(line, /checkout failed: S_0 freeze failed \[port 41001 already allocated; /)
    assert.match(line, /@db:5432\/x refused/)
    assert.doesNotMatch(line, /dsn-pw-1|env-pw-2|sql-pw-3/)
    assert.ok(counters.includes('coding_prove.fork.explore_unavailable.checkout_failed'))
  })

  it('a typed refusal logs its reason token', async t => {
    const { warnings, counters } = await exploreOver(t, async () => ({
      kind: 'unavailable',
      reason: 'no_lab_db',
    }))
    assert.deepEqual(warnings, ['[coding-prove] explore fork unavailable: no_lab_db'])
    assert.ok(counters.includes('coding_prove.fork.explore_unavailable.no_lab_db'))
  })
})

/** A run fact log holding earlier exchanges of the run (`[origin, path]`). */
function earlierRun(...sent: readonly (readonly [string, string])[]): ProveEvidenceBinding {
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  sent.forEach(([origin, pathAndQuery], i) => {
    const exchangeId = `earlier-${i}`
    factLog.recordExchange({
      exchangeId,
      method: 'GET',
      origin,
      pathAndQuery,
      status: 200,
      requestHeaders: {},
      rawRequestBody: null,
      responseHeaders: {},
      rawResponseBody: '{}',
      actor: 'alice',
    })
    recordedIds.add(exchangeId)
  })
  return { kind: 'recorded', factLog, recordedIds }
}

/** Reject one single-tree proof round (`/en/123/items/42`) on the real host; its linted segments. */
async function lintedSegments(evidence: ProveEvidenceBinding): Promise<string[]> {
  const host = createCodingProveHost({
    ...proveHostTestPorts(evidence),
    runId: 'p30-sg3-lint',
    targetOrigin: ORIGIN,
    personas: PERSONAS,
    send: async () => ({ status: 200, headers: {}, body: '{}' }),
  })
  const out = await host.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'read',
    script: `
      const canary = kovo.mint('victimCanary')
      const setup = await kovo.http('alice', { method: 'POST', url: '/en/123/items', json: { note: canary } })
      kovo.bind({ victimSetup: setup })
      await kovo.diff({ probe: () => kovo.http('bob', { url: '/en/123/items/42' }) })
    `,
  })
  assert.equal(out.confirmed, false)
  return (out.literalIdLint ?? []).map(l => l.segment)
}

describe('literal id lint: run-wide shared numeric mount prefixes', () => {
  it('with no earlier evidence a single-tree round lints the mount slot', async () => {
    assert.deepEqual(await lintedSegments(earlierRun()), ['123', '42'])
  })

  it('an earlier sibling tree under the mount clears the prefix; the literal object id is still linted', async () => {
    const evidence = earlierRun([ORIGIN, '/en/123/users/me?tab=1'])
    assert.deepEqual(await lintedSegments(evidence), ['42'])
  })

  it('a slot the run saw carry another id stays an object id', async () => {
    const evidence = earlierRun([ORIGIN, '/en/123/users/me'], [ORIGIN, '/en/456/users/me'])
    assert.deepEqual(await lintedSegments(evidence), ['123', '42'])
  })

  it("another origin's routes are no evidence about this one's mounts", async () => {
    const evidence = earlierRun([OTHER_ORIGIN, '/en/123/users/me'])
    assert.deepEqual(await lintedSegments(evidence), ['123', '42'])
  })
})
