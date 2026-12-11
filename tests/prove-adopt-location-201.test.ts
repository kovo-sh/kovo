/**
 * Gate 3 (Seam Edge E4): `kovo.adopt(ex, ptr, { from: 'location' })` reads the created-object `Location` of an
 * empty-body `201 Created` (or a PRG `302` / `303`) through the kernel's `exchangeNamesCreatedLocation` under broker
 * header custody; a JSON body's own `location` key is never shadowed; duplicated / clipped / cross-origin / non-create
 * `Location`s fail closed; and an adopted empty-body `201` id re-anchors on the owner's `GET` of that Location path.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  adoptRecordedValue,
  newProveRoundBindings,
  type ProveAdoptPorts,
} from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type { RuntimeResponseHeaderCustody } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { adoptedVictimBinding } from '../src/server/verify/coding-prove/prove-tenant-choreography.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://app.test'
const TENANTS: Readonly<Record<string, string>> = { org_a: 'tenant-a', org_b: 'tenant-b' }

type Fixture = RecordedProveExchange

const ex = (over: Partial<Fixture> & { exchangeId: string }): Fixture => {
  const path = over.path ?? '/api/resources'
  const persona = over.actorPersona ?? 'org_a'
  return {
    seq: 1,
    origin: ORIGIN,
    method: 'POST',
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: path,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 201,
    responseHeaders: {},
    responseBody: '',
    responseJson: undefined,
    actorPersona: persona,
    actorTenant: TENANTS[persona] ?? null,
    actorRole: 'admin',
    credentialFingerprint: `fp-${persona}`,
    usedHandles: [],
    ...over,
  }
}

const created = (over: Partial<Fixture> = {}): Fixture =>
  ex({
    exchangeId: 'create',
    responseHeaders: { Location: '/api/resources/9f8e7d6c5b4a' },
    headerCustody: { locationCount: 1, headerTruncated: false },
    ...over,
  })

function adopter(source: Fixture) {
  const counters: string[] = []
  const bindings = newProveRoundBindings()
  const ports: ProveAdoptPorts = {
    carriesMintedSecret: () => false,
    onCounter: (name, delta) => counters.push(`${name}+${delta}`),
  }
  const adopt = (pointer: string, options?: unknown): string =>
    adoptRecordedValue(bindings, [source], source.exchangeId, pointer, options, ports)
  return { adopt, counters, bindings }
}

const refused = (fn: () => unknown, pattern: RegExp): void =>
  assert.throws(
    fn,
    (e: unknown) => e instanceof ProveSandboxApiMisuseError && pattern.test(e.message),
  )

describe("kovo.adopt(ex, ptr, { from: 'location' })", () => {
  test('empty-body 201 Created adopts its absolute-path Location and emits the E4 counter', () => {
    const { adopt, counters, bindings } = adopter(created())
    assert.equal(adopt('/location/path/2', { from: 'location' }), '9f8e7d6c5b4a')
    assert.deepEqual(counters, ['prove.adopt.location_201+1'])
    assert.deepEqual(bindings.adopted, [
      { value: '9f8e7d6c5b4a', exchangeId: 'create', pointer: '/location/path/2' },
    ])
  })

  test('a relative Location resolves against the effective request URI, never the bare origin', () => {
    const slash = created({
      path: '/api/resources/',
      responseHeaders: { Location: '9f8e7d6c5b4a' },
    })
    assert.equal(adopter(slash).adopt('/location/path/2', { from: 'location' }), '9f8e7d6c5b4a')
    // RFC 3986: `9f8e7d6c5b4a` against `/api/resources` replaces the last segment (an origin resolve gives `/9f8e...`).
    const bare = created({ responseHeaders: { Location: '9f8e7d6c5b4a' } })
    assert.equal(adopter(bare).adopt('location.path.1', { from: 'location' }), '9f8e7d6c5b4a')
    assert.equal(adopter(bare).adopt('/location/path/0', { from: 'location' }), 'api')
  })

  test('an empty-body 201 without from names the Location spelling in its refusal', () => {
    refused(
      () => adopter(created()).adopt('/id'),
      /names a created Location: .*\{ from: 'location' \}/,
    )
  })

  test("PRG 302 / 303 keep adopting their Location (omitted or from: 'location'), never from 'body'", () => {
    for (const status of [302, 303]) {
      const prg = created({ status, responseHeaders: { location: '/api/resources/p-41?ref=r-9' } })
      const { adopt, counters } = adopter(prg)
      assert.equal(adopt('/location/path/2'), 'p-41')
      assert.equal(adopt('/location/query/ref', { from: 'location' }), 'r-9')
      assert.deepEqual(counters, [], 'the E4 counter is 201-only')
      refused(
        () => adopt('/location/path/2', { from: 'body' }),
        new RegExp(`answered HTTP ${status}, not 2xx`),
      )
    }
  })

  test('a 200 / 201 JSON body keeps its own top-level location key unshadowed', () => {
    for (const status of [200, 201]) {
      const json = created({
        status,
        responseBody: '{"location":{"id":"json_loc_1"}}',
        responseJson: { location: { id: 'json_loc_1' } },
      })
      const { adopt, counters } = adopter(json)
      assert.equal(adopt('/location/id'), 'json_loc_1')
      assert.equal(adopt('location.id', { from: 'body' }), 'json_loc_1')
      assert.deepEqual(counters, [])
    }
    // The same 201 read from its header names the Location target, not the JSON leaf.
    const both = created({ responseJson: { location: { id: 'json_loc_1' } } })
    assert.equal(adopter(both).adopt('/location/path/2', { from: 'location' }), '9f8e7d6c5b4a')
  })

  test('duplicated, clipped, cross-origin, login-sink and non-create Locations all fail closed', () => {
    const cases: ReadonlyArray<readonly [string, Partial<Fixture>]> = [
      ['locationCount > 1', { headerCustody: { locationCount: 2, headerTruncated: false } }],
      ['headerTruncated', { headerCustody: { locationCount: 1, headerTruncated: true } }],
      [
        'value at the header ceiling',
        { responseHeaders: { Location: `/api/resources/${'a'.repeat(2048)}` } },
      ],
      [
        'two header casings',
        { responseHeaders: { Location: '/api/resources/a', location: '/api/resources/b' } },
      ],
      ['folded list', { responseHeaders: { Location: '/api/resources/a, /api/resources/b' } }],
      [
        'cross-origin',
        { responseHeaders: { Location: 'http://elsewhere.test/api/resources/9f8e7d6c5b4a' } },
      ],
      ['login sink', { responseHeaders: { Location: '/login?next=/api/resources' } }],
      ['403 with Location', { status: 403 }],
      ['301 with Location', { status: 301 }],
      ['no Location', { responseHeaders: {} }],
    ]
    for (const [label, over] of cases) {
      const { adopt, counters } = adopter(created(over))
      refused(
        () => adopt('/location/path/2', { from: 'location' }),
        /names no adoptable created Location/,
      )
      assert.deepEqual(counters, [], label)
    }
    refused(
      () => adopter(created({ status: 403 })).adopt('/location/path/2'),
      /answered HTTP 403, not 2xx/,
    )
  })

  test('malformed options fail closed as sandbox misuse', () => {
    const { adopt } = adopter(created())
    for (const bad of [{ from: 'header' }, { from: 'location', extra: 1 }, 'location', null])
      refused(
        () => adopt('/location/path/2', bad),
        /options must be \{ from\?: 'body' \| 'location' \}/,
      )
  })
})

describe('empty-body 201 + Location re-anchors on the owner GET readback', () => {
  const create = created()
  const probe = ex({
    exchangeId: 'probe',
    actorPersona: 'org_b',
    seq: 4,
    method: 'GET',
    path: '/api/resources/9f8e7d6c5b4a',
    roleTag: 'probe',
  })
  const read = (over: Partial<Fixture> & { exchangeId: string }): Fixture =>
    ex({
      seq: 2,
      method: 'GET',
      status: 200,
      path: '/api/resources/9f8e7d6c5b4a',
      responseBody: '{"id":"9f8e7d6c5b4a","name":"x"}',
      ...over,
    })
  const adopted = [{ value: '9f8e7d6c5b4a', exchangeId: 'create' }]

  test("the owner's untagged GET of the Location path echoing the id becomes the baseline anchor", () => {
    const bound = adoptedVictimBinding([create, read({ exchangeId: 'readback' }), probe], adopted)
    assert.equal(bound?.canary, '9f8e7d6c5b4a')
    assert.equal(bound?.anchor.exchangeId, 'readback')
    assert.equal(bound?.ownerTenant, 'tenant-a')
  })

  test('other paths, other credentials, non-echoing or post-probe reads never re-anchor', () => {
    const decoys = [
      read({ exchangeId: 'list', path: '/api/resources' }),
      read({ exchangeId: 'foreign', actorPersona: 'org_b' }),
      read({ exchangeId: 'silent', responseBody: '{}' }),
      read({ exchangeId: 'late', seq: 5 }),
      read({ exchangeId: 'failed', status: 404 }),
    ]
    for (const decoy of decoys) {
      const bound = adoptedVictimBinding([create, decoy, probe], adopted)
      assert.equal(bound?.anchor.exchangeId, 'create', decoy.exchangeId)
    }
    // A clipped Location names nothing to read back: the write source stays the anchor.
    const clipped = created({ headerCustody: { locationCount: 1, headerTruncated: true } })
    const bound = adoptedVictimBinding([clipped, read({ exchangeId: 'readback' }), probe], adopted)
    assert.equal(bound?.anchor.exchangeId, 'create')
  })
})

describe('send-port header custody reaches the recorded exchange (post-merge review pmr-04b261406639)', () => {
  // The send port is the broker's projection: a repeated `Location` reaches the host as ONE parsed value, so only the
  // reader-attested `headerCustody` line count can show the duplicate.
  async function adoptThroughHost(headerCustody: RuntimeResponseHeaderCustody | undefined) {
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: `adopt-location-custody-${headerCustody?.locationCount ?? 'unattested'}`,
      targetOrigin: ORIGIN,
      personas: attestedPersonas([
        { id: 'org_a', tenant: 'tenant-a', role: 'owner', authenticated: true },
      ]),
      send: async () => ({
        status: 201,
        headers: { location: '/api/resources/9f8e7d6c5b4a' },
        body: '',
        ...(headerCustody ? { headerCustody } : {}),
      }),
    })
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: `const r = await kovo.post('org_a', '/api/resources', { json: {} });
        console.log('adopted=' + kovo.adopt(r, '/location/path/2', { from: 'location' }))`,
    })
    return `${out.hint ?? ''}\n${JSON.stringify(out.console ?? {})}`
  }

  test('a single attested Location line adopts; a duplicated, clipped or unattested one fails closed', async () => {
    assert.match(
      await adoptThroughHost({ locationCount: 1, headerTruncated: false }),
      /adopted=9f8e7d6c5b4a/,
    )
    for (const custody of [
      { locationCount: 2, headerTruncated: false },
      { locationCount: 1, headerTruncated: true },
      undefined,
    ]) {
      const text = await adoptThroughHost(custody)
      assert.doesNotMatch(text, /adopted=/, JSON.stringify(custody))
      assert.match(text, /names no adoptable created Location/, JSON.stringify(custody))
    }
  })
})
