import assert from 'node:assert/strict'
import test from 'node:test'
import { isSafeMethod, isStateChangingMethod } from '../src/server/core/http/method-semantics.ts'
import type { KernelInputSnapshotRow } from '../src/server/store.ts'
import { DEFAULT_PROVE_DIALECTS_CATALOG } from '../src/server/verify/coding-prove/prove-dialects-catalog.ts'
import {
  CANONICAL_PROVE_ORACLES,
  describeOracles,
  resolveOracleRoute,
  tenancyRouteForMethod,
} from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import {
  hydrateIntraTenantRbacInput,
  type KernelInputSnapshotV1,
  type KisStoreLike,
  recordKernelCall,
  replayKernelRecord,
  saveKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { liveKisSink } from '../src/server/verify/replay/live-kis-sink.ts'

// ---- method semantics -----------------------------------------------------------------------------------------

test('method-semantics: RFC 9110 truth table, case-insensitive, unknown methods fail closed', () => {
  const table: ReadonlyArray<readonly [unknown, boolean]> = [
    ['GET', true],
    ['head', true],
    [' Options ', true],
    ['TRACE', true],
    ['QUERY', true],
    ['PUT', false],
    ['delete', false],
    ['POST', false],
    ['PATCH', false],
    ['ALL', false],
    ['', false],
    [undefined, false],
    [42, false],
  ]
  for (const [method, safe] of table) {
    assert.equal(isSafeMethod(method), safe, `safe(${String(method)})`)
    assert.equal(isStateChangingMethod(method), !safe, `stateChanging(${String(method)})`)
  }
})

// ---- unified oracle manifest ----------------------------------------------------------------------------------

test('describeOracles: one manifest row per canonical route, every alias and catalog dialect joined exactly once', () => {
  const manifest = describeOracles()
  assert.deepEqual(
    manifest.map(d => d.canonical),
    [...CANONICAL_PROVE_ORACLES],
  )
  assert.ok(Object.isFrozen(manifest))
  for (const d of manifest) {
    assert.equal(resolveOracleRoute(d.canonical), d)
    for (const alias of d.aliases)
      assert.equal(resolveOracleRoute(` ${alias.toUpperCase()} `), d, alias)
    for (const dialect of d.dialects)
      assert.equal(resolveOracleRoute(dialect.oracle), d, dialect.id)
  }
  const joined = manifest.flatMap(d => d.dialects.map(x => x.id)).sort()
  const catalog = DEFAULT_PROVE_DIALECTS_CATALOG.dialects.map(x => x.id).sort()
  assert.deepEqual(joined, catalog, 'every catalog dialect lands on exactly one routable oracle')
  assert.equal(resolveOracleRoute('not_an_oracle'), null)
})

test('tenancyRouteForMethod: method safety picks the read vs write tenancy route', () => {
  assert.equal(tenancyRouteForMethod('GET').canonical, 'cross_tenant_read')
  assert.equal(tenancyRouteForMethod('options').canonical, 'cross_tenant_read')
  assert.equal(tenancyRouteForMethod('POST').canonical, 'cross_tenant_write')
  assert.equal(tenancyRouteForMethod('DELETE').canonical, 'cross_tenant_write')
  assert.equal(tenancyRouteForMethod('EVENT').canonical, 'cross_tenant_write')
})

// ---- KernelCallRecorder ---------------------------------------------------------------------------------------

test('KernelCallRecorder: nested Map / Set / bytes round-trip through JSON; tag-shaped plain objects are escaped', () => {
  const value = {
    ledger: new Map<string, unknown>([
      [
        'a',
        {
          tags: new Set(['x', 'y']),
          inner: new Map([[1, new Set([new Map([['deep', [1, 2]]])])]]),
        },
      ],
      ['b', null],
    ]),
    bytes: Uint8Array.from([0, 65, 200, 255]),
    lookalike: { $kis: 'map', entries: 'not-a-record' },
    list: [new Set<number>(), 'plain'],
  }
  const persisted = JSON.parse(JSON.stringify(recordKernelCall(value)))
  assert.deepEqual(replayKernelRecord(persisted), value)
  assert.throws(() => replayKernelRecord({ $kis: 'map', entries: [[1]] }), TypeError)
  assert.throws(() => replayKernelRecord({ $kis: 'unknown' }), TypeError)
  const cyclic: Record<string, unknown> = {}
  cyclic.self = cyclic
  assert.throws(() => recordKernelCall(cyclic), TypeError)
})

const LEGACY_RBAC_SNAPSHOT: KernelInputSnapshotV1 = {
  schemaVersion: 1,
  oracle: 'access_control',
  opId: 'POST /api/items',
  outcome: 'rejected',
  reasonCode: 'missing_privileged_control',
  failedStage: null,
  facts: [
    {
      exchangeId: 'ex_probe',
      seq: 2,
      origin: 'http://127.0.0.1:1',
      method: 'POST',
      path: '/api/items',
      requestBody: { name: 'n' },
      status: 201,
      responseBody: '{"id":"i1"}',
      actorPersona: 'member',
      actorTenant: 'org_a',
      actorRole: 'member',
    },
    {
      exchangeId: 'ex_anon',
      seq: 3,
      origin: 'http://127.0.0.1:1',
      method: 'POST',
      path: '/api/items',
      status: 401,
      actorPersona: null,
      actorTenant: null,
    },
  ],
  personas: [{ handle: 'member', tenantRef: 'org_a', role: 'member' }],
  claims: {
    probe: 'ex_probe',
    anonControls: ['ex_anon'],
    controls: [],
    transcript: null,
    targetTenant: 'org_a',
  },
  canaries: [],
  policyPremise: null,
  verdict: {
    confirmed: false,
    reasonCode: 'missing_privileged_control',
    rejectedBy: 'missing_privileged_control',
    reason: 'no privileged control',
  },
}

test('KernelCallRecorder: legacy (uncodec-stamped) snapshot rows parse and hydrate unchanged', () => {
  const parsed = parseKernelInputSnapshot(JSON.stringify(LEGACY_RBAC_SNAPSHOT))
  // An unstamped (pre-W1) capsule decodes each identity-less fact as the version-gated `legacy_pre_w1` marker.
  assert.deepEqual(parsed, {
    ...LEGACY_RBAC_SNAPSHOT,
    facts: LEGACY_RBAC_SNAPSHOT.facts.map(f => ({ ...f, armIdentity: { kind: 'legacy_pre_w1' } })),
  })
  const input = hydrateIntraTenantRbacInput(parsed!)
  assert.equal(input.probeExchange.exchangeId, 'ex_probe')
  assert.deepEqual(
    input.anonExchanges?.map(e => e.exchangeId),
    ['ex_anon'],
  )
  assert.equal(
    input.transcript,
    undefined,
    'null transcript claim stays absent (fail-closed signal)',
  )
  assert.equal(input.targetTenant, 'org_a')
  assert.equal(
    parseKernelInputSnapshot(JSON.stringify({ ...LEGACY_RBAC_SNAPSHOT, codec: 'kis-tagged/v999' })),
    null,
  )
})

function memoryStore(): KisStoreLike & {
  rows: KernelInputSnapshotRow[]
  events: Array<{ kind: string; detail?: Record<string, unknown> }>
  event(runId: string, kind: string, message: string, detail?: Record<string, unknown>): void
} {
  const rows: KernelInputSnapshotRow[] = []
  const events: Array<{ kind: string; detail?: Record<string, unknown> }> = []
  return {
    rows,
    events,
    insertKernelInputSnapshot(r) {
      const row = {
        ...r,
        id: `kis_${rows.length + 1}`,
        attemptIndex: rows.length,
        createdAt: '2026-12-08T00:00:00.000Z',
      }
      rows.push(row)
      return row
    },
    event(_runId, kind, _message, detail) {
      events.push({ kind, ...(detail ? { detail } : {}) })
    },
  }
}

test('KernelCallRecorder: persisted capsules keep Map / Set request values, sanitized, and count the generic write', () => {
  const store = memoryStore()
  const credential = 'kis-recorder-secret-value-9f3c'
  const snapshot: KernelInputSnapshotV1 = {
    ...LEGACY_RBAC_SNAPSHOT,
    facts: [
      {
        ...LEGACY_RBAC_SNAPSHOT.facts[0]!,
        requestBody: new Map<string, unknown>([
          ['password', credential],
          ['labels', new Set(['l1', 'l2'])],
        ]),
      },
      LEGACY_RBAC_SNAPSHOT.facts[1]!,
    ],
  }
  const saved = saveKernelInputSnapshot(store, snapshot, { runId: 'run_c' })
  assert.equal(saved.saved, true)
  const json = store.rows[0]!.snapshotJson
  assert.ok(
    !json.includes(credential),
    'credential inside a Map is fingerprinted before persistence',
  )
  const parsed = parseKernelInputSnapshot(json)!
  assert.equal('codec' in parsed, false, 'codec stamp is a persistence detail')
  const body = parsed.facts[0]!.requestBody as Map<string, unknown>
  assert.ok(body instanceof Map)
  assert.match(String(body.get('password')), /^kis-fp:/)
  assert.deepEqual(body.get('labels'), new Set(['l1', 'l2']))
  assert.deepEqual(parsed.facts[1], {
    ...LEGACY_RBAC_SNAPSHOT.facts[1],
    armIdentity: { kind: 'legacy_pre_w1' },
  })

  const sink = liveKisSink(store, 'run_c')!
  sink.onResult?.({ saved: true, oracle: 'access_control', snapshotId: 'kis_1' })
  assert.deepEqual(store.events, [
    { kind: 'v11.kis.telemetry_counter', detail: { counter: 'kis.generic_record.written' } },
  ])
})
