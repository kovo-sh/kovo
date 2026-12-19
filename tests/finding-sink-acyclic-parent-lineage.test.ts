/**
 * c82 lineage invariant at the ONE confirmed-finding seam (`FindingSink.confirm`): `parent_finding_ids` is acyclic,
 * distinct, and never names the finding itself.
 *   1. a confirm sharing its parent's canonical fingerprint merges onto that parent row and never writes the row's own
 *      id into its lineage (the live c82 re-run bug), while keeping any distinct upstream parent;
 *   2. a pre-minted re-persist citing its own id, and a merge that would close a parent loop, record no self/cycle edge;
 *   3. distinct parent + kernel-confirmed composite child keep acyclic deduplicated lineage, and the composite grades
 *      through `gradeComposite` host facts only: a host-proven cross-tenant crossing is Critical (S:C), a same-tenant
 *      chain with the SAME lineage is not (lineage never raises severity).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { eq } from 'drizzle-orm'
import * as tables from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import type { CompositeGradeInput } from '../src/server/verify/composite-grade.ts'
import type { ConfirmedOutcome } from '../src/server/verify/finding-sink.ts'
import { createRecordingFindingSink } from './helpers/finding-sink-fake.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4483'

async function harness(t: TestContext) {
  const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-c82-self-id-'))
  const storage = new Store(dataDir)
  t.after(() => {
    storage.close()
    rmSync(dataDir, { recursive: true, force: true })
    labEnv[Symbol.dispose]()
  })
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'c82', 'test')
  const sink = createRecordingFindingSink({ storage, run, assignment }).sink
  const rowOf = (id: string) =>
    storage.db.select().from(tables.findings).where(eq(tables.findings.id, id)).get()!
  return { storage, run, sink, rowOf }
}

function outcome(
  path: string,
  opts: {
    readonly cwe?: string
    readonly method?: string
    readonly parents?: readonly string[]
    readonly findingId?: string
    readonly composite?: CompositeGradeInput
  } = {},
): ConfirmedOutcome {
  const method = opts.method ?? 'GET'
  const cwe = opts.cwe ?? 'CWE-639'
  const receipt = {
    receipt: {
      vulnClass: 'bola',
      target: { origin: ORIGIN, method, pathAndQuery: path },
      exchangeIds: ['ex_1'],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: '200',
    },
    verification: {
      confirmed: true,
      vulnClass: 'bola',
      rule: 'tenancy_canary',
      reason: 'confirmed',
      observed: '200',
      expected: '404',
    },
  } as unknown as ConfirmedOutcome['receipt']
  const base = {
    origin: ORIGIN,
    method,
    path,
    vulnClass: 'bola',
    sourceOrigins: [ORIGIN],
    receipt,
    artifact: { title: `kernel · ${method} ${path}`, payload: { path } },
    replaySpec: {
      version: 1,
      kind: 'http_chain',
      origin: ORIGIN,
      title: 'replay',
      category: 'broken-access-control',
      cwe,
      severity: 'high',
      severityRationale: 'r',
      impact: 'r',
      remediation: 'r',
      recheckInstructions: 'r',
      assertionsJq: '.status == 200',
      spaCatchallControl: false,
      steps: [
        {
          id: 'probe-1',
          role: 'probe',
          description: 'terminal',
          request: { origin: ORIGIN, method, pathAndQuery: path, followRedirects: false },
        },
      ],
    } as unknown as ConfirmedOutcome['replaySpec'],
    ...(opts.parents ? { parentReceiptIds: opts.parents } : {}),
    ...(opts.findingId ? { findingId: opts.findingId } : {}),
    finding: {
      title: `Cross-tenant access on ${path}`,
      status: 'confirmed',
      severity: 'high',
      reason: 'r',
      remediation: 'r',
      impact: 'r',
      recheck: 'r',
      category: 'broken-access-control',
      cwe,
      confidence: 'high',
      verification: 'v',
      verificationTier: 'runtime_confirmed',
      exchangeIds: ['ex_1'],
    },
  } satisfies Omit<ConfirmedOutcome, 'kind'>
  return opts.composite
    ? { ...base, kind: 'kernel', composite: opts.composite }
    : { ...base, kind: 'kernel' }
}

const CROSS_TENANT: CompositeGradeInput = {
  verification: { confirmed: true, terminalVulnClass: 'bfla' },
  hopSurfaces: ['http', 'http'],
  terminalMethod: 'POST',
  terminalDataClass: 'metadata',
  attacker: { personaId: 'member_a', tier: 'low_privilege', tenant: 'tenant-a' },
  terminalOwner: { personaId: 'member_b', tier: 'low_privilege', tenant: 'tenant-b' },
  availability: 'none',
  archetype: { kind: 'direct' },
}

const SAME_TENANT: CompositeGradeInput = {
  ...CROSS_TENANT,
  terminalOwner: { personaId: 'member_a2', tier: 'low_privilege', tenant: 'tenant-a' },
}

test('same-fingerprint child merges onto its parent: never self-parented, distinct parents kept', async t => {
  const { sink, rowOf } = await harness(t)
  const upstream = sink.confirm(outcome('/v1/zulu/items/1', { cwe: 'CWE-284' }))
  const parent = sink.confirm(outcome('/v1/alpha/items/1', { parents: [upstream.findingId] }))
  assert.deepEqual(rowOf(parent.findingId).parentFindingIds, [upstream.findingId])

  const merged = sink.confirm(outcome('/v1/alpha/items/2', { parents: [parent.findingId] }))
  assert.deepEqual(
    merged,
    { findingId: parent.findingId, created: false },
    'canonical dedupe merge',
  )
  assert.deepEqual(
    rowOf(parent.findingId).parentFindingIds,
    [upstream.findingId],
    'a self-only lineage is dropped; the row keeps its prior distinct lineage',
  )

  const other = sink.confirm(outcome('/v1/yankee/items/1', { cwe: 'CWE-285' }))
  sink.confirm(
    outcome('/v1/alpha/items/3', { parents: [parent.findingId, other.findingId, other.findingId] }),
  )
  assert.deepEqual(rowOf(parent.findingId).parentFindingIds, [other.findingId])
})

test('pre-minted self citation and a closing parent loop record no self / cyclic edge', async t => {
  const { sink, rowOf } = await harness(t)
  const fixed = sink.confirm(outcome('/v1/alpha/items/1', { findingId: 'c82-fixed-id' }))
  sink.confirm(
    outcome('/v1/alpha/items/1', { findingId: 'c82-fixed-id', parents: [fixed.findingId] }),
  )
  assert.equal(rowOf('c82-fixed-id').parentFindingIds, null)

  // fixed -> child (child's lineage is [fixed]); a re-discovery of `fixed` citing `child` would close fixed->child->fixed.
  const child = sink.confirm(
    outcome('/v1/bravo/export', { cwe: 'CWE-284', parents: [fixed.findingId] }),
  )
  assert.deepEqual(rowOf(child.findingId).parentFindingIds, [fixed.findingId])
  const loop = sink.confirm(outcome('/v1/alpha/items/9', { parents: [child.findingId] }))
  assert.equal(loop.findingId, fixed.findingId)
  assert.equal(rowOf(fixed.findingId).parentFindingIds, null, 'no cycle through the descendant')
  assert.deepEqual(rowOf(child.findingId).parentFindingIds, [fixed.findingId])
})

test('distinct parent + composite child: acyclic lineage, Critical only from host-proven crossings', async t => {
  const { sink, rowOf } = await harness(t)
  const parent = sink.confirm(outcome('/v1/charlie/items/1', { cwe: 'CWE-284' }))
  const critical = sink.confirm(
    outcome('/v1/delta/items/1', {
      method: 'POST',
      cwe: 'CWE-285',
      parents: [parent.findingId, parent.findingId],
      composite: CROSS_TENANT,
    }),
  )
  assert.equal(critical.created, true)
  const row = rowOf(critical.findingId)
  assert.deepEqual(row.parentFindingIds, [parent.findingId])
  assert.equal(row.severity, 'critical')
  assert.equal(row.finding.cvssVector, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N')

  const sameTenant = sink.confirm(
    outcome('/v1/echo/items/1', {
      method: 'POST',
      cwe: 'CWE-285',
      parents: [parent.findingId],
      composite: SAME_TENANT,
    }),
  )
  const plain = rowOf(sameTenant.findingId)
  assert.deepEqual(plain.parentFindingIds, [parent.findingId])
  assert.notEqual(plain.severity, 'critical', 'lineage alone never promotes to Critical')
  assert.match(plain.finding.cvssVector ?? '', /\/S:U\//)
})
