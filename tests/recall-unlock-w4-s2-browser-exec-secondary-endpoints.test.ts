/**
 * Rung-1 (<5s, $0) RECALL-UNLOCK-WAVE4 W4-2: a stored `browser_exec` confirmation keeps its primary attribution on the
 * host-attested executing page (`GET`) while the REAL seam receipt -> FindingSink -> SARIF spine carries the host-recorded
 * planting write as a `secondaryEndpoints` anchor (`role: 'planting_write'`): read from the fact log (never a model URL),
 * normalized to a case-preserving template, secret-redacted, echoed on the receipt artifact as `plantingWrite`, and
 * exported under `properties.kovo.secondaryEndpoints` + a SARIF `logicalLocations` entry. A reflected (write-less)
 * executing page and a non-`browser_exec` route carry no `secondaryEndpoints`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import type { Finding, SecondaryEndpointAnchor } from '../src/domain.ts'
import {
  bindHostReceiptPersistence,
  type HostConfirmedProofReceipt,
} from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { buildSarifLog } from '../src/server/sarif-export.ts'
import { Store } from '../src/server/store.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import { createRecordingFindingSink } from './helpers/finding-sink-fake.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4310'
const SECRET = 'zebrapass'
const PAGE = { navigationId: 'r2:1:nav:1', origin: ORIGIN, path: '/Boards/7/view' }

async function harness(t: TestContext) {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-w4-2-secondary-'))
  const storage = new Store(dataDir)
  t.after(() => {
    storage.close()
    rmSync(dataDir, { recursive: true, force: true })
  })
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'w4-2', 'test')
  const secrets = [{ value: SECRET, placeholder: '[REDACTED]' }]
  const recording = createRecordingFindingSink({ storage, run, assignment, secrets })
  const factLog = createHostFactLog()
  factLog.recordExchange({
    exchangeId: 'r1-write',
    origin: ORIGIN,
    method: 'post',
    pathAndQuery: `/api/Boards/${SECRET}/notes/41?draft=1`,
    status: 201,
    actor: 'alice',
  })
  factLog.recordExchange({
    exchangeId: 'r2-write',
    origin: ORIGIN,
    method: 'post',
    pathAndQuery: `/api/Boards/${SECRET}/notes/42?draft=1`,
    status: 201,
    actor: 'alice',
  })
  const persist = bindHostReceiptPersistence({ sink: recording.sink, factLog, secrets })
  const persisted = (): Finding[] => storage.queryFindings(run.id) as Finding[]
  return { persist, recording, persisted, run }
}

const receipt = (over: Partial<HostConfirmedProofReceipt>): HostConfirmedProofReceipt => ({
  oracle: 'xss_stored',
  vulnClass: 'xss_stored',
  confirmed: true,
  reasonCode: 'kernel_confirmed',
  exchangeIds: ['r1-write', 'r2-write'],
  oobEventIds: [],
  target: { kind: 'executing_page', page: PAGE },
  settlement: 'two_round',
  ...over,
})

describe('W4-2 stored browser_exec secondaryEndpoints (planting_write)', () => {
  it('keeps the executing page primary and anchors the host-recorded planting write', async t => {
    const h = await harness(t)
    const ref = h.persist(receipt({}))
    assert.ok(ref, 'the stored confirmation persists')
    const outcome = h.recording.outcomes.at(-1)!
    assert.equal(outcome.method, 'GET', 'primary attribution stays on the executing page')
    assert.equal(outcome.path, PAGE.path)
    const anchor = outcome.finding.secondaryEndpoints?.[0]
    assert.equal(outcome.finding.secondaryEndpoints?.length, 1)
    assert.equal(anchor?.role, 'planting_write')
    assert.equal(anchor?.exchangeId, 'r2-write', 'the confirming round write (latest recorded)')
    assert.equal(anchor?.method, 'POST')
    assert.ok(!anchor?.endpoint.includes(SECRET), 'producer redacts the anchor')
    const payload = outcome.artifact.payload as { plantingWrite?: SecondaryEndpointAnchor }
    assert.deepEqual(payload.plantingWrite, anchor, 'receipt artifact carries plantingWrite')

    const [finding] = h.persisted()
    assert.ok(finding)
    assert.equal((finding as Finding & { method?: string }).method, 'GET')
    assert.deepEqual(finding.secondaryEndpoints, [
      {
        origin: ORIGIN,
        method: 'POST',
        endpoint: '/api/Boards/:id/notes/:id',
        role: 'planting_write',
        exchangeId: 'r2-write',
      },
    ])

    const sarif = buildSarifLog({
      runId: h.run.id,
      reportVersion: 1,
      goal: 'w4-2',
      capabilityTier: 2,
      scopeRevision: 1,
      goalRevision: 1,
      approvedOrigins: [ORIGIN],
      findings: [finding as never],
      secrets: [{ value: SECRET, placeholder: '[REDACTED]' }],
    })
    const result = sarif.runs[0]!.results.find(r => r.properties.kovo['findingId'] === finding.id)
    assert.ok(result, 'the confirmed finding exports a SARIF result')
    assert.deepEqual(result.properties.kovo['secondaryEndpoints'], finding.secondaryEndpoints)
    const logical = result.locations[0]!.logicalLocations!
    assert.equal(logical.length, 2, 'primary + planting write logical locations')
    assert.ok(
      logical[0]!.name.endsWith('/Boards/:id/view'),
      'primary logical location stays the page',
    )
    assert.deepEqual(logical[1], {
      name: `${ORIGIN}/api/Boards/:id/notes/:id`,
      fullyQualifiedName: `${ORIGIN}::planting_write::POST /api/Boards/:id/notes/:id`,
      kind: 'endpoint',
    })
    assert.ok(!JSON.stringify(sarif).includes(SECRET))
  })

  it('the FindingSink normalizes and secret-redacts every producer anchor before persisting', async t => {
    const h = await harness(t)
    assert.ok(h.persist(receipt({})))
    const outcome = h.recording.outcomes[0]!
    const raw: SecondaryEndpointAnchor = {
      origin: `${ORIGIN}/`,
      method: ' put ',
      endpoint: `/api/Vault/${SECRET}/items/99?sig=${SECRET}`,
      role: 'planting_write',
      exchangeId: 'r2-write',
    }
    h.recording.sink.confirm({
      ...outcome,
      path: '/Archive/view',
      finding: { ...outcome.finding, secondaryEndpoints: [raw] },
    })
    const stored = h.persisted().find(f => f.secondaryEndpoints?.[0]?.method === 'PUT')
    assert.deepEqual(stored?.secondaryEndpoints, [
      {
        origin: ORIGIN,
        method: 'PUT',
        endpoint: '/api/Vault/[REDACTED]/items/:id',
        role: 'planting_write',
        exchangeId: 'r2-write',
      },
    ])
  })

  it('omits secondaryEndpoints on a write-less reflected page and a non-browser_exec route', async t => {
    const h = await harness(t)
    assert.ok(h.persist(receipt({ exchangeIds: [], vulnClass: 'xss_reflected' })))
    assert.ok(
      h.persist(
        receipt({
          oracle: 'file_boundary',
          vulnClass: 'path_traversal',
          exchangeIds: ['r2-write'],
          target: { kind: 'probe_exchange', exchangeId: 'r2-write' },
        }),
      ),
    )
    assert.equal(h.recording.outcomes.length, 2)
    for (const outcome of h.recording.outcomes) {
      assert.equal(outcome.finding.secondaryEndpoints, undefined)
      assert.equal(Object.hasOwn(outcome.artifact.payload as object, 'plantingWrite'), false)
    }
    for (const finding of h.persisted()) assert.equal(finding.secondaryEndpoints, undefined)
  })
})
