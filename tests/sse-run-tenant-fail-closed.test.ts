/**
 * SSE run-event stream fails closed when the run-tenant lookup refuses (BL-R3 F-7): a
 * `TenantIsolationError` from `getRunTenant` must yield 404 without opening a stream, never a
 * stream scoped only to the global kill switch.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'
import { eventsResponse } from '../src/actions/run-events.ts'
import { store } from '../src/server/app-runtime.ts'
import { TenantIsolationError } from '../src/server/storage/store-session-tenant.ts'

let dir = ''
let prevDataDir: string | undefined
let runId = ''

describe('SSE run-event stream tenant resolution', () => {
  before(() => {
    prevDataDir = process.env.KOVO_DATA_DIR
    dir = mkdtempSync(join(tmpdir(), 'kovo-sse-tenant-'))
    process.env.KOVO_DATA_DIR = dir
    const db = store()
    const project = db.createProject({
      requestId: randomUUID(),
      name: 'SSE Tenant',
      seeds: ['https://app.example.test'],
      environment: 'public',
    })
    runId = db.createRun({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Stream gating on tenant resolution',
      sourceMode: 'public',
      capabilityTier: 1,
      approvalPolicy: 'auto_review',
      approvedPersonaIds: [],
      budgetUsd: 5,
      budgetRequests: 0,
      maxRpsPerOrigin: 3,
      workerConcurrency: 2,
      workerMaxTurns: 20,
    }).id
  })

  after(() => {
    if (prevDataDir === undefined) delete process.env.KOVO_DATA_DIR
    else process.env.KOVO_DATA_DIR = prevDataDir
    rmSync(dir, { recursive: true, force: true })
  })

  test('tenant isolation refusal returns 404 and never builds the stream', async t => {
    t.mock.method(store(), 'getRunTenant', (id: string) => {
      throw new TenantIsolationError('tenant-other', 'tenant-owner', id)
    })
    const res = eventsResponse(new Request(`http://localhost/api/runs/${runId}/events`), runId)
    assert.equal(res.status, 404)
    assert.equal(res.headers.get('content-type')?.includes('text/event-stream') ?? false, false)
    assert.equal(await res.text(), 'Run not found.')
  })

  test('resolvable tenant still opens the event stream', async () => {
    const controller = new AbortController()
    const res = eventsResponse(
      new Request(`http://localhost/api/runs/${runId}/events`, { signal: controller.signal }),
      runId,
    )
    assert.equal(res.status, 200)
    assert.match(res.headers.get('content-type') ?? '', /text\/event-stream/)
    controller.abort()
    await res.body?.cancel()
  })
})
