/**
 * Storage decisions read structured state, never English error text or closed name lists:
 *  1. board bodies reject any element-shaped tag (structural grammar), while prose comparisons pass;
 *  2. Stop & Delete tolerates a failed stop only when the stored run status is terminal (re-read, not message text);
 *  3. tenant audit appends retry only on SQLite's typed `SQLITE_CONSTRAINT_UNIQUE` errcode, never on message text.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { SQLInputValue, StatementSync } from 'node:sqlite'
import {
  deleteRunWithActiveGuard,
  type DeleteExecutionControl,
  type DeleteLabControl,
} from '../src/server/storage/store-facade-delete-guard.ts'
import type { Store } from '../src/server/store.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

const ORIGIN = 'https://structural-errors.example.invalid'
const lab: DeleteLabControl = { getTarget: () => null, stopLabTarget: async () => undefined }
const exec: DeleteExecutionControl = {
  wake: () => undefined,
  getLabTargetHandle: () => null,
  isRunTrackedActive: () => false,
  forgetDeletedRun: () => undefined,
  disposeRun: async () => ({ tasksTimedOut: 0 }),
}

/** Store view whose `command` is replaced; every other member forwards to the real store. */
function withCommand(storage: Store, command: Store['command']): Store {
  return new Proxy(storage, {
    get(target, prop) {
      if (prop === 'command') return command
      const value = Reflect.get(target, prop, target) as unknown
      return typeof value === 'function'
        ? (value as (...a: unknown[]) => unknown).bind(target)
        : value
    },
  })
}

describe('storage structural error classification', () => {
  test('board bodies reject any element-shaped tag and keep prose comparisons', async t => {
    const { storage } = makeStore(t, 'kovo-structural-board-')
    const { run } = await setupApprovedRun(storage, {
      environment: 'public',
      seeds: [ORIGIN],
      tier: 2,
    })
    const post = (body: string) =>
      storage.postBoardMessage(
        storage.run(run.id),
        { authorHandle: 'system', authorRole: 'system', kind: 'lead', mentions: [], body },
        [],
      )
    for (const markup of [
      'see <details open>x</details>',
      'clip <video src=x>',
      '</custom-el>',
      '< marquee >hi',
    ]) {
      assert.throws(() => post(markup), /Board messages cannot contain raw HTML or markup/, markup)
    }
    for (const prose of ['latency a < b holds', 'retry when count <3 and n> 2', 'x << y shift']) {
      assert.doesNotThrow(() => post(prose), prose)
    }
  })

  test('Stop & Delete tolerates a failed stop only when the re-read run status is terminal', async t => {
    const { storage } = makeStore(t, 'kovo-structural-delete-')
    const { run: ended } = await setupApprovedRun(storage, {
      environment: 'public',
      seeds: [ORIGIN],
      tier: 2,
    })
    storage.updateRun(ended.id, { status: 'running' })
    // A concurrent finalizer ends the run, then the stop command fails with text that matches no known phrase.
    const endsThenFails = withCommand(storage, () => {
      storage.updateRun(ended.id, { status: 'stopped' })
      throw new Error('stop rejected')
    })
    const result = await deleteRunWithActiveGuard(endsThenFails, exec, lab, {
      runId: ended.id,
      stopActive: true,
      waitTimeoutMs: 0,
    })
    assert.equal(result.deleted, true)

    const { run: live } = await setupApprovedRun(storage, {
      environment: 'public',
      seeds: [ORIGIN],
      tier: 2,
    })
    storage.updateRun(live.id, { status: 'running' })
    // Message text claiming the run ended is ignored: the stored status is still running, so the error surfaces.
    const liesAboutEnded = withCommand(storage, () => {
      throw new Error('This run has already ended.')
    })
    await assert.rejects(
      deleteRunWithActiveGuard(liesAboutEnded, exec, lab, {
        runId: live.id,
        stopActive: true,
        waitTimeoutMs: 0,
      }),
      /already ended/,
    )
    assert.equal(
      storage.run(live.id).status,
      'running',
      'the run row survives an unexplained stop failure',
    )
  })

  test('tenant audit appends retry on the typed UNIQUE errcode and never on message text', t => {
    const { storage } = makeStore(t, 'kovo-structural-audit-')
    const append = (action: string) =>
      storage.appendTenantAuditLog({
        tenantId: 'tenant-structural',
        actor: 'worker-1',
        action,
        resourceKind: 'run',
        resourceId: 'run-1',
        outcome: 'allowed',
        detail: {},
      })
    append('seed')
    const client = storage.client
    const realPrepare = client.prepare.bind(client)
    const isAuditInsert = (sql: string) => /INSERT INTO tenant_audit_log/.test(sql)

    // Race: a competing appender takes the same chain link first, so the real SQLite UNIQUE error fires once.
    let raced = 0
    client.prepare = ((sql: string) => {
      const stmt = realPrepare(sql)
      if (!isAuditInsert(sql) || raced > 0) return stmt
      raced += 1
      return {
        run: (...args: unknown[]) => {
          const values = args as SQLInputValue[]
          const competitor = [...values]
          competitor[0] = `${String(values[0])}-competitor`
          competitor[10] = 'c'.repeat(64)
          realPrepare(sql).run(...competitor)
          return stmt.run(...values)
        },
      } as unknown as StatementSync
    }) as typeof client.prepare
    t.after(() => {
      client.prepare = realPrepare
    })
    append('raced')
    assert.equal(raced, 1)
    assert.deepEqual(storage.verifyTenantAuditLogChain('tenant-structural'), {
      valid: true,
      count: 2,
    })

    // English constraint text without the typed errcode is not a chain race: no retry, the error surfaces.
    let inserts = 0
    client.prepare = ((sql: string) => {
      if (!isAuditInsert(sql)) return realPrepare(sql)
      inserts += 1
      throw new Error(
        'UNIQUE constraint failed: tenant_audit_log.tenant_id, tenant_audit_log.prev_hash',
      )
    }) as typeof client.prepare
    assert.throws(() => append('text-only'), /UNIQUE constraint failed/)
    assert.equal(inserts, 1, 'message text alone must not trigger a retry')
  })
})
