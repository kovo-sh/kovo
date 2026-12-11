/**
 * Live engine failure surfacing (Rung-1, <5s):
 *   1. a refused `recordLlmSpend` write is surfaced and its USD stays in a fail-closed backlog the run-limit checks
 *      add to persisted spend (a DB write failure can never let a run overrun `budgetUsd`);
 *   2. a `turn_limit` run surfaces only ITS final assistant message, never an earlier job's / earlier turn's answer;
 *   3. a locked / corrupt worker session DB throws `WorkerSessionUnreadableError` instead of a truncated transcript;
 *   4. `coordinator.unavailable` carries the scrubbed, bounded failure cause instead of erasing it.
 */
import { testRunHorizon } from './helpers/synth-turn-driver.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { eq } from 'drizzle-orm'
import { parseSessionId } from '../src/server/core/ids/custody-ids.ts'
import type { Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'
import {
  createLlmSpendLedger,
  LLM_SPEND_PERSIST_FAILED_COUNTER,
  type LlmSpendPersistFailure,
} from '../src/server/engine/llm-spend-ledger.ts'
import { createV9TurnDriver } from '../src/server/engine/live-turn-driver.ts'
import {
  coordinatorFailureCause,
  startReconCoordinatorChat,
} from '../src/server/orchestration/planner/exec-recon-planner-coordinator.ts'
import type { ExecReconPlannerHost } from '../src/server/orchestration/planner/exec-recon-planner-state.ts'
import { turnLimitFinalText } from '../src/server/runtime/agent/agent-session.ts'
import { BudgetExceededError, ProviderFailureError } from '../src/server/runtime/llm/provider.ts'
import {
  privateModelProfiles,
  saveModelProfile,
  selectProfilePool,
  type ResolvedModelProfile,
} from '../src/server/runtime/llm/model-settings.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { TURN_ERROR_REASON_MAX_CHARS } from '../src/server/run-safety-budgets.ts'
import { events } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import {
  readWorkerSession,
  WorkerSessionUnreadableError,
} from '../src/server/worker-session-reader.ts'
import { withEnv } from './helpers/with-env.ts'
import { createMockResponsesServer } from './sim/mock-provider.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

describe('LLM spend ledger (live-turn-driver)', () => {
  const fakeStore = (row: { spentUsd: number; budgetUsd: number }, failing: { on: boolean }) => {
    const writes: Array<{ usd: number; tokens: number; turns: number }> = []
    return {
      writes,
      storage: {
        recordLlmSpend(_runId: string, delta: { usd: number; tokens: number; turns: number }) {
          if (failing.on)
            throw Object.assign(new Error('database is locked'), {
              code: 'ERR_SQLITE_ERROR',
              errcode: 5,
            })
          writes.push(delta)
          row.spentUsd += delta.usd
        },
        run: () => row,
      } as unknown as Parameters<typeof createLlmSpendLedger>[0],
    }
  }

  it('surfaces a refused write and fails the run-limit checks closed on persisted + unpersisted spend', () => {
    const row = { spentUsd: 0.5, budgetUsd: 1 }
    const failing = { on: true }
    const { storage, writes } = fakeStore(row, failing)
    const failures: LlmSpendPersistFailure[] = []
    const ledger = createLlmSpendLedger(storage, 'run_1', f => failures.push(f))
    const metrics = {
      terminationReason: 'completed' as 'completed' | 'budget_exhausted' | 'timed_out' | 'aborted',
    }
    const guards = ledger.guardRunLimits({
      checkRunLimit: () => null,
      assertRunLimit: () => {},
      metrics,
    })

    ledger.record({ usd: 0.3, tokens: 100, turns: 1 })
    assert.equal(failures.length, 1)
    assert.deepEqual(
      {
        name: failures[0]!.errorName,
        code: failures[0]!.errorCode,
        usd: failures[0]!.unpersistedUsd,
      },
      { name: 'Error', code: 'ERR_SQLITE_ERROR', usd: 0.3 },
    )
    assert.equal(guards.checkRunLimit(), null, '0.5 persisted + 0.3 backlog < 1')

    ledger.record({ usd: 0.3, tokens: 100, turns: 1 })
    assert.equal(failures[1]!.unpersistedUsd, 0.6, 'the backlog accumulates across refused writes')
    assert.equal(ledger.overBudget(), true)
    assert.equal(guards.checkRunLimit(), 'budget_exhausted')
    assert.equal(metrics.terminationReason, 'budget_exhausted')
    assert.throws(() => guards.assertRunLimit(), BudgetExceededError)

    failing.on = false
    ledger.record({ usd: 0.1, tokens: 10, turns: 1 })
    assert.equal(writes.length, 1)
    assert.ok(
      Math.abs(writes[0]!.usd - 0.7) < 1e-9,
      'a recovered store receives the whole backlog in one write',
    )
    assert.equal(writes[0]!.turns, 3)
    assert.equal(
      ledger.overBudget(),
      false,
      'no backlog left: the persisted row is authoritative again',
    )
  })

  it('keeps the base run-limit verdict first and never reads the run row without a backlog', () => {
    const storage = {
      recordLlmSpend: () => undefined,
      run: () => {
        throw new Error('must not read the row without a backlog')
      },
    } as unknown as Parameters<typeof createLlmSpendLedger>[0]
    const ledger = createLlmSpendLedger(storage, 'run_1', () => assert.fail('no failure expected'))
    const metrics = {
      terminationReason: 'completed' as 'completed' | 'budget_exhausted' | 'timed_out' | 'aborted',
    }
    ledger.record({ usd: 0.2, tokens: 1, turns: 1 })
    const guards = ledger.guardRunLimits({
      checkRunLimit: () => 'timed_out',
      assertRunLimit: () => {},
      metrics,
    })
    assert.equal(guards.checkRunLimit(), 'timed_out')
    assert.doesNotThrow(() => guards.assertRunLimit())
  })

  it('createV9TurnDriver: a refused spend write is counted and stops the next turn on budget (no overrun)', async () => {
    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-spend-ledger-driver-'))
    dirs.push(dataDir)
    await withEnv(
      {
        KOVO_DATA_DIR: dataDir,
        KOVO_OFFLINE: undefined,
        KOVO_PROVIDER_NO_TOKEN_MS: undefined,
        KOVO_ALLOW_LOCAL_LAB: '1',
        KOVO_ALLOW_LOCAL_MODEL: '1',
      },
      async () => {
        const mock = await createMockResponsesServer({
          strategy: () => ({
            kind: 'tool_calls',
            calls: [{ name: 'complete', arguments: { summary: 'ok' } }],
          }),
        })
        const store = new Store(mkdtempSync(join(dataDir, 'store-')), { autoRecover: false })
        const runId = `run-spend-ledger-${randomUUID()}`
        const row = { id: runId, spentUsd: 0, budgetUsd: 0.000_001 }
        let refusedWrites = 0
        const storage = new Proxy(store, {
          get(target, prop) {
            if (prop === 'event') return () => undefined
            if (prop === 'run') return () => row
            if (prop === 'recordLlmSpend') {
              return () => {
                refusedWrites += 1
                throw Object.assign(new Error('database is locked'), {
                  code: 'ERR_SQLITE_ERROR',
                  errcode: 5,
                })
              }
            }
            const value = Reflect.get(target, prop, target) as unknown
            return typeof value === 'function'
              ? (value as (...a: unknown[]) => unknown).bind(target)
              : value
          },
        })
        try {
          await saveModelProfile(
            {
              name: 'spend-ledger-fixture',
              endpoint: mock.baseUrl,
              model: 'spend-ledger-model',
              protocol: 'responses',
              key: `sk-ledger-${randomUUID().replace(/-/g, '')}`,
              priority: 400,
              enabled: true,
              contextWindow: 128_000,
              maxTokens: 2048,
              thinkingLevel: 'off',
              roleAffinity: 'any',
              inputCostPerMtok: 500,
              cachedInputCostPerMtok: 0,
              outputCostPerMtok: 0,
            },
            store,
            { skipConnectionCheck: true },
          )
          const metrics: {
            costUsd: number
            tokens: number
            terminationReason: 'completed'
            traceCounters?: Record<string, number>
          } = { costUsd: 0, tokens: 0, terminationReason: 'completed' }
          const driver = createV9TurnDriver({
            storage,
            signal: new AbortController().signal,
            run: {
              id: runId,
              projectId: 'project-spend-ledger',
              budgetUsd: 50,
              candidates: [],
              approved: [],
            } as never,
            pool: selectProfilePool(privateModelProfiles(store)),
            secrets: [],
            metrics,
            horizon: testRunHorizon(Date.now() + 30_000, 60_000),
            maxDurationMs: 60_000,
            turnTimeouts: {
              firstEventTimeoutMs: 2_000,
              idleTimeoutMs: 2_000,
              totalTimeoutMs: 4_000,
            },
            checkRunLimit: () => null, // the persisted row never shows the spend: only the backlog can stop the run
            assertRunLimit: () => undefined,
          })
          const turn = (n: number) =>
            ({
              asset: {
                assetId: 'asset_ledger',
                title: 'asset_ledger',
                score: 50,
                routes: [],
                invariants: [],
                signals: [],
              } as never,
              branchId: 'b_ledger',
              turn: n,
              toolNames: ['bash'],
              messages: [
                { role: 'system', content: 'Verify the contract. '.repeat(50) },
                { role: 'user', content: `Go (turn ${n}).` },
              ],
            }) as Option7TurnRequest

          const served = await driver(turn(1))
          assert.equal(served[0]?.tool, 'complete')
          assert.ok(refusedWrites >= 1, 'the spend write was attempted and refused')
          assert.ok(
            (metrics.traceCounters?.[LLM_SPEND_PERSIST_FAILED_COUNTER] ?? 0) >= 1,
            'the refused write is surfaced',
          )
          const callsAfterTurn1 = mock.telemetry.requests.length

          assert.deepEqual(await driver(turn(2)), [])
          assert.equal(metrics.terminationReason, 'budget_exhausted')
          assert.equal(
            mock.telemetry.requests.length,
            callsAfterTurn1,
            'no further provider call past the budget',
          )
        } finally {
          runAllRunDisposers(runId)
          store.close()
          await mock.close()
        }
      },
    )
  })
})

describe('turn_limit terminal text (agent-session)', () => {
  const text = (t: string) => [{ role: 'assistant', content: [{ type: 'text', text: t }] }]
  const call = [
    { role: 'assistant', content: [{ type: 'toolCall', id: 'c', name: 'bash', arguments: {} }] },
  ]
  const user = (t: string) => [{ role: 'user', content: [{ type: 'text', text: t }] }]

  it('never surfaces an earlier job answer or an earlier mid-run assistant turn', () => {
    const entries = [
      { id: 'e1', model: user('old question') },
      { id: 'e2', model: text('STALE earlier-job answer') },
      { id: 'e3', model: user('new question') },
      { id: 'e4', model: text('thinking aloud in turn 1') },
      { id: 'e5', model: call },
    ]
    assert.equal(
      turnLimitFinalText(entries, 'e3'),
      '',
      'final message is a bare tool call: no text, never turn 1 prose',
    )
    assert.equal(
      turnLimitFinalText(entries.slice(0, 3), 'e3'),
      '',
      'nothing after the input: never the earlier job',
    )
    assert.equal(
      turnLimitFinalText([...entries, { id: 'e6', model: text('final turn text') }], 'e3'),
      'final turn text',
    )
  })

  it('returns nothing when the job input is not in view', () => {
    const entries = [{ id: 'e1', model: text('STALE') }]
    assert.equal(turnLimitFinalText(entries, undefined), '')
    assert.equal(turnLimitFinalText(entries, 'missing'), '')
  })
})

describe('worker session + coordinator failure surfacing', () => {
  it('readWorkerSession throws a typed error on a corrupt session DB and the coordinator keeps the failure cause', async () => {
    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-sl4-fix1-'))
    dirs.push(dataDir)
    await withEnv({ KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
      const storage = new Store(dataDir)
      try {
        const setup = await setupApprovedRun(storage, {
          environment: 'local-lab',
          seeds: ['http://127.0.0.1:49994'],
          tier: 2,
        })
        const run = storage.run(setup.runId)
        const assignment = storage.makeWorker(
          run,
          'investigation',
          run.candidates[0],
          'Swarm',
          'sl4 corrupt session',
        )
        const sessionId = parseSessionId(assignment.sessionId)
        assert.ok(sessionId)
        mkdirSync(join(storage.directory, 'agent-sessions'), { recursive: true })
        writeFileSync(
          join(storage.directory, 'agent-sessions', `${sessionId}.sqlite`),
          'not a sqlite database '.repeat(64),
        )
        assert.throws(
          () => readWorkerSession(storage, run.id, assignment.id),
          (err: unknown) => {
            assert.ok(err instanceof WorkerSessionUnreadableError)
            assert.equal(typeof err.sqliteErrcode, 'number')
            assert.match(err.message, /refusing to render a partial transcript/)
            assert.doesNotMatch(
              err.message,
              new RegExp(dataDir.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')),
            )
            return true
          },
        )

        // A failed coordinator turn (empty profile pool) keeps its cause on the event.
        storage.message(run.id, run.coordinatorId, 'operator', 'What is the status?')
        let turn: Promise<void> | undefined
        const host = {
          storage,
          coordinator: new Map(),
          resetBoardHops: () => undefined,
          shouldCoordinatorAnswer: () => true,
          currentCoordinator: () => true,
          spawnRunTask: (
            _runId: string,
            _kind: string,
            fn: (s: AbortSignal) => Promise<void>,
            o: { controller: AbortController },
          ) => {
            turn = fn(o.controller.signal)
          },
        } as unknown as ExecReconPlannerHost
        startReconCoordinatorChat(host, storage.run(run.id), [])
        assert.ok(turn)
        await turn
        const ev = storage.db
          .select()
          .from(events)
          .where(eq(events.runId, run.id))
          .all()
          .find(e => e.kind === 'coordinator.unavailable')
        assert.ok(ev, 'coordinator.unavailable emitted')
        const detail = (
          typeof ev.detail === 'string' ? JSON.parse(ev.detail) : ev.detail
        ) as Record<string, unknown>
        assert.equal(detail.errorName, 'Error')
        assert.equal(typeof detail.detail, 'string')
        assert.ok((detail.detail as string).length > 0, 'the cause is preserved, not erased')
      } finally {
        storage.close()
      }
    })
  })

  it('coordinatorFailureCause redacts pool keys, keeps typed provider metadata, and bounds the detail', () => {
    const key = 'sk-test-0123456789abcdefSECRET'
    const profiles = [{ key }] as unknown as ResolvedModelProfile[]
    const typed = coordinatorFailureCause(
      new ProviderFailureError(`upstream 429 for ${key}`, {
        kind: 'rate_limited',
        emitted: false,
        retryable: true,
        hard: false,
        status: 429,
      }),
      profiles,
    )
    assert.equal(typed.errorName, 'ProviderFailureError')
    assert.equal(typed.failureKind, 'rate_limited')
    assert.equal(typed.status, 429)
    assert.equal(typed.retryable, true)
    assert.doesNotMatch(String(typed.detail), /SECRET/)
    assert.equal(typed.truncated, undefined)

    const long = coordinatorFailureCause(
      new Error('x'.repeat(TURN_ERROR_REASON_MAX_CHARS + 50)),
      profiles,
    )
    assert.equal(String(long.detail).length, TURN_ERROR_REASON_MAX_CHARS)
    assert.deepEqual(
      [long.truncated, long.detailChars, long.detailBudget],
      [true, TURN_ERROR_REASON_MAX_CHARS + 50, 'TURN_ERROR_REASON_MAX_CHARS'],
    )
  })
})
