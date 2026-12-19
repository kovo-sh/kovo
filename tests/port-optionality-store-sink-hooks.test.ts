/**
 * SEAM-ADT-AUDIT (c91 W0): the port-optionality ratchet covers injected `*Store` / `*Sink` / `*Hooks` seams, and the
 * canary broker's `SecondOrderStore.event` sink is required (its dead `runDetail` / `addFact` capabilities are gone).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'

import { buildBaseline, scanRepo, scanSource } from '../scripts/check-port-optionality.mts'
import { emitBinaryCustodyEvents } from '../src/server/boundary/transport/broker-response-custody.ts'
import { reportCanaryStageFailure } from '../src/server/boundary/transport/canary-broker-second-order.ts'
import type { SecondOrderStore } from '../src/server/boundary/transport/canary-broker-types.ts'
import { attempt } from '../src/server/core/result/stage-result.ts'

const ROOT = resolve(import.meta.dirname, '..')
const SCRIPT = join(ROOT, 'scripts/check-port-optionality.mts')

type EventCall = { runId: string | null; kind: string }

function recordingStore(calls: EventCall[]): SecondOrderStore {
  return {
    insertSecondOrderCanary: () => {
      throw new Error('insertSecondOrderCanary is not exercised here')
    },
    event: (runId, kind) => {
      calls.push({ runId, kind })
      return undefined
    },
  }
}

describe('port-optionality ratchet: store / sink / hooks seams', () => {
  test('optional callables on exported *Store / *Sink / *Hooks types are violations', () => {
    const src = [
      'export interface AuditStore { load?(id: string): string; name?: string }',
      'export type ResultSink = { onResult?: (v: number) => void }',
      'export interface DisposeHooks { onDone?: () => void }',
      'export interface StoreShape { load?(): void }',
    ].join('\n')
    const fps = scanSource('src/server/x/seams.ts', src).map(v => v.fingerprint)
    assert.deepEqual(fps, [
      'src/server/x/seams.ts:AuditStore.load',
      'src/server/x/seams.ts:ResultSink.onResult',
      'src/server/x/seams.ts:DisposeHooks.onDone',
    ])
  })

  test('SecondOrderStore carries no optional capability in the repo scan', () => {
    const fps = scanRepo(ROOT).violations.map(v => v.fingerprint)
    const leaked = fps.filter(fp => fp.includes(':SecondOrderStore.'))
    assert.deepEqual(leaked, [])
  })

  test('omitting the SecondOrderStore event sink is a compile error', () => {
    // @ts-expect-error event is a required SecondOrderStore member
    const missing: Pick<SecondOrderStore, 'event'> = {}
    assert.deepEqual(missing, {})
  })

  test('a new optional *Sink callable fails the real script; the baseline admits it only by hand', () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-port-optionality-sink-'))
    try {
      mkdirSync(join(root, 'src/server/verify'), { recursive: true })
      mkdirSync(join(root, 'scripts'), { recursive: true })
      writeFileSync(
        join(root, 'src/server/verify/sink.ts'),
        'export interface VerdictSink { onVerdict?(v: string): void }\n',
      )
      const baselinePath = join(root, 'scripts/port-optionality-baseline.json')
      writeFileSync(baselinePath, `${JSON.stringify(buildBaseline([]), null, 2)}\n`)
      const run = (...args: string[]) =>
        spawnSync(process.execPath, [SCRIPT, '--root', root, ...args], { encoding: 'utf8' })
      const failed = run()
      assert.equal(failed.status, 1, failed.stdout + failed.stderr)
      assert.match(failed.stderr, /VerdictSink\.onVerdict \(optional_callable\)/)
      const refused = run('--write-baseline')
      assert.equal(refused.status, 1)
      assert.match(refused.stderr, /--write-baseline refused/)
      writeFileSync(
        baselinePath,
        `${JSON.stringify(buildBaseline(['src/server/verify/sink.ts:VerdictSink.onVerdict']), null, 2)}\n`,
      )
      const ok = run()
      assert.equal(ok.status, 0, ok.stdout + ok.stderr)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })
})

describe('SecondOrderStore.event: required broker sink', () => {
  test('canary stage degradation reaches the required event sink', () => {
    const calls: EventCall[] = []
    const failure = attempt('canary.persist', () => {
      throw new Error('database is locked')
    })
    assert.notEqual(failure.status, 'ok')
    reportCanaryStageFailure(recordingStore(calls), 'run-1', failure)
    assert.deepEqual(calls, [{ runId: 'run-1', kind: 'canary.stage_degraded' }])
  })

  test('binary custody events go to the store; utf8 bodies emit nothing', () => {
    const calls: EventCall[] = []
    const store = recordingStore(calls)
    emitBinaryCustodyEvents(store, 'default', { outcome: 'utf8', bodySha256: 'ab' }, 3)
    assert.equal(calls.length, 0)
    emitBinaryCustodyEvents(
      store,
      'run-2',
      { outcome: 'secret_scrubbed', bodySha256: 'ab', captureTruncated: true },
      3,
    )
    assert.ok(calls.length > 0)
    assert.ok(calls.every(c => c.runId === 'run-2'))
  })
})
