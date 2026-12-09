import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import fs from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { createArenaRaceStop, type ArenaStopRuntime } from '../scripts/lib/arena-graceful-stop.ts'
import { atomicWriteJsonSync } from '../scripts/lib/atomic-json.mts'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import type {
  KovoEngineResult,
  ProofScriptInput,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { bindHostReceiptPersistence } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { CodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { createHostFactLog } from '../src/server/verify/compiler/trace-to-kernel.ts'
import type { ConfirmedOutcome } from '../src/server/verify/finding-sink.ts'

const target = 'http://127.0.0.1:1'
const oracle = 'cross_tenant_read'
const proof = { oracle, script: '', hypothesis: 'confirmed' }
const rejectedProof = { ...proof, hypothesis: 'rejected' }

// Stub only the verdict boundary. Both production kernel ports still account for the returned verdicts.
async function settleScript(
  input: ProofScriptInput,
): ReturnType<CodingProveHost['runProofScriptDecisive']> {
  return {
    probeExchangeId: null,
    outcome:
      input.hypothesis === 'confirmed'
        ? {
            confirmed: true,
            oracle,
            round: 2,
            receipt: { round2: { exchangeIds: ['script-ref'] } },
            receiptId: 'run:script-ref',
          }
        : { confirmed: false, oracle, round: 1, reasonCode: 'negative_control' },
  }
}

function neverFinishes() {
  const { promise, reject } = Promise.withResolvers<KovoEngineResult>()
  // Tests settle this after the stop so the abandoned-run tracker and listener can be disposed.
  return { promise, finish: () => reject(new Error('fixture ended')) }
}

test('wall-clock stop reports the hosted proof-script verdicts from one counter snapshot', async t => {
  t.mock.method(CodingProveHost.prototype, 'runProofScriptDecisive', settleScript)
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const rt = createKovoScanRuntime({ target, llm: null })
  t.after(() => rt.dispose())
  const race = createArenaRaceStop(new EventEmitter())
  t.after(() => race.dispose())
  race.parseArgs(['--timeout-sec', '1'])
  const cell = race.cell(rt, { target, engineId: 'minimal' })
  t.after(() => cell.dispose())
  const pending = neverFinishes()
  t.after(pending.finish)
  const stopped = cell.run(pending.promise)

  assert.equal((await rt.kernel.runProofScript(proof)).confirmed, true)
  assert.equal((await rt.kernel.runProofScript(rejectedProof)).confirmed, false)
  t.mock.timers.tick(1000)
  const result = await stopped
  // A verdict settled after the deadline cannot change either metric in the partial result.
  await rt.kernel.runProofScript(rejectedProof)
  assert.equal(rt.counters()['kernel.rejected.negative_control'], 2)
  const host = cell.hostStop(rt.counters(), 4)
  assert.equal(host.stopReason, 'wall_clock')
  assert.equal(result.confirmedCount, 1)
  assert.deepEqual(host.topRejectedAttempts, [{ reasonCode: 'negative_control', count: 1 }])
})

/** The seam fact log: the script's confirming exchange + a forged-token admin read the direct prove settles on. */
function seamFactLog() {
  const log = createHostFactLog()
  const ex = { origin: target, method: 'GET', cleanSession: true, actor: 'anonymous' } as const
  log.recordExchange({ ...ex, exchangeId: 'script-ref', pathAndQuery: '/items/1', status: 200 })
  log.recordExchange({
    ...ex,
    exchangeId: 'direct-ctl',
    pathAndQuery: '/api/v1/admin/settings',
    status: 401,
    rawResponseBody: '{"error":"unauthorized"}',
    timestampMs: 1000,
  })
  log.recordExchange({
    ...ex,
    exchangeId: 'direct-prb',
    pathAndQuery: '/api/v1/admin/settings',
    status: 200,
    requestHeaders: { authorization: 'Bearer forged.unsigned.token' },
    rawResponseBody: '{"admin":true,"email":"root@tenant.example","apiKeys":["k_01"]}',
    timestampMs: 1100,
  })
  return log
}

test('signal stop counts final seam verdicts once, including a separate direct prove call', async t => {
  t.mock.method(CodingProveHost.prototype, 'runProofScriptDecisive', settleScript)
  const counters = new Map<string, number>()
  const factLog = seamFactLog()
  const persisted: ConfirmedOutcome[] = []
  let verifyCalls = 0
  const kernel = createSeamKernelPort(
    {
      runId: 'run',
      seam: {
        browser: null,
        storage: {
          event() {},
          listEndpoints: () => [],
          run: id => ({ id, approvedPersonaIds: [] }),
        },
        hostRolePremises: [],
        swarmRuntime: {
          factLog,
          // Only the premise-gap bridge may re-check through verifyFinding; confirmations persist directly.
          verifyFinding: async () => {
            verifyCalls += 1
            throw new Error('confirmations never re-settle through verifyFinding')
          },
          persistHostConfirmedReceipt: bindHostReceiptPersistence({
            sink: {
              confirm: outcome => {
                persisted.push(outcome)
                return { findingId: `finding-${persisted.length}`, created: true }
              },
              adoptPersisted: () => {},
              confirmedPersisted: 0,
            },
            factLog,
            secrets: [],
          }),
        },
      },
      bump: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    },
    async () => {
      throw new Error('Unexpected network request')
    },
    [target],
    [],
  )
  const runtime: ArenaStopRuntime = {
    allowedOrigins: [target],
    broker: {
      async send() {
        throw new Error('Unexpected network request')
      },
      factLogCount: () => 0,
    },
    kernel,
    counters: () => Object.fromEntries(counters),
    telemetry: { spendUsd: () => 0, elapsedSec: () => 1 },
  }
  const proc = new EventEmitter()
  const race = createArenaRaceStop(proc)
  t.after(() => race.dispose())
  const cell = race.cell(runtime, { target, engineId: 'minimal' })
  t.after(() => cell.dispose())
  const pending = neverFinishes()
  t.after(pending.finish)
  const stopped = cell.run(pending.promise)

  await Promise.all([
    kernel.runProofScript(proof),
    kernel.runProofScript(rejectedProof),
    kernel.prove({
      oracle: 'auth_state_machine',
      hypothesis: 'direct proof',
      evidenceRefs: ['direct-ctl', 'direct-prb'],
    }),
  ])
  proc.emit('SIGTERM')
  const result = await stopped
  const host = cell.hostStop(runtime.counters(), 4)
  assert.equal(host.stopReason, 'signal')
  assert.equal(result.confirmedCount, 2)
  assert.equal(counters.get('kernel.script_host_receipt_persisted'), 1)
  assert.equal(counters.get('kernel.prove_host_receipt_persisted'), 1)
  assert.equal(counters.get('kernel.prove_calls'), 3)
  assert.equal(verifyCalls, 0)
  assert.deepEqual(
    persisted.map(c => c.vulnClass).sort(),
    ['auth_bypass', 'bola'],
    'one sink row per confirmation, the rejected script never reaches the sink',
  )
  assert.deepEqual(host.topRejectedAttempts, [{ reasonCode: 'negative_control', count: 1 }])
})

test('checkpoint replacement preserves valid JSON when a partial temp write fails', t => {
  const dir = fs.mkdtempSync(join(tmpdir(), 'kovo-arena-checkpoint-'))
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'result.json')
  atomicWriteJsonSync(file, { complete: false })
  const firstInode = fs.statSync(file).ino
  const write = fs.writeFileSync
  const failWrite = t.mock.method(fs, 'writeFileSync', (fd: number) => {
    assert.equal(typeof fd, 'number')
    write(fd, '{')
    const temp = fs.readdirSync(dir).find(name => name !== 'result.json')
    assert.ok(temp, 'the partial write is to a sibling file')
    assert.equal(fs.readFileSync(join(dir, temp), 'utf8'), '{')
    assert.deepEqual(JSON.parse(fs.readFileSync(file, 'utf8')), { complete: false })
    throw new Error('fixture write failure')
  })
  assert.throws(() => atomicWriteJsonSync(file, { complete: true }), /fixture write failure/)
  failWrite.mock.restore()
  assert.deepEqual(fs.readdirSync(dir), ['result.json'])
  assert.equal(fs.statSync(file).ino, firstInode)
  assert.deepEqual(JSON.parse(fs.readFileSync(file, 'utf8')), { complete: false })

  atomicWriteJsonSync(file, { complete: true })
  assert.notEqual(fs.statSync(file).ino, firstInode)
  assert.deepEqual(fs.readdirSync(dir), ['result.json'])
  assert.deepEqual(JSON.parse(fs.readFileSync(file, 'utf8')), { complete: true })
})
