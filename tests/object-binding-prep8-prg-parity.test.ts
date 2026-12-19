/**
 * @kernel
 * OB-W2A prep 8 / OB-B2: the k2 PRG binding (`prgNodeBinding` over `prgObjectLeg`, `object-binding-prg-legs.ts` +
 * `object-binding-prg-arms.ts`) is the SOLE server-rendered PRG authority (the legacy `prgHtmlReadBinding` /
 * `prgHtmlWriteBinding` are deleted; their pre-cutover parity with this leg was 0 lost / 0 promoted over this corpus).
 *
 * Every corpus case is replayed through the live canary in a worker whose canary -> created-id import is the test spy
 * (`helpers/prg-leg-spy-hooks.ts`). On each PRG-eligible `createdObjectBinding` call the spy records the authoritative
 * k2 PRG binding, the created-object id the canary received, and the k2 leg replayed STANDALONE from every segment of the
 * create's sealed `Location` (an adversarial start). The gate asserts:
 *   1. 0 lost PRG TPs: every pinned real tenancy TP confirms, >= 1 binds through the k2 PRG binding, and every bound
 *      PRG id is exactly the created-object id the canary judged;
 *   2. 0 promoted PRG FPs: across every corpus replay (TP and FP, first and second pass) no adversarial start binds a
 *      node other than the authoritative PRG node (none at all where the PRG binding refused);
 *   3. every k2 PRG arm the corpus pins is exercised by >= 1 real TP (the gate never passes on an unexercised arm).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { Worker } from 'node:worker_threads'
import type { PrgShadow } from './helpers/prg-leg-spy.ts'

interface TpRow {
  readonly id: string
  readonly confirmed: boolean
  readonly shadows: readonly PrgShadow[]
}
interface Replay {
  readonly tp: readonly TpRow[]
  readonly all: readonly PrgShadow[]
}

/** Replays every pinned tenancy TP case by case, then every corpus replay chunk, recording each PRG shadow. */
function replayShadows(): Promise<Replay> {
  const boot = `const { parentPort, workerData } = require('node:worker_threads')
import(workerData.hooks).then(() => Promise.all([import(workerData.spy), import(workerData.parity)])).then(([spy, parity]) => {
  const tp = parity.tenancyTpReplays().map(({ id, replay }) => {
    spy.takePrgShadows()
    const confirmed = replay()
    return { id, confirmed, shadows: spy.takePrgShadows() }
  })
  spy.takePrgShadows()
  for (let chunk = 0; parity.replayParityChunk(chunk).length > 0; chunk++);
  parentPort.postMessage({ tp, all: spy.takePrgShadows() })
})`
  const worker = new Worker(boot, {
    eval: true,
    execArgv: [],
    workerData: {
      hooks: new URL('./helpers/prg-leg-spy-hooks.ts', import.meta.url).href,
      spy: new URL('./helpers/prg-leg-spy.ts', import.meta.url).href,
      parity: new URL('./kernel-parity-pin.test.ts', import.meta.url).href,
    },
  })
  return new Promise<Replay>((resolveReplay, reject) => {
    worker.once('message', (r: Replay) => resolveReplay(r))
    worker.once('error', reject)
    worker.once('exit', code =>
      reject(new Error(`PRG shadow replay worker exited with code ${code}`)),
    )
  }).finally(() => worker.terminate())
}

const tag = (s: PrgShadow): string =>
  `${s.mode}${s.peer ? ' (peer)' : ''} k2=${s.k2} id=${s.id ?? '-'} made=${s.made ?? '-'} rogue=${s.rogue.join('|') || '-'}`
const replay = replayShadows()

test('OB-B2 PRG parity: every real tenancy TP confirms and every bound PRG id is the created-object id judged (0 lost)', async () => {
  const { tp } = await replay
  assert.ok(tp.length > 0, 'no real tenancy TP was replayed')
  assert.deepEqual(
    tp.filter(r => !r.confirmed).map(r => r.id),
    [],
    'every replayed real tenancy TP confirms',
  )
  const prg = tp.filter(r => r.shadows.some(s => s.id !== null))
  assert.ok(prg.length > 0, 'no real tenancy TP bound through the k2 PRG binding')
  const drift = prg
    .filter(r => r.shadows.some(s => s.id !== null && s.made !== s.id))
    .map(r => `${r.id}: ${r.shadows.map(tag).join(', ')}`)
  assert.deepEqual(drift, [], `${drift.length} of ${prg.length} real PRG TPs judged another id`)
})

test('OB-B2 PRG parity: no adversarial PRG start binds a node beside the authoritative PRG binding (strict 0.0% FP)', async () => {
  const { all } = await replay
  assert.ok(
    all.some(s => s.id === null && s.k2 !== 'not_prg'),
    'no refused PRG flow reached the k2 leg',
  )
  const promoted = all
    .filter(s => s.rogue.length > 0)
    .map(s => `${s.canary}: ${tag(s)} (${s.probe})`)
  assert.deepEqual(
    promoted,
    [],
    `${promoted.length} of ${all.length} PRG calls promote a rogue node`,
  )
})

test('OB-B2 PRG parity: every pinned k2 PRG arm binds >= 1 real tenancy TP', async () => {
  const { tp } = await replay
  const arms = new Set(tp.flatMap(r => r.shadows.flatMap(s => (s.id !== null ? [s.k2] : []))))
  for (const arm of ['path', 'query_pk', 'third_tenant_query_pk', 'write_readback'])
    assert.ok(arms.has(`bound:${arm}`), `no real tenancy TP binds through the k2 ${arm} arm`)
})
