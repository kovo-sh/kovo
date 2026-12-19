/**
 * @kernel
 * OB-W2A prep 8: standalone parity of the k2 PRG leg (`prgObjectLeg`, `object-binding-prg-legs.ts`) with the legacy
 * server-rendered PRG bindings (`prgHtmlReadBinding` / `prgHtmlWriteBinding`, `tenancy-created-id.ts`), over the whole
 * tenancy parity corpus.
 *
 * Every corpus case is replayed through the live canary in a worker whose canary -> created-id import is the test spy
 * (`helpers/prg-leg-spy-hooks.ts`). On each `createdObjectBinding` call the spy records the legacy PRG decision (a
 * write's after-read `holds` included) beside the k2 leg replayed STANDALONE over one sealed view of the same facts:
 * started from the legacy PRG id when legacy bound one, else from EVERY segment of the create's sealed `Location` (an
 * adversarial start). The gate asserts:
 *   1. 0 lost PRG TPs: every pinned real tenancy TP confirms, and every one whose legacy PRG binding bound an id binds
 *      that same id through the k2 leg (the read path, owner query pair, third-tenant query pk and write arms included);
 *   2. 0 promoted PRG FPs: across every corpus replay (TP and FP, first and second pass) the k2 leg binds no node where
 *      the legacy PRG binding refused, and never a node other than the legacy id;
 *   3. every k2 PRG arm is exercised by >= 1 real TP (the gate never passes on an unexercised arm).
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
  `${s.cls} ${s.mode}${s.peer ? ' (peer)' : ''} legacy=${s.legacy?.id ?? '-'} k2=${s.k2} start=${s.start ?? '-'}`
const replay = replayShadows()

test('OB-W2A prep 8 PRG parity: every real tenancy TP the legacy PRG binding binds keeps its id through the k2 leg (0 lost)', async () => {
  const { tp } = await replay
  assert.ok(tp.length > 0, 'no real tenancy TP was replayed')
  assert.deepEqual(
    tp.filter(r => !r.confirmed).map(r => r.id),
    [],
    'every replayed real tenancy TP confirms',
  )
  const prg = tp.filter(r => r.shadows.some(s => s.legacy !== null))
  assert.ok(prg.length > 0, 'no real tenancy TP reached a legacy PRG binding')
  const lost = prg
    .filter(r => r.shadows.some(s => s.legacy !== null && s.cls !== 'same'))
    .map(r => `${r.id}: ${r.shadows.map(tag).join(', ')}`)
  assert.deepEqual(
    lost,
    [],
    `${lost.length} of ${prg.length} real PRG TPs lose their id on the k2 leg`,
  )
})

test('OB-W2A prep 8 PRG parity: no corpus replay binds a node the legacy PRG binding refused (strict 0.0% FP)', async () => {
  const { all } = await replay
  assert.ok(
    all.some(s => s.legacy === null && s.k2 !== 'not_prg'),
    'no legacy-refused PRG flow reached the k2 leg',
  )
  const promoted = all
    .filter(s => s.cls === 'promoted' || s.cls === 'other')
    .map(s => `${s.canary}: ${tag(s)}`)
  assert.deepEqual(
    promoted,
    [],
    `${promoted.length} of ${all.length} PRG shadows promote on the k2 leg`,
  )
})

test('OB-W2A prep 8 PRG parity: every k2 PRG arm binds >= 1 real tenancy TP', async () => {
  const { tp } = await replay
  const arms = new Set(tp.flatMap(r => r.shadows.flatMap(s => (s.cls === 'same' ? [s.k2] : []))))
  for (const arm of ['path', 'query_pk', 'third_tenant_query_pk', 'write_readback'])
    assert.ok(arms.has(`bound:${arm}`), `no real tenancy TP binds through the k2 ${arm} arm`)
})
