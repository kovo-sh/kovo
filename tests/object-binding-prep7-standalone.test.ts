/**
 * @kernel
 * OB-W2A prep 7: standalone parity of the bound-object selector (`selectBoundObjectLeg`) with the legacy anchor binding
 * (nested-entity ancestor / minted FK promotion and `roundParentMinted`), over the whole tenancy parity corpus.
 *
 * Every corpus case is replayed through the live canary in a worker whose canary -> graph-binding and graph-binding ->
 * legs imports are the test spies (`helpers/bound-leg-spy-hooks.ts`). Each selector call is replayed STANDALONE: started
 * from the innermost canary record the legacy anchor binding saw (or its fallback id), never from the id it picked,
 * and classified against the legacy node (`same` / `vetoed` / `other`). The gate asserts:
 *   1. 0 lost TPs: every pinned real tenancy TP confirms, and every one that reaches the selector selects its legacy
 *      node standalone (both nested-entity TP pins included);
 *   2. 0 promoted objects: across every corpus replay (TP and FP, first and second pass) no standalone selection names
 *      an object other than the legacy node, so an exclusive cutover onto the selector buys no FP;
 *   3. the nested-entity FP pins and the `roundParentMinted` bypass pins reach the selector and never promote.
 */
import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { Worker } from 'node:worker_threads'
import type { RecordedSelection } from './helpers/bound-leg-spy.ts'

interface TpRow {
  readonly id: string
  readonly confirmed: boolean
  readonly selections: readonly RecordedSelection[]
}
interface Replay {
  readonly tp: readonly TpRow[]
  readonly all: readonly RecordedSelection[]
}

/** Replays every pinned tenancy TP case by case, then every corpus replay chunk, recording each selector call. */
function replayStandalone(): Promise<Replay> {
  const boot = `const { parentPort, workerData } = require('node:worker_threads')
import(workerData.hooks).then(() => Promise.all([import(workerData.spy), import(workerData.parity)])).then(([spy, parity]) => {
  const tp = parity.tenancyTpReplays().map(({ id, replay }) => {
    spy.takeBoundLegSelections()
    const confirmed = replay()
    return { id, confirmed, selections: spy.takeBoundLegSelections() }
  })
  spy.takeBoundLegSelections()
  for (let chunk = 0; parity.replayParityChunk(chunk).length > 0; chunk++);
  parentPort.postMessage({ tp, all: spy.takeBoundLegSelections() })
})`
  const worker = new Worker(boot, {
    eval: true,
    execArgv: [],
    workerData: {
      hooks: new URL('./helpers/bound-leg-spy-hooks.ts', import.meta.url).href,
      spy: new URL('./helpers/bound-leg-spy.ts', import.meta.url).href,
      parity: new URL('./kernel-parity-pin.test.ts', import.meta.url).href,
    },
  })
  return new Promise<Replay>((resolveReplay, reject) => {
    worker.once('message', (r: Replay) => resolveReplay(r))
    worker.once('error', reject)
    worker.once('exit', code =>
      reject(new Error(`standalone replay worker exited with code ${code}`)),
    )
  }).finally(() => worker.terminate())
}

const CORPUS_DIR = join(import.meta.dirname, 'parity', 'corpus')
const NESTED_TP = ['r305-nested-entity-ancestor-id-tp', 'r305-nested-entity-minted-fk-tp']
const BYPASS_FP = [
  'r305-nested-entity-cross-record-fk-fp',
  'r305-nested-entity-forged-fk-fp',
  'r305-nested-entity-minted-fk-parent-listing-fp',
  'r305-nested-entity-read-anchor-fk-fp',
  'r305-nested-entity-sibling-fk-public-anchor-fp',
  'r305-c10v11-parent-fk-unissued-or-shared-fp',
  'r305-c10v11-review-fk-echo-not-parent-mint-fp',
  'r305-c10v11-review-pre-anchor-parent-mutation-fp',
  'r305-c10v11-review-public-parent-mint-fp',
  'r305-c10v11-review-public-settings-readback-fp',
  'r305-c10v11-review-small-int-cross-collection-fp',
]

/** The victim canary a corpus case plants (the first canary token its exchanges carry). */
function canaryOf(id: string): string {
  const files = readdirSync(CORPUS_DIR).filter(f => f === `${id}.json`)
  assert.equal(files.length, 1, `${id}: corpus case`)
  const hit = /kovo_tc_[A-Za-z0-9_]+/.exec(readFileSync(join(CORPUS_DIR, files[0]!), 'utf8'))
  assert.ok(hit !== null, `${id}: no canary token`)
  return hit[0]
}

const tag = (s: RecordedSelection): string => `${s.standalone.cls} ${s.standalone.outcome}`
const replay = replayStandalone()

test('OB-W2A prep 7 standalone: every real tenancy TP that reaches the selector selects its legacy node (0 lost)', async () => {
  const { tp } = await replay
  assert.ok(tp.length > 0, 'no real tenancy TP was replayed')
  assert.deepEqual(
    tp.filter(r => !r.confirmed).map(r => r.id),
    [],
    'every replayed real tenancy TP confirms',
  )
  const reached = tp.filter(r => r.selections.length > 0)
  const lost = reached
    .filter(r => r.selections.some(s => s.standalone.cls !== 'same'))
    .map(r => `${r.id}: ${r.selections.map(tag).join(', ')}`)
  assert.deepEqual(
    lost,
    [],
    `${lost.length} of ${reached.length} real tenancy TPs lose their node standalone`,
  )
  for (const id of NESTED_TP)
    assert.ok(
      reached.some(r => r.id === id),
      `${id}: the nested-entity TP pin never reached the selector`,
    )
})

test('OB-W2A prep 7 standalone: no corpus replay promotes an object other than the legacy node (strict 0.0% FP)', async () => {
  const { all } = await replay
  assert.ok(all.length > 0, 'no corpus replay reached the bound-object selector')
  const promoted = all
    .filter(s => s.standalone.cls === 'other' || s.standalone.cls === 'unstarted')
    .map(s => `${s.canary}: ${tag(s)}`)
  assert.deepEqual(
    promoted,
    [],
    `${promoted.length} of ${all.length} standalone selections promote`,
  )
})

test('OB-W2A prep 7 standalone: every nested-entity and parent-mint bypass pin reaches the selector and never promotes', async () => {
  const { all } = await replay
  for (const id of BYPASS_FP) {
    const canary = canaryOf(id)
    const calls = all.filter(s => s.canary === canary)
    assert.ok(calls.length > 0, `${id}: never reached the selector`)
    assert.deepEqual(
      calls.filter(s => s.standalone.cls !== 'same' && s.standalone.cls !== 'vetoed').map(tag),
      [],
      `${id}: promotes standalone`,
    )
  }
})
