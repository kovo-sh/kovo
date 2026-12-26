/**
 * @kernel
 * OB-W2A prep 8 / OB-B2: the k2 PRG binding (`prgNodeBinding` over `prgObjectLeg`, `object-binding-prg-legs.ts` +
 * `object-binding-prg-arms.ts`) is the SOLE server-rendered PRG authority (the legacy `prgHtmlReadBinding` /
 * `prgHtmlWriteBinding` are deleted; their pre-cutover parity with this leg was 0 lost / 0 promoted over this corpus).
 *
 * Every corpus case is replayed through the live canary in workers (`helpers/prg-leg-replay.ts`) whose canary -> created-id
 * import is the test spy (`helpers/prg-leg-spy-hooks.ts`). On each PRG-eligible `createdObjectBinding` call the spy records the authoritative
 * k2 PRG binding, the created-object id the canary received, and the k2 leg replayed STANDALONE from every segment of the
 * create's sealed `Location` (an adversarial start). The gate asserts:
 *   1. 0 lost PRG TPs: every pinned real tenancy TP confirms, >= 1 binds through the k2 PRG binding, and every bound
 *      PRG id is exactly the created-object id the canary judged;
 *   2. 0 promoted PRG FPs: across every corpus replay (TP and FP, first and second pass) no adversarial start binds a
 *      node other than the authoritative PRG node (none at all where the PRG binding refused);
 *   3. every k2 PRG arm the corpus pins is exercised by >= 1 real TP (the gate never passes on an unexercised arm).
 */
import assert from 'node:assert/strict'
import { readdirSync } from 'node:fs'
import test, { after, describe } from 'node:test'
import { ModuleWorkerPool, workerFanout } from './helpers/module-worker-pool.ts'
import type { ChunkReplay, TpRow } from './helpers/prg-leg-replay.ts'
import type { PrgShadow } from './helpers/prg-leg-spy.ts'

const REPLAY_MODULE = new URL('./helpers/prg-leg-replay.ts', import.meta.url).href

/** Every pinned tenancy TP replayed case by case, on its own worker. */
async function replayTps(): Promise<readonly TpRow[]> {
  const pool = new ModuleWorkerPool<null, readonly TpRow[]>(REPLAY_MODULE, 'replayPrgTps')
  try {
    return await pool.run(null, new AbortController().signal)
  } finally {
    await pool.close()
  }
}

const tag = (s: PrgShadow): string =>
  `${s.mode}${s.peer ? ' (peer)' : ''} k2=${s.k2} id=${s.id ?? '-'} made=${s.made ?? '-'} rogue=${s.rogue.join('|') || '-'}`
const tpReplay = replayTps()

test('OB-B2 PRG parity: every real tenancy TP confirms and every bound PRG id is the created-object id judged (0 lost)', async () => {
  const tp = await tpReplay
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

/**
 * The whole-corpus replay is CPU-bound and grows with the corpus, so each fixed-size `replayParityChunk` is its own test
 * with its own `--test-timeout` budget (as in `kernel-parity-pin.test.ts`). The corpus file count bounds the chunk count
 * from above; the replay of the chunk past that bound must be empty, so a smaller harness chunk size fails loudly.
 */
const CHUNK_SIZE = 256
const corpusFiles = readdirSync(new URL('./parity/corpus/', import.meta.url)).length
const chunkCount = Math.ceil(corpusFiles / CHUNK_SIZE)
const corpusShadows: PrgShadow[] = []

describe('OB-B2 PRG parity: corpus replay', { concurrency: workerFanout() }, () => {
  const pool = new ModuleWorkerPool<number, ChunkReplay>(REPLAY_MODULE, 'replayPrgChunk')
  after(() => pool.close())
  for (let chunk = 0; chunk < chunkCount; chunk++) {
    test(`no adversarial PRG start binds a node beside the authoritative PRG binding (strict 0.0% FP, chunk ${chunk + 1}/${chunkCount})`, async t => {
      const { shadows } = await pool.run(chunk, t.signal)
      corpusShadows.push(...shadows)
      const promoted = shadows
        .filter(s => s.rogue.length > 0)
        .map(s => `${s.canary}: ${tag(s)} (${s.probe})`)
      assert.deepEqual(
        promoted,
        [],
        `${promoted.length} of ${shadows.length} PRG calls promote a rogue node`,
      )
    })
  }
  test('the chunks cover the whole corpus', async t => {
    assert.equal((await pool.run(chunkCount, t.signal)).cases, 0, 'corpus cases left unreplayed')
  })
})

test('OB-B2 PRG parity: the corpus replay reaches refused PRG flows (non-vacuous)', () => {
  assert.ok(
    corpusShadows.some(s => s.id === null && s.k2 !== 'not_prg'),
    'no refused PRG flow reached the k2 leg',
  )
})

test('OB-B2 PRG parity: every pinned k2 PRG arm binds >= 1 real tenancy TP', async () => {
  const tp = await tpReplay
  const arms = new Set(tp.flatMap(r => r.shadows.flatMap(s => (s.id !== null ? [s.k2] : []))))
  for (const arm of ['path_swap', 'query_selector', 'write_readback'])
    assert.ok(arms.has(`bound:${arm}`), `no real tenancy TP binds through the k2 ${arm} arm`)
})
