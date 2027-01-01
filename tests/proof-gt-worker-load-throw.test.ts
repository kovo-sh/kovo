/**
 * A candidate tree whose kernel-bearing replay module throws at load is the replayed subject throwing:
 * `replayCassettesParallel` rejects with ProofGtKernelThrew (scripts/proof-gt-replay.mts exit 2) both in-process
 * (< 16 cassettes) and from forked replay processes; a missing module stays a host fault (exit 75), never a verdict.
 */
import assert from 'node:assert/strict'
import { copyFileSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const LIB = fileURLToPath(new URL('../scripts/lib/', import.meta.url))
const COPIED = [
  'proof-gt-replay-worker.mts',
  'proof-gt-cassette-stream.mts',
  'proof-gt-pair-accounting.mts',
  'proof-gt-replay-delta.mts',
]

async function replayWith(stub: string | null, records: number): Promise<unknown> {
  const dir = mkdtempSync(join(tmpdir(), 'proof-gt-load-throw-'))
  try {
    for (const f of COPIED) copyFileSync(join(LIB, f), join(dir, f))
    if (stub !== null) writeFileSync(join(dir, 'proof-gt-cassette.mts'), stub)
    const bundle = join(dir, 'bundle.jsonl')
    writeFileSync(
      bundle,
      Array.from({ length: records }, (_, i) => JSON.stringify({ caseId: `c${i}` })).join('\n') +
        '\n',
    )
    const mod = (await import(join(dir, 'proof-gt-replay-worker.mts'))) as {
      replayCassettesParallel: (p: string, jobs: number, s: unknown) => Promise<unknown>
      ProofGtKernelThrew: new () => Error
    }
    return await mod.replayCassettesParallel(bundle, 2, {}).then(
      () => assert.fail('replay should reject'),
      (err: unknown) => ({ err, Threw: mod.ProofGtKernelThrew }),
    )
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

const THROWING =
  "throw new Error('candidate kernel load boom')\nexport const replayCassetteRecord = null\n"

for (const records of [3, 20]) {
  test(`load throw in candidate code is ProofGtKernelThrew (${records} cassettes)`, async () => {
    const { err, Threw } = (await replayWith(THROWING, records)) as { err: Error; Threw: Function }
    assert.ok(err instanceof Threw, `expected ProofGtKernelThrew, got ${err}`)
    assert.match(err.message, /candidate kernel load boom/)
  })
}

test('a missing replay module stays a host fault', async () => {
  const { err, Threw } = (await replayWith(null, 3)) as { err: Error; Threw: Function }
  assert.ok(!(err instanceof Threw))
  assert.equal((err as { code?: string }).code, 'ERR_MODULE_NOT_FOUND')
})
