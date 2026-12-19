// QA bug hunt a51aed10e: runRepairMerge must not block the dispatcher's run loop. Real-process loopback: a fake
// merge-batch.mjs / merge-stream.sh child sleeps while a dispatcher-side timer keeps firing, and the async verdict
// and exit mapping match the old blocking spawnSync path parsed by the same producers.

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Mod = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Mod
const mergeSpawn = await load('scripts/lib/kovo-dispatch-merge-spawn.mts')
const results = await load('scripts/lib/kovo-dispatch-results.mjs')

const FAKE_BATCH = `
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
const branch = process.argv[2]
const raw = process.env.KOVO_MERGE_LOCK_TOKEN
let held = false
if (raw) {
  const t = JSON.parse(raw)
  const owner = JSON.parse(readFileSync(join(t.lockDir, 'owner.json'), 'utf8'))
  held = owner.pid === t.pid && owner.nonce === t.nonce
}
if (process.env.FAKE_HELD_OUT) writeFileSync(process.env.FAKE_HELD_OUT, String(held))
setTimeout(() => {
  const verdict = process.env.FAKE_VERDICT
  if (verdict === 'CRASH') {
    process.stderr.write('merge-batch: fatal: boom\\n')
    process.exit(3)
  }
  const row = { branch, status: verdict, sha: 'c'.repeat(40), note: 'fake gate' }
  process.stdout.write('merge-batch: progress\\n' + JSON.stringify({ results: [row] }) + '\\n')
  process.exit(verdict === 'MERGED' ? 0 : 1)
}, 300)
`

function fixture() {
  const dir = mkdtempSync(join(tmpdir(), 'repair-merge-nonblocking-'))
  mkdirSync(join(dir, 'scripts'))
  writeFileSync(join(dir, 'scripts', 'merge-batch.mjs'), FAKE_BATCH)
  writeFileSync(
    join(dir, 'scripts', 'merge-stream.sh'),
    'sleep 0.3\necho "merge-stream: MERGED $1"\n',
  )
  const { KOVO_MERGE_LOCK_TOKEN: _lease, ...base } = process.env
  const env = { ...base, KOVO_TMPDIR: join(dir, 'kt') }
  return { dir, env, cleanup: () => rmSync(dir, { recursive: true, force: true }) }
}

/** Await `p` while a 10ms dispatcher-side interval runs; returns the result and how often the timer fired. */
async function withTicker<T>(p: () => Promise<T>) {
  let ticks = 0
  const timer = setInterval(() => (ticks += 1), 10)
  try {
    const value = await p()
    return { value, ticks }
  } finally {
    clearInterval(timer)
  }
}

/** The pre-fix blocking path: spawnSync the same command, parsed by the same merge-batch producer. */
function syncBatchVerdict(dir: string, env: Record<string, string | undefined>, branch: string) {
  const cmd = results.buildMergeBatchCommand([branch])
  const r = spawnSync(process.execPath, cmd.slice(1), {
    cwd: dir,
    env,
    encoding: 'utf8',
    maxBuffer: 64 << 20,
  })
  return results.parseMergeBatchResult(r, [branch])[branch]
}

describe('runRepairMerge runs its merge child off the dispatcher loop (QA bug hunt a51aed10e)', () => {
  for (const verdict of ['MERGED', 'GATE_FAILED', 'CRASH']) {
    it(`merge-batch ${verdict}: timer keeps firing, lease reaches the child, verdict matches the sync path`, async () => {
      const { dir, env, cleanup } = fixture()
      try {
        const heldOut = join(dir, 'held.txt')
        const caseEnv = { ...env, FAKE_VERDICT: verdict, FAKE_HELD_OUT: heldOut }
        const lockDir = join(dir, 'merge.lock')
        const { value: out, ticks } = await withTicker(() =>
          mergeSpawn.runRepairMerge('agents/r', {
            repoRoot: dir,
            lockDir,
            env: caseEnv,
            requireBatch: true,
          }),
        )
        assert.ok(ticks >= 5, `dispatcher timer fired while merge-batch ran (${ticks})`)
        assert.equal(
          readFileSync(heldOut, 'utf8'),
          'true',
          'the child proves it acts under the live lease',
        )
        assert.equal(existsSync(lockDir), false, 'lock released after the async child')
        const { FAKE_HELD_OUT: _h, ...syncEnv } = caseEnv
        assert.deepEqual(out, syncBatchVerdict(dir, syncEnv, 'agents/r'))
        const exit = { MERGED: 0, GATE_FAILED: 1, CRASH: 3 }[verdict]
        assert.equal(out.exit, exit)
      } finally {
        cleanup()
      }
    })
  }

  it('merge-stream default path: timer keeps firing and the outcome matches runMergeStream (sync)', async () => {
    const { dir, env, cleanup } = fixture()
    try {
      const deps = { repoRoot: dir, lockDir: join(dir, 'merge.lock'), env }
      const { value: out, ticks } = await withTicker(() =>
        mergeSpawn.runRepairMerge('agents/s', deps),
      )
      assert.ok(ticks >= 5, `dispatcher timer fired while merge-stream ran (${ticks})`)
      assert.deepEqual(out, results.runMergeStream('agents/s', { repoRoot: dir, env }))
      assert.deepEqual(out, { exit: 0, status: 'MERGED', line: 'merge-stream: MERGED agents/s' })
    } finally {
      cleanup()
    }
  })

  it('spawnCollect fails an over-maxBuffer child exactly like spawnSync (ENOBUFS, SIGTERM)', async () => {
    const args = ['-e', "process.stdout.write('x'.repeat(5000)); setTimeout(() => {}, 2000)"]
    const sync = spawnSync(process.execPath, args, { encoding: 'utf8', maxBuffer: 1000 })
    const r = await mergeSpawn.spawnCollect(process.execPath, args, {
      env: process.env,
      maxBuffer: 1000,
    })
    const shape = (x: Mod) => ({ status: x.status, signal: x.signal, code: x.error?.code })
    assert.deepEqual(shape(r), shape(sync))
    assert.deepEqual(shape(r), { status: null, signal: 'SIGTERM', code: 'ENOBUFS' })
  })
})
