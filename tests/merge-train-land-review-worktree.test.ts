/**
 * The land-time R3-05 review worktree (`reviewLandingTip`) never outlives its merge-batch: a SIGKILLed or SIGTERMed
 * process whose `finally` never ran leaves an owner-pid-locked worktree that the next land review sweeps; a review
 * that finishes removes its own worktree and passes its verdict through unchanged. Real processes, real git.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { reviewLandingTip } from '../scripts/lib/merge-train-kernel-review.mts'
import { makeFixtureRepo } from './helpers/git-fixture-template.ts'

const MODULE = pathToFileURL(
  join(import.meta.dirname, '../scripts/lib/merge-train-kernel-review.mts'),
).href

/** Start a land review in a child that prints its worktree and hangs in review; resolves once the path is printed. */
function hungReview(repo: string, env: NodeJS.ProcessEnv) {
  const src = [
    `import { reviewLandingTip } from ${JSON.stringify(MODULE)}`,
    `await reviewLandingTip({ repo: ${JSON.stringify(repo)}, base: 'HEAD', tip: 'HEAD', review: wt => {`,
    "  process.stdout.write(wt + '\\n'); setInterval(() => {}, 1 << 30); return new Promise(() => {})",
    '} })',
  ].join('\n')
  const child = spawn(process.execPath, ['--input-type=module', '-e', src], {
    env,
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  const exited = new Promise<NodeJS.Signals | null>(r => child.once('exit', (_c, sig) => r(sig)))
  const wt = new Promise<string>((res, rej) => {
    let out = ''
    child.stdout.on('data', (d: Buffer) => {
      out += d.toString()
      if (out.includes('\n')) res(out.split('\n')[0]!)
    })
    child.once('exit', code => rej(new Error(`child exited ${code} before review started`)))
  })
  return { child, wt, exited }
}

test('a killed land review leaks no worktree: the next land review sweeps it', async () => {
  const root = mkdtempSync(join(resolveKovoTmpDir(), 'land-review-wt-test-'))
  const saved = process.env.KOVO_TMPDIR
  try {
    const { repo } = makeFixtureRepo('initial-commit', { repo: join(root, 'repo') })
    process.env.KOVO_TMPDIR = join(root, 'tmp')
    const env = { ...process.env }

    const killed: string[] = []
    for (const sig of ['SIGKILL', 'SIGTERM'] as const) {
      const h = hungReview(repo, env)
      const wt = await h.wt
      assert.ok(existsSync(wt), 'review runs in its worktree')
      h.child.kill(sig)
      assert.equal(await h.exited, sig)
      assert.ok(existsSync(wt), `${sig}: finally never ran, worktree left behind`)
      killed.push(wt)
    }

    let seen = ''
    const verdict = await reviewLandingTip({
      repo,
      base: 'HEAD',
      tip: 'HEAD',
      review: wt => {
        seen = wt
        for (const k of killed) assert.ok(!existsSync(k), `dead owner's worktree swept: ${k}`)
        return { kind: 'pass', ok: true, note: '' }
      },
    })
    assert.deepEqual(verdict, { kind: 'pass', ok: true, note: '' })
    assert.ok(seen && !existsSync(seen), 'own worktree removed after review')
    assert.ok(!existsSync(join(repo, '.git', 'worktrees')), 'every registration pruned')

    const bad = await reviewLandingTip({
      repo,
      base: 'HEAD',
      tip: 'no-such-rev',
      review: () => ({ kind: 'pass', ok: true, note: '' }),
    })
    assert.equal(bad.kind, 'infra_fault')
    assert.match(bad.note, /^landing-tip worktree failed: worktree add failed/)
  } finally {
    if (saved === undefined) delete process.env.KOVO_TMPDIR
    else process.env.KOVO_TMPDIR = saved
    rmSync(root, { recursive: true, force: true })
  }
})
