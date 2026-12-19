/**
 * QA bug-hunt 77b38ef76 (proof 2): a dispatch parked on `--after-branch` must branch its job from main as it is AFTER
 * the wait (the after-branch's landing included), not from the base sha computed before parking. Hermetic: temp repo
 * + KOVO_STATE_DIR, the real `runKovoDispatch` entry with an injected runBatch (no worker spawns).
 */
import { it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const kd = (await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')).href)) as {
  runKovoDispatch(argv: string[], deps: Record<string, unknown>): Promise<number>
}
const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))

it(
  'the job base is recomputed from main after the --after-branch wait',
  { timeout: 20_000 },
  async () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-after-fresh-base-')))
    roots.push(root)
    const repo = join(root, 'repo')
    mkdirSync(join(repo, 'scripts'), { recursive: true })
    const git = (...a: string[]) =>
      execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
        encoding: 'utf8',
      }).trim()
    git('init', '-q', '-b', 'main')
    writeFileSync(join(repo, 'README.md'), 'x\n')
    writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
    git('add', '-A')
    git('commit', '-q', '-m', 'init')
    git('switch', '-q', '-c', 'agents/up')
    writeFileSync(join(repo, 'up.txt'), 'up\n')
    git('add', '-A')
    git('commit', '-q', '-m', 'work up')
    git('switch', '-q', 'main')
    const staleBase = git('rev-parse', 'HEAD')
    const brief = join(root, 'brief.md')
    writeFileSync(brief, 'Summarize the dispatcher log format for the activity panel.\n')
    const state = join(root, 'state')
    let err = ''
    const batches: unknown[] = []
    const argv = ['--stream', 'down', '--prompt-file', brief, '--mode', 'research']
    const running = kd.runKovoDispatch(
      [...argv, '--after-branch', 'agents/up', '--queue-poll-ms', '30'],
      {
        env: {
          ...process.env,
          KOVO_POOL_OFF: '1',
          CI: '',
          KOVO_STATE_DIR: state,
          KOVO_GATE_STATE_DIR: state,
        },
        cwd: repo,
        stdout: { write: () => true },
        stderr: { write: (c: string) => ((err += c), true) },
        runBatch: async (opts: unknown) => (batches.push(opts), { jobs: [] }),
        readUsageQuota: () => null,
      },
    )
    const deadline = Date.now() + 8000
    while (!/QUEUE_WAIT reason="branch:agents\/up\(not_on_main\)"/.test(err)) {
      assert.ok(Date.now() < deadline, `never parked:\n${err}`)
      await sleep(15)
    }
    git('merge', '-q', '--no-ff', '-m', 'Merge agents/up (merge batch)', 'agents/up')
    const freshBase = git('rev-parse', 'HEAD')
    await running
    assert.match(err, /QUEUE_READY waited_s=\d+/)
    const start = err.split('\n').find(l => l.startsWith('[kovo-dispatch] start ')) ?? ''
    assert.match(start, new RegExp(` base=${freshBase.slice(0, 8)} `), err)
    assert.doesNotMatch(start, new RegExp(` base=${staleBase.slice(0, 8)} `))
    assert.equal(batches.length, 1, 'the job ran once, after the wait')
  },
)
