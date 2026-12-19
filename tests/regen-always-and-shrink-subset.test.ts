// ENQUEUE-AUTOFIX-ATTEST: the derived baselines are rebuilt ONLY by the merge train on its composed tip
// (merge-train-generated-reset.mts), never at enqueue: a `--no-pre-enqueue-check` job with stale entries gets no bot
// commit and its generator never runs. A rotated runtime-cycle string is the same member for the train's shrink-only
// fence, not growth. Hermetic temp git repos and the real job-done entry point; generators are argv stubs.
import { describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { readDispatchRejections } from '../scripts/lib/merge-queue-silent-failures.mts'
import { preEnqueueCheckJob } from '../scripts/lib/pre-enqueue-check.mts'
import { ratchetRegenVerdict } from '../scripts/lib/ratchet-regen-fence.mts'

const UNWIRED = 'scripts/unwired-baseline.json'
const json = (v: unknown) => `${JSON.stringify(v, null, 2)}\n`
const unwired = (exports: string[], cycles: string[] = []) =>
  json({ version: 1, allowedCycles: cycles, keepUnwired: [], baselinedExports: exports })
const node = (src: string) => JSON.stringify([process.execPath, '-e', src])
type Files = Record<string, string>
function repoFixture(t: TestContext, main: Files) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-regen-subset-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  const env: Record<string, string | undefined> = {
    ...process.env,
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t.local',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_TMPDIR: join(dir, 'kovo-tmp'),
    KOVO_GATE_STATE_DIR: join(dir, 'gate-state'),
  }
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, encoding: 'utf8', env }).trim()
  const commit = (files: Files, msg: string) => {
    for (const [f, body] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), body)
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  commit(main, 'base')
  const branch = (name: string, files: Files) => {
    git('checkout', '-q', '-b', `agents/${name}`, 'main')
    const tip = commit(files, name)
    git('checkout', '-q', 'main')
    return tip
  }
  const gitDep = (cwd: string, args: string[]) => {
    const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8', env })
    return { code: r.status ?? 1, stdout: (r.stdout ?? '').trim() }
  }
  const ledger = () => readDispatchRejections(env.KOVO_GATE_STATE_DIR!, Date.now()).list
  return { repo, env, git, branch, gitDep, ledger }
}
const exportsOf = (n: number) => Array.from({ length: n }, (_, i) => `src/server/s${i}.ts::f`)
const SRC = { 'src/server/a.ts': 'export const a = 1\n' }

describe('the derived baselines are never rebuilt at enqueue', { concurrency: 1 }, () => {
  it('a --no-pre-enqueue-check job with 13 stale unwired entries gets no bot commit; the generator never runs', t => {
    const kept = 'src/server/keep.ts::k'
    const f = repoFixture(t, { ...SRC, [UNWIRED]: unwired([...exportsOf(13), kept].sort()) })
    const tip = f.branch('nocheck', { 'src/server/a.ts': 'export const a = 2\n' })
    const marker = join(f.repo, '..', 'unwired-regen-ran')
    const lines: string[] = []
    const r = preEnqueueCheckJob(
      { stream: 'nocheck', branch: 'agents/nocheck', localWorktree: null, noPreEnqueueCheck: true },
      {
        repoRoot: f.repo,
        git: f.gitDep,
        say: l => lines.push(l),
        env: {
          ...f.env,
          KOVO_MANIFEST_UNWIRED_REGEN_CMD: node(
            `require('fs').writeFileSync(${JSON.stringify(marker)}, 'x')`,
          ),
        },
      },
    )
    const log = lines.join('\n')
    assert.match(log, /^ENQUEUE_AUTOFIX branch=agents\/nocheck result=clean /m, log)
    assert.match(log, /PRE_ENQUEUE_CHECK job=nocheck .*skipped=disabled/, log)
    assert.equal(r.ok, true)
    assert.equal(f.git('rev-parse', 'agents/nocheck'), tip, 'the train is the one regen path')
    assert.equal(existsSync(marker), false, 'the unwired generator never ran at enqueue')
    assert.deepEqual(f.ledger(), [], 'nothing ledgered')
  })
})

describe('runtime-cycle members compare as cycles, not strings', () => {
  const XYZ = 'src/x.ts -> src/y.ts -> src/z.ts -> src/x.ts'
  const YZX = 'src/y.ts -> src/z.ts -> src/x.ts -> src/y.ts'
  const XZY = 'src/x.ts -> src/z.ts -> src/y.ts -> src/x.ts'

  it('a rotated cycle string is not growth; a reversed one is', () => {
    const pre = unwired(['src/a.ts::f'], [XYZ])
    assert.deepEqual(ratchetRegenVerdict(unwired([], [YZX]), pre, pre), { kind: 'shrink-only' })
    assert.equal(ratchetRegenVerdict(unwired([], [XZY]), pre, pre).kind, 'growth')
  })
})
