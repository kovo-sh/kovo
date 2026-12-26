/**
 * R3-05 post-merge closer preflight runs on what lands (lib/kernel-review-closer-preflight.mts): the landing commit M
 * predates a main tooling fix (its `scripts/worker-gate.sh` is red), main has the fix. The real
 * `scripts/kernel-review-loop.mjs` process with `--recut-from M` runs the pool preflight (fake pool scheduler:
 * `git archive <--base-ref>` + the gate command) at the reviewer's `M..HEAD` replayed onto main, so the fix governs it;
 * the reviewer still works at M (its worktree and the closer branch stay on M). Without `--recut-from`, the same
 * closer is preflighted at stale M and is not approved.
 *
 * Two reviews of parallel landings each record their own true-positive case in the one invariance baseline: the second
 * closer's replay regenerates that file on main (real git, stub generator); a conflict in any other file fails.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { type TestContext, test } from 'node:test'
import { recutCloserOnMain } from '../scripts/lib/post-merge-review-kernel-settle.mts'

const ROOT = resolve(import.meta.dirname, '..')
const LOOP = join(ROOT, 'scripts', 'kernel-review-loop.mjs')
const FAKE_POOL = join(ROOT, 'tests', 'helpers', 'fake-pool-scheduler.mts')
const RID = 'k1-closer-recut-r2'
const BYPASS = `${RID}-fp`
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

/** The reviewer stand-in: pins the FP case at the worktree HEAD with both trailers, then writes APPROVED. */
const DISPATCH = `
import { execFileSync } from 'node:child_process'
import { mkdirSync, writeFileSync } from 'node:fs'
const wt = process.argv[process.argv.indexOf('--worktree') + 1]
for (const dir of ['corpus', 'pin-signatures']) mkdirSync(wt + '/tests/parity/' + dir, { recursive: true })
writeFileSync(wt + '/tests/parity/corpus/${BYPASS}.json', JSON.stringify({ id: '${BYPASS}', side: 'fp', expected: { confirmed: false } }))
writeFileSync(wt + '/tests/parity/pin-signatures/${BYPASS}.json', JSON.stringify({ id: '${BYPASS}', signature: 'sig' }))
execFileSync('git', ['-C', wt, 'add', 'tests/parity'])
const msg = 'test(parity): pin ${BYPASS}\\n\\nReviewed-by: claude-opus-5-6 ${BYPASS}\\nCloses-post-review: ${RID}\\n'
execFileSync('git', ['-C', wt, 'commit', '-q', '-m', msg])
writeFileSync(process.env.KOVO_REDBLUE_VERDICT_FILE, JSON.stringify({ verdict: 'APPROVED', findings: [] }))
`
const CHECK_KERNEL_REVIEW = `
if (process.argv.includes('--list-pending')) {
  console.log(JSON.stringify({ closed: [{ reviewId: '${RID}' }], open: [], window: 'all' }, null, 2))
}
`

function setup(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-closer-recut-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const put = (rel: string, text: string) => {
    mkdirSync(join(repo, rel, '..'), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  mkdirSync(repo)
  git(repo, 'init', '-q', '-b', 'main')
  put('scripts/worker-gate.sh', 'echo "SPAWN-CEILING: stale tooling"; exit 1\n')
  put('scripts/check-kernel-review.ts', CHECK_KERNEL_REVIEW)
  put('tests/kernel-property-fn-fp-fuzzer.test.ts', '')
  put('src/kernel.txt', 'v0\n')
  put('scripts/kernel-manifest.json', '{ "version": 1, "files": ["src/kernel.txt"] }\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'base')
  const base = git(repo, 'rev-parse', 'HEAD')
  put('src/kernel.txt', 'v1\n')
  git(repo, 'commit', '-q', '-am', `kernel change\n\nPost-review: pending ${RID}`)
  const landed = git(repo, 'rev-parse', 'HEAD')
  put('scripts/worker-gate.sh', 'echo "fixed tooling at $(cat src/kernel.txt)"; exit 0\n')
  git(repo, 'commit', '-q', '-am', 'fix(static-checks): tooling fix on main')
  const main = git(repo, 'rev-parse', 'HEAD')
  const wt = join(dir, 'wt')
  git(repo, 'worktree', 'add', '-q', '-b', `agents/r305-close-${RID}`, wt, landed)
  writeFileSync(join(dir, 'dispatch.mjs'), DISPATCH)
  const runLoop = (tag: string, extra: string[]) => {
    const poolLog = join(dir, `${tag}-pool.jsonl`)
    const logDir = join(dir, `${tag}-logs`)
    const argv = [
      '--worktree',
      wt,
      '--base',
      base,
      '--bypass-id',
      BYPASS,
      '--review-id',
      RID,
      '--max-rounds',
      '1',
    ]
    argv.push('--max-fuzz-fixes', '0', '--fuzz-attested', landed, '--log-dir', logDir, ...extra)
    const r = spawnSync(process.execPath, [LOOP, ...argv], {
      cwd: wt,
      encoding: 'utf8',
      env: {
        ...GIT_ENV,
        HOME: dir,
        KOVO_CYBER_ENV_FILE: join(dir, 'absent-cyber.env'),
        KOVO_REDBLUE_DISPATCH_BIN: join(dir, 'dispatch.mjs'),
        KOVO_R305_POOL_SCHEDULER_BIN: FAKE_POOL,
        KOVO_FAKE_POOL_LOG: poolLog,
      },
    })
    const execs = readFileSync(poolLog, 'utf8')
      .split('\n')
      .filter(Boolean)
      .map(l => JSON.parse(l) as string[])
      .filter(a => a[0] === 'remote-exec')
    const preflightLog = readFileSync(join(logDir, 'preflight-r1.log'), 'utf8')
    return { r, execs, preflightLog }
  }
  return { repo, wt, landed, main, git, runLoop }
}

test('--recut-from M: the closer preflight runs on M..HEAD recut onto main, the review stays at M', t => {
  const { repo, wt, landed, main, git, runLoop } = setup(t)
  const { r, execs, preflightLog } = runLoop('recut', ['--recut-from', landed])
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  assert.match(r.stdout, /DONE status=approved exit=0/)
  assert.equal(execs.length, 1)
  const at = execs[0]![execs[0]!.indexOf('--base-ref') + 1]!
  // The gated tip is the reviewer's pin commit replayed onto the current main tip (the tooling fix governs it).
  assert.equal(git(repo, 'rev-parse', `${at}^`), main)
  assert.match(git(repo, 'log', '-1', '--format=%B', at), new RegExp(`Closes-post-review: ${RID}`))
  assert.match(preflightLog, /fixed tooling at v1/)
  assert.match(execs[0]!.join(' '), new RegExp(`KOVO_GATE_BASE_REF='${main}'`))
  // The review itself stays at M: the worktree and the closer branch are M + the reviewer's commit, never moved.
  assert.equal(git(wt, 'rev-parse', 'HEAD^'), landed)
  assert.equal(git(repo, 'rev-parse', `agents/r305-close-${RID}^`), landed)
  assert.equal(git(repo, 'for-each-ref', 'refs/heads/kovo-r305-preflight/'), '')
})

test('without --recut-from the same closer is preflighted at stale M and is not approved', t => {
  const { repo, landed, git, runLoop } = setup(t)
  const { r, execs, preflightLog } = runLoop('stale', [])
  assert.equal(r.status, 1, `${r.stdout}\n${r.stderr}`)
  assert.match(r.stdout, /DONE status=exhausted/)
  const at = execs[0]![execs[0]!.indexOf('--base-ref') + 1]!
  assert.equal(git(repo, 'rev-parse', `${at}^`), landed)
  assert.match(preflightLog, /SPAWN-CEILING: stale tooling/)
})

const BASELINE = 'scripts/tp-invariance-baseline.json'
/** `--update-baseline` stand-in: one recorded cell per corpus case of the tree it runs in. */
const RECORD_CELLS = `
const fs = require('node:fs')
const ids = fs.readdirSync('tests/parity/corpus').map(f => f.replace('.json', '')).sort()
fs.writeFileSync('${BASELINE}', JSON.stringify({ fn: ids }, null, 2) + '\\n')
`

/** main holds closer A (its case + cell); closer B, cut at the same landing M, adds its own case, then its cell. */
function parallelClosers(t: TestContext, bAlsoEdits: string | null) {
  const { repo, landed, git } = setup(t)
  const pin = (id: string) => {
    mkdirSync(join(repo, 'tests/parity/corpus'), { recursive: true })
    writeFileSync(join(repo, `tests/parity/corpus/${id}.json`), `{ "id": "${id}" }\n`)
  }
  const cells = (ids: string[]) =>
    writeFileSync(join(repo, BASELINE), `${JSON.stringify({ fn: ids }, null, 2)}\n`)
  const commit = (message: string) => {
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', message)
  }
  git(repo, 'checkout', '-q', '-b', 'agents/closer-b', landed)
  pin('b-tp')
  if (bAlsoEdits !== null) writeFileSync(join(repo, 'src/kernel.txt'), `${bAlsoEdits}\n`)
  commit('test(parity): pin b')
  cells(['b-tp'])
  commit('chore(tp-invariance): record b')
  git(repo, 'checkout', '-q', 'main')
  pin('a-tp')
  cells(['a-tp'])
  if (bAlsoEdits !== null) writeFileSync(join(repo, 'src/kernel.txt'), 'main edit\n')
  commit('closer a')
  const stub = (code: string) => JSON.stringify([process.execPath, '-e', code])
  const env = {
    ...GIT_ENV,
    HOME: join(repo, '..'),
    KOVO_MANIFEST_TP_INVARIANCE_REGEN_CMD: stub(RECORD_CELLS),
    KOVO_MANIFEST_TP_INVARIANCE_CHECK_CMD: stub(''),
  }
  return {
    repo,
    git,
    recut: () => recutCloserOnMain({ repoDir: repo, env }, 'agents/closer-b', landed),
  }
}

test('a second closer replays past the shared invariance baseline with both cases recorded', t => {
  const { repo, git, recut } = parallelClosers(t, null)
  const main = git(repo, 'rev-parse', 'main')
  const r = recut()
  assert.ok(r.kind === 'recut', JSON.stringify(r))
  assert.equal(git(repo, 'rev-parse', 'agents/closer-b~2'), main)
  const recorded = JSON.parse(git(repo, 'show', `agents/closer-b:${BASELINE}`)) as { fn: string[] }
  assert.deepEqual(recorded.fn, ['a-tp', 'b-tp'])
  assert.deepEqual(git(repo, 'log', '--format=%s', 'main..agents/closer-b').split('\n'), [
    'chore(tp-invariance): record b',
    'test(parity): pin b',
  ])
})

test('a replay conflict outside the generated files fails and moves nothing', t => {
  const { repo, git, recut } = parallelClosers(t, 'b edit')
  const before = git(repo, 'rev-parse', 'agents/closer-b')
  const r = recut()
  assert.ok(r.kind === 'failed', JSON.stringify(r))
  assert.match(r.detail, /conflict in src\/kernel\.txt$/)
  assert.equal(git(repo, 'rev-parse', 'agents/closer-b'), before)
})
