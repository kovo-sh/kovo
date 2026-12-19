/**
 * `scripts/bl-baseline-daily-green.mts`: the pure strict shrink-only diff (`no_change | regression | shrink`) and the
 * real CLI end to end over a throwaway git fixture (bare `origin` + clone). The fixture's
 * `scripts/check-bl-heuristic-ratchet.mts` delegates to the REAL ratchet `main()` (which scans its cwd, the greening
 * worktree), and the enqueue is the real `merge-train-queue.mjs enqueue` writing into a hermetic `--state-dir`.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  BL_HEURISTIC_BASELINE_SCHEMA,
  formatBlHeuristicBaseline,
} from '../scripts/lib/bl-baseline-format.mts'
import type { BlHeuristicBaseline } from '../scripts/lib/bl-audit-debt.mts'
import { computeStrictBaselineShrink } from '../scripts/bl-baseline-daily-green.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(ROOT, 'scripts', 'bl-baseline-daily-green.mts')
const REAL_RATCHET = pathToFileURL(join(ROOT, 'scripts', 'check-bl-heuristic-ratchet.mts')).href
const BASELINE_REL = 'scripts/bl-heuristic-baseline.json'
const BRANCH = 'agents/bl-baseline-daily-green-20261215'
const {
  KOVO_GATE_BASE_REF: _base,
  KOVO_STATE_DIR: _state,
  KOVO_GATE_STATE_DIR: _gateState,
  NODE_TEST_CONTEXT: _ctx,
  ...BASE_ENV
} = process.env
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

type FileCounts = Record<string, number>
/** Baseline over `files` (`<file>: [regexHits, wordlistSets]`) with subdir / total sums that pass integrity. */
function baseline(files: Record<string, [number, number]>): BlHeuristicBaseline {
  const b: BlHeuristicBaseline = {
    schema: BL_HEURISTIC_BASELINE_SCHEMA,
    root: 'src/server',
    total: { regexHits: 0, wordlistSets: 0 },
    subdirs: {},
    files: { regexHits: {} as FileCounts, wordlistSets: {} as FileCounts },
  }
  for (const [file, [rx, wl]] of Object.entries(files)) {
    const sub = file.includes('/') ? file.split('/')[0]! : '<root>'
    const s = (b.subdirs[sub] ??= { regexHits: 0, wordlistSets: 0 })
    s.regexHits += rx
    s.wordlistSets += wl
    b.total.regexHits += rx
    b.total.wordlistSets += wl
    if (rx > 0) b.files.regexHits[file] = rx
    if (wl > 0) b.files.wordlistSets[file] = wl
  }
  return b
}

describe('computeStrictBaselineShrink', () => {
  const before = baseline({ 'hot/a.ts': [2, 0], 'cold/w.ts': [0, 2], 'top.ts': [1, 0] })

  it('reports no_change for an identical count table', () => {
    assert.deepEqual(computeStrictBaselineShrink(before, structuredClone(before)), {
      kind: 'no_change',
    })
  })

  it('lists every strictly dropped file count and the total reduction across both metrics', () => {
    const after = baseline({ 'hot/a.ts': [1, 0], 'cold/w.ts': [0, 1] })
    assert.deepEqual(computeStrictBaselineShrink(before, after), {
      kind: 'shrink',
      totalReduced: 3,
      changedFiles: [
        { file: 'hot/a.ts', metric: 'regexHits', before: 2, after: 1 },
        { file: 'top.ts', metric: 'regexHits', before: 1, after: 0 },
        { file: 'cold/w.ts', metric: 'wordlistSets', before: 2, after: 1 },
      ],
    })
  })

  it('fails closed on a per-file rise even when the subdir and total still shrink', () => {
    const after = baseline({ 'hot/a.ts': [0, 0], 'hot/b.ts': [1, 0], 'cold/w.ts': [0, 2] })
    const v = computeStrictBaselineShrink(before, after)
    assert.equal(v.kind, 'regression')
    assert.ok(v.kind === 'regression')
    assert.deepEqual(v.regressions, [
      { scope: 'file', key: 'hot/b.ts', metric: 'regexHits', before: 0, after: 1 },
    ])
  })

  it('fails closed on subdir, total, and scan-root rises', () => {
    const after = baseline({
      'hot/a.ts': [2, 0],
      'cold/w.ts': [0, 2],
      'top.ts': [1, 0],
      'new/x.ts': [0, 1],
    })
    const v = computeStrictBaselineShrink(before, { ...after, root: 'src' })
    assert.ok(v.kind === 'regression')
    assert.deepEqual(
      v.regressions.map(r => `${r.scope}:${r.key}:${r.metric}`),
      [
        'root:src/server -> src:null',
        'total:total:wordlistSets',
        'subdir:new:wordlistSets',
        'file:new/x.ts:wordlistSets',
      ],
    )
  })
})

// ---- Real-process fixture ----

const RATCHET_SHIM =
  `import { main } from ${JSON.stringify(REAL_RATCHET)}\n` +
  'try {\n  process.exitCode = main(process.argv.slice(2))\n} catch (err) {\n' +
  '  process.stderr.write(`${err.message}\\n`)\n  process.exitCode = err.exitCode ?? 2\n}\n'

function sh(cwd: string, cmd: string, args: string[], env: NodeJS.ProcessEnv) {
  const r = spawnSync(cmd, args, { cwd, env, encoding: 'utf8' })
  assert.equal(r.status, 0, `${cmd} ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}
function write(base: string, rel: string, text: string): void {
  mkdirSync(dirname(join(base, rel)), { recursive: true })
  writeFileSync(join(base, rel), text)
}

interface Fixture {
  readonly repo: string
  readonly state: string
  readonly home: string
  readonly env: NodeJS.ProcessEnv
  git(...args: string[]): string
}
/** origin/main holds `sources` (scan-root-relative) and a committed baseline over `committed` counts. */
function fixture(
  sources: Record<string, string>,
  committed: Record<string, [number, number]>,
): Fixture {
  const root = mkdtempSync(join(tmpdir(), 'bl-daily-green-'))
  dirs.push(root)
  const repo = join(root, 'repo')
  const home = join(root, 'home')
  const state = seedThisHostTrainRecord(join(root, 'state'))
  mkdirSync(home)
  const env: NodeJS.ProcessEnv = {
    ...BASE_ENV,
    HOME: home,
    GIT_AUTHOR_NAME: 'fixture',
    GIT_AUTHOR_EMAIL: 'fixture@example.invalid',
    GIT_COMMITTER_NAME: 'fixture',
    GIT_COMMITTER_EMAIL: 'fixture@example.invalid',
    GIT_CONFIG_NOSYSTEM: '1',
  }
  const git = (...args: string[]) => sh(repo, 'git', args, env)
  sh(root, 'git', ['init', '--quiet', '--bare', '-b', 'main', 'origin.git'], env)
  sh(root, 'git', ['init', '--quiet', '-b', 'main', 'repo'], env)
  write(repo, 'scripts/check-bl-heuristic-ratchet.mts', RATCHET_SHIM)
  for (const [rel, text] of Object.entries(sources)) write(repo, `src/server/${rel}`, text)
  write(repo, BASELINE_REL, formatBlHeuristicBaseline(baseline(committed)))
  git('add', '-A')
  git('commit', '--quiet', '-m', 'fixture')
  git('remote', 'add', 'origin', join(root, 'origin.git'))
  git('push', '--quiet', 'origin', 'main')
  return { repo, state, home, env, git }
}

const SOURCES = {
  'hot/a.ts': 'export const A_RE = /a/\n',
  'cold/w.ts': "export const W = new Set(['x', 'y'])\n",
  'top.ts': 'export const T_RE = /t/\n',
}
/** The committed baseline still allows a second `hot/a.ts` regex line that origin/main deleted. */
const STALE = { 'hot/a.ts': [2, 0], 'cold/w.ts': [0, 1], 'top.ts': [1, 0] } satisfies Record<
  string,
  [number, number]
>

function green(f: Fixture, ...extra: string[]) {
  const args = [
    SCRIPT,
    '--json',
    '--repo-dir',
    f.repo,
    '--state-dir',
    f.state,
    '--branch',
    BRANCH,
    ...extra,
  ]
  const r = spawnSync(process.execPath, args, { cwd: f.repo, env: f.env, encoding: 'utf8' })
  const report = JSON.parse(r.stdout.trim().split('\n').at(-1) ?? 'null') as Record<string, unknown>
  return { status: r.status, stderr: r.stderr, report }
}
const queueFile = (f: Fixture) => join(f.state, 'merge-train-queue.json')
function assertNoResidue(f: Fixture): void {
  assert.equal(f.git('branch', '--list', BRANCH), '', 'no greening branch')
  assert.equal(
    f.git('worktree', 'list', '--porcelain').match(/^worktree /gm)?.length,
    1,
    'temp worktree removed',
  )
  const wtRoot = join(f.home, '.cache', 'kovo', 'bl-baseline-green-wt')
  assert.deepEqual(existsSync(wtRoot) ? readdirSync(wtRoot) : [], [])
}

describe('bl-baseline-daily-green CLI (real process)', () => {
  it('commits only the tightened baseline, verifies it, enqueues one p3 ticket, then skips as already_queued', () => {
    const f = fixture(SOURCES, STALE)
    const r = green(f)
    assert.equal(r.status, 0, r.stderr)
    const originMain = f.git('rev-parse', 'origin/main')
    assert.deepEqual(r.report, {
      branch: BRANCH,
      action: 'enqueued',
      baseSha: originMain,
      sha: f.git('rev-parse', BRANCH),
      totalReduced: 1,
      changedFiles: [{ file: 'hot/a.ts', metric: 'regexHits', before: 2, after: 1 }],
    })
    assert.equal(f.git('rev-parse', `${BRANCH}^`), originMain)
    assert.equal(f.git('diff', '--name-only', `${originMain}..${BRANCH}`), BASELINE_REL)
    const committed = JSON.parse(f.git('show', `${BRANCH}:${BASELINE_REL}`)) as BlHeuristicBaseline
    assert.deepEqual(committed.files.regexHits, { 'hot/a.ts': 1, 'top.ts': 1 })
    const queue = JSON.parse(readFileSync(queueFile(f), 'utf8')) as {
      entries: Record<string, unknown>[]
    }
    assert.equal(queue.entries.length, 1)
    assert.equal(queue.entries[0]!.branch, BRANCH)
    assert.equal(queue.entries[0]!.sha, r.report.sha)
    assert.equal(queue.entries[0]!.state, 'queued')
    assert.equal(queue.entries[0]!.priority, 'low')
    assert.equal(f.git('worktree', 'list', '--porcelain').match(/^worktree /gm)?.length, 1)

    const again = green(f)
    assert.equal(again.status, 0, again.stderr)
    assert.equal(again.report.action, 'skip')
    assert.equal(again.report.reason, 'already_queued')
  })

  it('skips cleanly when an earlier greening ticket is still in flight (no worktree, no branch)', () => {
    const f = fixture(SOURCES, STALE)
    mkdirSync(f.state, { recursive: true })
    const ticket = {
      branch: 'agents/bl-baseline-daily-green-20261214',
      sha: 'a'.repeat(40),
      state: 'in_flight',
    }
    const text = `${JSON.stringify({ schema: 'kovo.merge-train-queue/v1', entries: [ticket] })}\n`
    writeFileSync(queueFile(f), text)
    const r = green(f)
    assert.equal(r.status, 0, r.stderr)
    assert.deepEqual(r.report, { branch: BRANCH, action: 'skip', reason: 'already_queued', ticket })
    assert.equal(readFileSync(queueFile(f), 'utf8'), text)
    assertNoResidue(f)
  })

  it('makes no branch or ticket for a dry run or an already-tight baseline', () => {
    const f = fixture(SOURCES, STALE)
    const dry = green(f, '--dry-run')
    assert.equal(dry.status, 0, dry.stderr)
    assert.equal(dry.report.action, 'dry_run')
    assert.equal(dry.report.totalReduced, 1)
    assertNoResidue(f)
    assert.equal(existsSync(queueFile(f)), false)

    const tight = fixture(SOURCES, { 'hot/a.ts': [1, 0], 'cold/w.ts': [0, 1], 'top.ts': [1, 0] })
    const noop = green(tight)
    assert.equal(noop.status, 0, noop.stderr)
    assert.equal(noop.report.action, 'noop')
    assert.equal(noop.report.reason, 'no_change')
    assertNoResidue(tight)
    assert.equal(existsSync(queueFile(tight)), false)
  })

  it('fails closed (exit 2) when the enqueue fails, deleting the unticketed branch and the worktree', () => {
    const f = fixture(SOURCES, STALE)
    rmSync(f.state, { recursive: true, force: true }) // drop the seeded train-host record dir
    writeFileSync(f.state, 'not a directory\n') // the queue lock cannot be created under a regular file
    const r = green(f)
    assert.equal(r.status, 2, r.stderr)
    assert.equal(r.report.action, 'error')
    assert.match(String(r.report.reason), /merge-train enqueue exited/)
    assertNoResidue(f)
  })

  it('refuses (exit 1) a rescan whose per-file counts rise even though the subdir ratchet passes', () => {
    const f = fixture({ ...SOURCES, 'hot/b.ts': 'export const B_RE = /b/\n' }, STALE)
    const r = green(f)
    assert.equal(r.status, 1, r.stderr)
    assert.equal(r.report.action, 'refuse')
    assert.deepEqual(r.report.regressions, [
      { scope: 'file', key: 'hot/b.ts', metric: 'regexHits', before: 0, after: 1 },
    ])
    assertNoResidue(f)
    assert.equal(existsSync(queueFile(f)), false)
  })
})
