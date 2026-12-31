/**
 * Room-scope `markSignoffDue` never runs its git landing walk under the ledger lock. `LOCK_OPTS.staleMs` (10s) judges
 * the lock by mtime alone and a sync holder never refreshes it, so a walk under the lock let a concurrent real
 * `pending-signoffs register` process reclaim it and publish a record that mark-due then overwrote with its snapshot.
 *
 * The `warn` callback (invoked from inside the landing walk) runs the real register CLI as a child process, so its
 * write lands mid-walk without sleeping. It must survive the mark-due write, and a landing verdict walked before the
 * register must not mark a record that gained a branch.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO = resolve(fileURLToPath(new URL('..', import.meta.url)))
const LEDGER_CLI = join(REPO, 'scripts', 'pending-signoffs.mts')
const { loadPendingSignoffs, markSignoffDue, registerPendingSignoff } = (await import(
  pathToFileURL(LEDGER_CLI).href
)) as typeof import('../scripts/pending-signoffs.mts')

const root = mkdtempSync(join(tmpdir(), 'pending-signoffs-stale-'))
after(() => rmSync(root, { recursive: true, force: true }))

/** The real `register` CLI as its own process. */
function registerCli(ledger: string, ...args: string[]): { code: number | null; stderr: string } {
  const r = spawnSync(process.execPath, [LEDGER_CLI, 'register', ...args], {
    cwd: REPO,
    encoding: 'utf8',
    env: {
      PATH: process.env.PATH ?? '',
      HOME: root,
      KOVO_POOL_OFF: '1',
      KOVO_PENDING_SIGNOFFS_PATH: ledger,
    },
  })
  return { code: r.status, stderr: r.stderr }
}

/** A repo whose `agents/landed` branch is merged on `main`; returns the base it was cut from. */
function landedRepo(dir: string): string {
  mkdirSync(dir, { recursive: true })
  const git = (...args: string[]): string => {
    const id = ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid']
    const r = spawnSync('git', ['-C', dir, ...id, ...args], {
      encoding: 'utf8',
      env: { PATH: process.env.PATH ?? '', HOME: root, GIT_CONFIG_NOSYSTEM: '1' },
    })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  git('commit', '-q', '--allow-empty', '-m', 'base')
  const base = git('rev-parse', 'HEAD')
  git('checkout', '-qb', 'agents/landed')
  writeFileSync(join(dir, 'work.txt'), 'work\n')
  git('add', '.')
  git('commit', '-qm', 'work')
  git('checkout', '-q', 'main')
  git('merge', '-q', '--no-ff', '-m', 'Merge agents/landed', 'agents/landed')
  return base
}

describe('pending-signoffs room mark-due vs. concurrent register', () => {
  it('a register that lands while room mark-due walks git is never dropped by the mark-due write', () => {
    const ledger = join(root, 'ledger', 'pending-signoffs.jsonl')
    const notGit = join(root, 'not-a-repo')
    mkdirSync(notGit, { recursive: true })
    registerPendingSignoff(
      {
        originRoom: 'room-a',
        milestoneId: 'm-walk',
        expectedBranches: ['agents/stream-a'],
        dagRunIds: [],
        baseSha: 'a'.repeat(40),
        note: null,
        now: new Date().toISOString(),
      },
      ledger,
    )
    // A branch-less open record of the room turns due, so mark-due has a snapshot to publish.
    registerPendingSignoff(
      {
        originRoom: 'room-a',
        milestoneId: 'm-done',
        expectedBranches: [],
        dagRunIds: [],
        baseSha: null,
        note: null,
        now: new Date().toISOString(),
      },
      ledger,
    )
    const lock = `${ledger}.lock`
    const runs: { code: number | null; stderr: string }[] = []
    const warn = (_line: string): void => {
      if (runs.length) return
      assert.ok(!existsSync(lock), 'the landing walk runs without the ledger lock')
      runs.push(registerCli(ledger, '--room', 'room-b', '--milestone', 'm-new'))
    }
    const due = markSignoffDue(
      {
        originRoom: 'room-a',
        scope: { kind: 'room', repoRoot: notGit, warn },
        landedShas: ['b'.repeat(40)],
        dagRunIds: [],
        now: new Date().toISOString(),
      },
      ledger,
    )
    assert.deepEqual(
      due.map(r => r.milestoneId),
      ['m-done'],
    )
    const [concurrent] = runs
    assert.ok(concurrent, 'the landing walk reached the warn callback')
    assert.equal(concurrent.code, 0, concurrent.stderr)
    const keys = loadPendingSignoffs(ledger).map(r => `${r.originRoom}/${r.milestoneId}`)
    assert.ok(
      keys.includes('room-b/m-new'),
      `register (exit ${concurrent.code}) must survive mark-due's write; ledger holds ${JSON.stringify(keys)}`,
    )
  })

  it('a branch registered during the walk is walked too, never marked due on the older verdict', () => {
    const ledger = join(root, 'grown', 'pending-signoffs.jsonl')
    const repoRoot = join(root, 'grown-repo')
    const baseSha = landedRepo(repoRoot)
    // Walk order is ledger order: `m-grow` and `m-ready` are judged landed before `m-gone` reaches `warn`.
    for (const [milestoneId, branch] of [
      ['m-grow', 'agents/landed'],
      ['m-ready', 'agents/landed'],
      ['m-gone', 'agents/gone'],
    ] as const)
      registerPendingSignoff(
        {
          originRoom: 'room-a',
          milestoneId,
          expectedBranches: [branch],
          dagRunIds: [],
          baseSha,
          note: null,
          now: new Date().toISOString(),
        },
        ledger,
      )
    const warned: string[] = []
    const warn = (line: string): void => {
      warned.push(/milestone=\S+ branch=\S+/.exec(line)?.[0] ?? line)
      if (warned.length > 1) return
      const grow = ['--room', 'room-a', '--milestone', 'm-grow', '--branches', 'agents/later']
      const r = registerCli(ledger, ...grow)
      assert.equal(r.code, 0, r.stderr)
    }
    const due = markSignoffDue(
      {
        originRoom: 'room-a',
        scope: { kind: 'room', repoRoot, warn },
        landedShas: [],
        dagRunIds: [],
        now: new Date().toISOString(),
      },
      ledger,
    )
    assert.deepEqual(
      due.map(r => r.milestoneId),
      ['m-ready'],
    )
    assert.deepEqual(warned, [
      'milestone=m-gone branch=agents/gone',
      'milestone=m-grow branch=agents/later',
    ])
    const grown = loadPendingSignoffs(ledger).find(r => r.milestoneId === 'm-grow')
    assert.equal(grown?.status, 'open')
    assert.deepEqual(grown?.expectedBranches, ['agents/landed', 'agents/later'])
  })
})
