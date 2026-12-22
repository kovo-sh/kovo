/**
 * perf-sweep-owed-ancestry: the owed / landed-owed full-sweep read answers exactly as the old per-(row, covering head)
 * `git merge-base --is-ancestor` check, with a git spawn count that does not grow with rows x covering rows (one
 * `cat-file --batch-check` + one `rev-list` walk per read, plus the per-base head resolution), and still fails closed.
 *
 * Synthetic repo (one `git fast-import`): local `main` c1..c200; `origin/main` diverged from c50 (s1..s40); a rejected
 * push branch from c10 (u1..u20) that never landed. The ledger schedules every tip (plus one gc-pruned sha) and holds
 * 100 conclusive rows (passed / regression / not_reproduced) on both heads' histories.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { readFullSweepOverdue } from '../scripts/lib/merge-queue-full-sweep-overdue.mts'
import { landedOwedFullSweeps, owedFullSweeps } from '../scripts/lib/post-merge-full-sweep.mts'
import { containsCommit } from '../scripts/lib/post-merge-full-sweep-ledger.mts'

const MISSING = 'deadbeef'.repeat(5)
const AT = '2026-12-19T00:00:00.000Z'

type Dag = {
  readonly sha: (name: string) => string
  /** Every commit reachable from the commit `sha` (itself included). */
  readonly ancestorsOfSha: (sha: string) => Set<string>
}

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'sweep-owed-reach-'))
  const repo = join(dir, 'repo')
  const stateDir = join(dir, 'state')
  const shim = join(dir, 'shim')
  const log = join(dir, 'git-calls.log')
  for (const d of [repo, stateDir, shim]) mkdirSync(d, { recursive: true })
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const realGit = spawnSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).stdout.trim()
  writeFileSync(join(shim, 'git'), `#!/bin/sh\necho "$1" >> '${log}'\nexec '${realGit}' "$@"\n`)
  chmodSync(join(shim, 'git'), 0o755)
  assert.equal(spawnSync('git', ['init', '-q', '-b', 'main'], { cwd: repo }).status, 0)

  // name -> parent name ('' = root); insertion order is topological.
  const parent = new Map<string, string>()
  const chain = (prefix: string, n: number, from: string) => {
    for (let i = 1; i <= n; i++) parent.set(`${prefix}${i}`, i === 1 ? from : `${prefix}${i - 1}`)
  }
  chain('c', 200, '')
  chain('s', 40, 'c50')
  chain('u', 20, 'c10')
  const names = [...parent.keys()]
  const mark = new Map(names.map((n, i) => [n, i + 1]))
  const refOf = (n: string) =>
    n.startsWith('c')
      ? 'refs/heads/main'
      : n.startsWith('s')
        ? 'refs/remotes/origin/main'
        : 'refs/heads/rejected'
  const stream = names
    .map((n, i) => {
      const p = parent.get(n) ?? ''
      return [
        `commit ${refOf(n)}`,
        `mark :${mark.get(n)}`,
        `committer t <t@t> ${1_700_000_000 + i} +0000`,
        `data ${n.length}`,
        n,
        ...(p ? [`from :${mark.get(p)}`] : []),
        '',
      ].join('\n')
    })
    .join('\n')
  const marks = join(dir, 'marks')
  const fi = spawnSync('git', ['fast-import', '--quiet', `--export-marks=${marks}`], {
    cwd: repo,
    input: `${stream}\n`,
    encoding: 'utf8',
  })
  assert.equal(fi.status, 0, fi.stderr)
  const byMark = new Map(
    readFileSync(marks, 'utf8')
      .trim()
      .split('\n')
      .map(l => l.split(' ') as [string, string]),
  )
  const sha = (n: string) => byMark.get(`:${mark.get(n)}`) ?? assert.fail(`no sha for ${n}`)
  const ancestors = (n: string) => {
    const out = new Set<string>()
    for (let c = n; c; c = parent.get(c) ?? '') out.add(sha(c))
    return out
  }
  const nameOf = new Map(names.map(n => [sha(n), n]))
  const ancestorsOfSha = (s: string) => ancestors(nameOf.get(s) ?? assert.fail(`unknown sha ${s}`))
  const dag: Dag = { sha, ancestorsOfSha }

  const ledger = join(stateDir, 'post-merge-full-sweep.jsonl')
  const writeLedger = (rows: readonly Record<string, unknown>[]) =>
    writeFileSync(ledger, rows.map(r => `${JSON.stringify({ at: AT, ...r })}\n`).join(''))
  const counted = <T>(fn: () => T): { value: T; spawns: number } => {
    writeFileSync(log, '')
    const saved = process.env.PATH
    process.env.PATH = `${shim}${delimiter}${saved ?? ''}`
    try {
      const value = fn()
      return { value, spawns: readFileSync(log, 'utf8').split('\n').filter(Boolean).length }
    } finally {
      process.env.PATH = saved
    }
  }
  return { repo, stateDir, dag, names, writeLedger, counted }
}

type Row = Record<string, unknown> & { readonly sha: string; readonly event: string }

/** Scheduled rows for `scheduledNames`, covering rows for `coverNames`, interleaved with history noise. */
function ledgerRows(
  dag: Dag,
  scheduledNames: readonly string[],
  coverNames: readonly string[],
): Row[] {
  const rows: Row[] = [{ sha: MISSING, event: 'scheduled', base: 'main' }]
  scheduledNames.forEach((n, i) => {
    rows.push({ sha: dag.sha(n), event: 'scheduled', base: 'main' })
    if (i % 7 === 0) rows.push({ sha: dag.sha(n), event: 'started', logPath: '/x.log' })
    if (i % 11 === 0) rows.push({ sha: dag.sha(n), event: 'inconclusive', detail: 'infra' })
  })
  coverNames.forEach((n, i) => {
    const event = i === 0 ? 'regression' : i % 5 === 0 ? 'not_reproduced' : 'passed'
    const body =
      event === 'passed'
        ? { logPath: '/x.log' }
        : event === 'regression'
          ? { tests: ['tests/a.test.ts'], lockFile: '/l', note: 'n' }
          : { tests: ['tests/a.test.ts'], note: 'n' }
    rows.push({ sha: dag.sha(n), event, ...body })
  })
  return rows
}

/** The pre-change semantics, from the known DAG: owed = scheduled, not retired, not an ancestor of any covering sha. */
function oracle(dag: Dag, rows: readonly Row[]) {
  const covered = new Set<string>()
  const coverNames = rows.filter(r => ['passed', 'regression', 'not_reproduced'].includes(r.event))
  for (const r of coverNames) for (const a of dag.ancestorsOfSha(r.sha)) covered.add(a)
  const owed = rows.filter(r => r.event === 'scheduled' && r.sha !== MISSING && !covered.has(r.sha))
  const landed = new Set([
    ...dag.ancestorsOfSha(dag.sha('c200')),
    ...dag.ancestorsOfSha(dag.sha('s40')),
  ])
  return { owed: owed.map(r => r.sha), landed: owed.filter(r => landed.has(r.sha)).map(r => r.sha) }
}
const COVER = [
  's10',
  ...Array.from({ length: 80 }, (_, i) => `c${i + 1}`),
  ...Array.from({ length: 19 }, (_, i) => `s${i + 15}`),
]

test('owed and landed-owed reads match the per-pair oracle with a row-independent git spawn count', t => {
  const f = fixture(t)
  assert.equal(COVER.length, 100)
  const scheduled = f.names.filter((_, i) => i % 13 !== 5) // every landing, a few never ledgered
  const read = (sched: readonly string[], cover: readonly string[]) => {
    const rows = ledgerRows(f.dag, sched, cover)
    f.writeLedger(rows)
    // Retire the pruned row first (one-time ledger write) so both reads below see the same steady state.
    owedFullSweeps(f.repo, f.stateDir)
    const owed = f.counted(() => owedFullSweeps(f.repo, f.stateDir).map(r => r.sha))
    const landed = f.counted(() => landedOwedFullSweeps(f.repo, f.stateDir).map(r => r.sha))
    return { rows, owed, landed }
  }
  const big = read(scheduled, COVER)
  const want = oracle(f.dag, big.rows)
  assert.ok(
    scheduled.length >= 200 && want.owed.length > 100 && want.landed.length < want.owed.length,
  )
  assert.deepEqual(big.owed.value, want.owed)
  assert.deepEqual(big.landed.value, want.landed)

  // c1..c10 cover (s10 alone would cover c1..c50): the small ledger still owes landed rows.
  const small = read(scheduled.slice(0, 40), COVER.slice(1, 11))
  const wantSmall = oracle(f.dag, small.rows)
  assert.ok(wantSmall.landed.length > 0)
  assert.deepEqual(small.owed.value, wantSmall.owed)
  assert.deepEqual(small.landed.value, wantSmall.landed)
  // ~10x the rows and covering heads: the same git spawns (no per-row or per-pair ancestry spawn).
  assert.equal(big.owed.spawns, small.owed.spawns)
  assert.equal(big.landed.spawns, small.landed.spawns)
  assert.ok(big.landed.spawns < COVER.length, `spawns=${big.landed.spawns}`)

  const ok = readFullSweepOverdue(f.repo, f.stateDir, Date.parse(AT) + 3 * 3_600_000)
  assert.equal(ok.kind, 'overdue')
})

test('cross-check: the batched read equals the literal per-pair merge-base --is-ancestor check', t => {
  const f = fixture(t)
  const sched = ['c3', 'c90', 'c120', 's2', 's30', 'u4', 'u20', 'c200', 's40', 'c51']
  const cover = ['c60', 's12', 'c95']
  const rows = ledgerRows(f.dag, sched, cover)
  f.writeLedger(rows)
  const coverShas = cover.map(f.dag.sha)
  const perPair = sched
    .map(f.dag.sha)
    .filter(s => !coverShas.some(c => containsCommit(f.repo, s, c)))
  assert.deepEqual(
    owedFullSweeps(f.repo, f.stateDir).map(r => r.sha),
    perPair,
  )
})

test('a gc-pruned covering head retires (infra-0f7fba3a1b); a rev-list fault still makes the read throw', t => {
  const f = fixture(t)
  const pruned = 'ab'.repeat(20)
  f.writeLedger([
    { sha: f.dag.sha('c5'), event: 'scheduled', base: 'main' },
    { sha: pruned, event: 'passed', logPath: '/x.log' },
  ])
  assert.deepEqual(
    owedFullSweeps(f.repo, f.stateDir).map(r => r.sha),
    [f.dag.sha('c5')],
    'the pruned head covers nothing and never reaches rev-list',
  )
  assert.equal(
    readFullSweepOverdue(f.repo, f.stateDir, Date.parse(AT)).kind,
    'on_time',
    'readable, not wedged',
  )

  // Any other git fault on a present head fails closed.
  f.writeLedger([
    { sha: f.dag.sha('c5'), event: 'scheduled', base: 'main' },
    { sha: f.dag.sha('c9'), event: 'passed', logPath: '/x.log' },
  ])
  const realGit = spawnSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).stdout.trim()
  const faulty = mkdtempSync(join(tmpdir(), 'sweep-owed-fault-'))
  t.after(() => rmSync(faulty, { recursive: true, force: true }))
  writeFileSync(
    join(faulty, 'git'),
    `#!/bin/sh\n[ "$1" = rev-list ] && { echo 'fatal: injected' >&2; exit 128; }\nexec '${realGit}' "$@"\n`,
  )
  chmodSync(join(faulty, 'git'), 0o755)
  const saved = process.env.PATH
  process.env.PATH = `${faulty}${delimiter}${saved ?? ''}`
  try {
    assert.throws(() => owedFullSweeps(f.repo, f.stateDir), /rev-list/)
    const s = readFullSweepOverdue(f.repo, f.stateDir, Date.parse(AT))
    assert.equal(s.kind, 'unreadable')
    assert.equal(s.kind === 'unreadable' && s.fault, 'ledger')
  } finally {
    process.env.PATH = saved
  }
})
