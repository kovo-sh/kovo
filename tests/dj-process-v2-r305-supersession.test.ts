/**
 * Fail-closed `Supersedes-post-review: <old-id>` (kernel-post-review-supersession.mts, applied by the
 * `check-kernel-review.ts --list-pending` backlog scan and the async dispatcher) and the formatting-only P0 churn guard
 * (kernel-post-review-cosmetic-findings.mts), and the newest releasable commit read off that same scan
 * (release-readiness.mts). Real git repos, the real CLI process; no network, no reviewer.
 */
import assert from 'node:assert/strict'
import { type spawn, spawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  watch,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { dispatchKernelPostReviews } from '../scripts/lib/kernel-post-merge-review.mts'
import {
  evaluateReleaseReadiness,
  releaseReadinessLine,
  startReleaseReadinessWatch,
} from '../scripts/lib/release-readiness.mts'
import { currentFormWindow } from '../scripts/lib/kernel-post-review-current-form.mts'
import {
  type LedgerRecord,
  appendLedger,
  ledgerPath,
  resolveStateDir,
} from '../scripts/lib/post-merge-review-ledger.mts'
import {
  demoteCosmeticOnlyP0s,
  proveCosmeticRange,
} from '../scripts/lib/kernel-post-review-cosmetic-findings.mts'
import type { ReviewResult } from '../scripts/lib/kernel-post-merge-review-result.mts'
import type { RedblueFinding } from '../scripts/lib/kernel-review-verdict.mts'

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const CHECK = join(ROOT, 'scripts/check-kernel-review.ts')
const KA = 'src/server/kernel/a.ts'
const KB = 'src/server/kernel/b.ts'

function makeRepo(t: { after: (fn: () => void) => void }) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-r305-supersede-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    ...{ GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.invalid', GIT_COMMITTER_NAME: 't' },
    ...{ GIT_COMMITTER_EMAIL: 't@example.invalid', GIT_CONFIG_GLOBAL: '/dev/null' },
    ...{ GIT_CONFIG_NOSYSTEM: '1', HOME: dir, KOVO_STATE_DIR: join(dir, 'state') },
    KOVO_GATE_STATE_DIR: join(dir, 'gate'),
  }
  delete env.NODE_TEST_CONTEXT
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-c', 'commit.gpgsign=false', ...args], {
      cwd: repo,
      encoding: 'utf8',
      env,
    })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const put = (rel: string, body: string) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), body)
  }
  const manifest = { version: 1, files: [KA, KB], entries: [] }
  put('scripts/kernel-manifest.json', `${JSON.stringify(manifest, null, 2)}\n`)
  put(
    'tsconfig.json',
    '{ "compilerOptions": { "target": "ES2022", "module": "ESNext", "strict": true } }\n',
  )
  put(KA, 'export function a(x: number): number {\n  return x + 1\n}\n')
  put(KB, 'export function b(x: number): number {\n  return x + 2\n}\n')
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  let n = 0
  /** Branch off main, commit each `[files, message]` step, merge `--no-ff` ONCE (one merge landing); returns the
   *  branch commits. Each step rewrites its files completely. */
  const landTogether = (steps: readonly (readonly [readonly string[], string])[]): string[] => {
    n += 1
    git('switch', '-q', '-c', `b${n}`, 'main')
    const shas = steps.map(([files, message], i) => {
      for (const f of files) put(f, `export const v${n}_${i} = ${n} // ${f}\n`)
      git('add', '-A')
      git('commit', '-q', '-m', message)
      return git('rev-parse', 'HEAD')
    })
    git('switch', '-q', 'main')
    git('merge', '-q', '--no-ff', '-m', `Merge b${n}`, `b${n}`)
    return shas
  }
  const land = (files: readonly string[], message: string): string =>
    landTogether([[files, message]])[0]!
  /** A fast-forward landing: the commit itself goes onto main's first-parent line. */
  const landFastForward = (files: readonly string[], message: string): string => {
    for (const f of files) put(f, `export const ff = 0 // ${f}\n`)
    git('add', '-A')
    git('commit', '-q', '-m', message)
    return git('rev-parse', 'HEAD')
  }
  /** A closer on main: a rejecting FP corpus case (`side: fp` + `confirmed: false`, unless `tp`) + both trailers. */
  const close = (id: string, kind: 'fp' | 'tp' = 'fp') => {
    const caseId = `${id}-case`
    const doc = { id: caseId, side: kind, expected: { confirmed: kind === 'tp' } }
    put(`tests/parity/corpus/${caseId}.json`, `${JSON.stringify(doc)}\n`)
    git('add', '-A')
    git(
      'commit',
      '-q',
      '-m',
      `test(parity): close\n\nCloses-post-review: ${id}\nReviewed-by: claude-opus-5-5 ${caseId}`,
    )
    return git('rev-parse', 'HEAD')
  }
  type Entry = {
    reviewId: string
    closedBy: string | null
    closeFailures: string[]
    supersession: { kind: string; by?: string[]; commit?: string }
  }
  const listPending = () => {
    const r = spawnSync(process.execPath, [CHECK, '--list-pending', '--root', repo, '--json'], {
      encoding: 'utf8',
      env,
    })
    assert.equal(r.status, 0, r.stderr)
    return JSON.parse(r.stdout) as {
      ok: boolean
      open: Entry[]
      closed: Entry[]
      violations: string[]
    }
  }
  const failOnPending = () =>
    spawnSync(process.execPath, [CHECK, '--fail-on-pending', '--root', repo], {
      encoding: 'utf8',
      env,
    })
  return { repo, env, land, landTogether, landFastForward, close, listPending, failOnPending }
}

const OLD = 'feat(kernel): optimistic\n\nPost-review: pending old-rev'
const NEW =
  'fix(kernel): follow-up\n\nPost-review: pending new-rev\nSupersedes-post-review: old-rev'

test('positive: a covering superseding review closes old-id exactly when it closes cleanly', t => {
  const r = makeRepo(t)
  r.landTogether([
    [[KA, KB], OLD],
    [[KA, KB, 'README.md'], NEW],
  ])
  const pending = r.listPending()
  assert.deepEqual(pending.open.map(e => e.reviewId).sort(), ['new-rev', 'old-rev'])
  const old = pending.open.find(e => e.reviewId === 'old-rev')!
  assert.deepEqual(old.supersession, {
    kind: 'pending',
    by: ['new-rev'],
    commit: old.supersession.commit,
  })
  assert.equal(
    r.failOnPending().status,
    1,
    '--fail-on-pending is never weakened while either id is open',
  )

  const closer = r.close('new-rev')
  const done = r.listPending()
  assert.equal(done.ok, true, JSON.stringify(done.open))
  const closedOld = done.closed.find(e => e.reviewId === 'old-rev')!
  assert.equal(closedOld.supersession.kind, 'closed')
  assert.equal(closedOld.closedBy, closer)
  assert.equal(r.failOnPending().status, 0)
})

test('negative pin 1: a superseding window omitting ONE kernel file of old-id fails closed', t => {
  const r = makeRepo(t)
  r.land([KA, KB], OLD)
  r.land([KA], NEW)
  r.close('new-rev')
  const scan = r.listPending()
  assert.deepEqual(
    scan.open.map(e => e.reviewId),
    ['old-rev'],
  )
  const old = scan.open[0]!
  assert.equal(old.supersession.kind, 'none')
  assert.ok(
    old.closeFailures.some(f =>
      f.includes('Supersedes-post-review: old-rev: superseding review window omits'),
    ),
    old.closeFailures.join('\n'),
  )
  assert.equal(r.failOnPending().status, 1)
})

test('negative pin 2: old-id stays open while the superseding review is pending or rejected', async t => {
  const r = makeRepo(t)
  r.landTogether([
    [[KA, KB], OLD],
    [[KA, KB], NEW],
  ])
  // Rejected closure: the cited case is not a rejecting FP case, so new-rev never closes.
  r.close('new-rev', 'tp')
  const scan = r.listPending()
  assert.deepEqual(scan.open.map(e => e.reviewId).sort(), ['new-rev', 'old-rev'])
  assert.equal(scan.open.find(e => e.reviewId === 'old-rev')!.supersession.kind, 'pending')
  assert.equal(r.failOnPending().status, 1)
  // The dispatcher folds old-rev into new-rev's ONE review instead of starting a second one.
  const head = spawnSync('git', ['rev-parse', 'HEAD'], {
    cwd: r.repo,
    encoding: 'utf8',
  }).stdout.trim()
  const outcomes = await dispatchKernelPostReviews({
    repoDir: r.repo,
    stateDir: join(r.repo, '..', 'orch'),
    landingSha: head,
    dryRun: true,
    env: r.env,
    say: () => {},
  })
  assert.deepEqual(outcomes.map(o => [o.kind, 'id' in o ? o.id : null]).sort(), [
    ['dispatched', 'new-rev'],
    ['superseded', 'old-rev'],
  ])
})

test('negative pin 3 (pmr-297a9749a462): a later landing touching the same kernel files never closes old-id', t => {
  // old-rev lands in merge M1; new-rev lands in M2 and rewrites every kernel file of old-rev. Its review reads only
  // M2^1..M2, where old-rev's changes already sit in the base: they are never shown as diff lines, so the claim must
  // fail closed and old-rev stays open for its own review.
  const r = makeRepo(t)
  const oldSha = r.land([KA, KB], OLD)
  r.land([KA, KB], NEW)
  r.close('new-rev')
  const scan = r.listPending()
  assert.deepEqual(
    scan.open.map(e => e.reviewId),
    ['old-rev'],
  )
  const old = scan.open[0]!
  assert.equal(old.supersession.kind, 'none')
  assert.ok(
    old.closeFailures.some(
      f =>
        f.includes('superseding review window omits commit(s)') && f.includes(oldSha.slice(0, 12)),
    ),
    old.closeFailures.join('\n'),
  )
  assert.equal(r.failOnPending().status, 1)
})

test('negative pin 4 (pmr-b3500b69f824): without stamps, the next merge never closes a fast-forwarded old-id', t => {
  // No refs/notes/merge-gate here (as in a pool node's bundle). old-rev is on main's first-parent line, so the oldest
  // merge above it is new-rev's landing, whose base is old-rev itself: that window never shows old-rev's changes.
  const r = makeRepo(t)
  const oldSha = r.landFastForward([KA, KB], OLD)
  r.land([KA, KB], NEW)
  r.close('new-rev')
  const scan = r.listPending()
  assert.deepEqual(
    scan.closed.map(e => e.reviewId),
    ['new-rev'],
  )
  assert.deepEqual(
    scan.open.map(e => e.reviewId),
    ['old-rev'],
  )
  const old = scan.open[0]!
  assert.equal(old.supersession.kind, 'none')
  assert.ok(
    old.closeFailures.some(f => f.includes(`fast-forward landing of ${oldSha.slice(0, 12)}`)),
    old.closeFailures.join('\n'),
  )
  assert.equal(r.failOnPending().status, 1)
})

test('pmr-a2fddd406348: a live legacy `pid:timestamp` dispatch-lock holder keeps the dispatcher busy', async t => {
  // An older-checkout dispatcher writes `<pid>:<at>` into the shared state-dir lock. It names a live PID, so a newer
  // dispatcher must return busy and leave the lock in place, never reclaim it and run a second review fan-out.
  const r = makeRepo(t)
  r.land([KA], OLD)
  const head = spawnSync('git', ['rev-parse', 'HEAD'], {
    cwd: r.repo,
    encoding: 'utf8',
  }).stdout.trim()
  const stateDir = join(r.repo, '..', 'orch')
  mkdirSync(stateDir, { recursive: true })
  const lock = join(stateDir, 'kernel-post-merge-review.lock')
  const legacy = `${process.pid}:1700000000000`
  writeFileSync(lock, legacy)
  const outcomes = await dispatchKernelPostReviews({
    repoDir: r.repo,
    stateDir,
    landingSha: head,
    dryRun: false,
    env: r.env,
    say: () => {},
  })
  assert.deepEqual(outcomes, [{ kind: 'busy' }])
  assert.equal(readFileSync(lock, 'utf8'), legacy, 'the live legacy holder keeps its lock')
})

test('a rejected review whose fix closed nothing is reviewed once more, on main as it stands now', async t => {
  const r = makeRepo(t)
  const git = (...a: string[]) =>
    spawnSync('git', a, { cwd: r.repo, encoding: 'utf8', env: r.env }).stdout.trim()
  const before = git('show', `HEAD:${KA}`)
  const pending = r.land([KA], OLD)
  const landed = { base: git('rev-parse', 'HEAD^1'), head: git('rev-parse', 'HEAD') }
  r.land([KA], 'fix(kernel): a later edit of the same file')
  r.land([KB, 'README.md'], 'feat(kernel): unrelated')
  const tip = git('rev-parse', 'HEAD')
  const ledger = ledgerPath(resolveStateDir(r.env))
  mkdirSync(dirname(ledger), { recursive: true })
  const at = (min: number) => `2026-12-20T10:${String(min).padStart(2, '0')}:00.000Z`
  const range = { reviewId: 'kernel-old-rev', ...landed, landed: [pending] }
  const start = (min: number): LedgerRecord => ({
    ...{ kind: 'review_started', ...range, ts: at(min), backstopSec: 60 },
    reviewer: { kind: 'opus' },
  })
  const verdict = (min: number, ids: string[], base = landed.base): LedgerRecord[] => [
    ...ids.map(id => ({ ...p0(id), ts: at(min) })),
    {
      ...{ kind: 'review_done', ...range, base, ts: at(min), findings: ids.length, tier: 'opus' },
      ...{ verdict: ids.length ? 'R305_REJECTED' : 'R305_ADVISORY', openP0: ids.length },
    },
    { kind: 'findings_filed', reviewId: range.reviewId, base, head: landed.head, ids, ts: at(min) },
  ]
  const p0 = (id: string) => ({
    ...{ kind: 'finding' as const, id, reviewId: range.reviewId, severity: 'P0' as const },
    ...{ ruleId: 'R3-05', file: KA, line: 1, edge: null, proof: 'p', branch: null, blame: 'b' },
    ...{ landed: [pending], base: landed.base, head: landed.head, status: 'open' as const },
  })
  const fixed = (id: string, min: number): LedgerRecord => ({
    ...{ kind: 'close', id, by: tip, verdict: { kind: 'fix' }, ts: at(min) },
  })
  const next = async (landingSha = tip) => {
    const o = { repoDir: r.repo, stateDir: join(r.repo, '..', 'orch'), landingSha }
    const [out] = await dispatchKernelPostReviews({ ...o, dryRun: true, env: r.env, say: () => {} })
    return out?.kind
  }
  appendLedger(ledger, [start(0), ...verdict(1, ['f1'])])
  assert.equal(await next(), 'awaiting_fix')
  appendLedger(ledger, [fixed('f1', 2)])
  assert.equal(await next(), 'dispatched', 'the fix landed and nothing closed the id')
  // A later landing deleted the file: no window shows the change, so nothing is dispatched and the id stays open.
  git('rm', '-q', KA)
  git('commit', '-q', '-m', 'refactor(kernel): drop a')
  assert.equal(await next(git('rev-parse', 'HEAD')), 'error', 'a refused window')
  git('reset', '-q', '--hard', tip)
  // The second review dies on the pool, then rejects again, is fixed, and ends advisory: then a person decides.
  appendLedger(ledger, [
    start(3),
    {
      ...{ kind: 'review_error', ...range, ts: at(4), reason: 'no node' },
      ...{ errorClass: 'review_failed', gateFailures: [] },
    },
  ])
  assert.equal(await next(), 'dispatched')
  appendLedger(ledger, [start(5), ...verdict(6, ['f2'], pending), fixed('f2', 7)])
  assert.equal(await next(), 'dispatched')
  appendLedger(ledger, [start(8), ...verdict(9, [], tip)])
  assert.equal(await next(), 'findings_filed', 'an advisory second verdict never loops')

  const w = currentFormWindow({ repoDir: r.repo, env: r.env, id: 'old-rev', landed, tip })
  assert.ok(w.kind === 'window', JSON.stringify(w))
  assert.equal(git('rev-parse', `${w.head}^{tree}`), git('rev-parse', `${tip}^{tree}`))
  assert.equal(git('diff', '--name-only', w.base, w.head), KA, 'only the files of the change')
  assert.equal(git('show', `${w.base}:${KA}`), before)
  assert.equal(git('merge-base', pending, w.base), pending, 'a closer on top still closes the id')
  assert.equal(git('status', '--porcelain'), '', 'the checkout and its index are untouched')
})

test('pmr-b4855ff7caf7: the current-form window follows moved kernel code, or refuses', t => {
  const KC = 'src/server/kernel/c.ts'
  const KD = 'src/server/kernel/d.ts'
  const KE = 'src/server/kernel/e.ts'
  const MANIFEST = 'scripts/kernel-manifest.json'
  const logic = (name: string) =>
    Array.from({ length: 12 }, (_, i) => `export const ${name}${i} = ${i} * 7\n`).join('')
  const setup = (existing: boolean) => {
    const r = makeRepo(t)
    const git = (...a: string[]) => {
      const args = ['-c', 'commit.gpgsign=false', ...a]
      const run = spawnSync('git', args, { cwd: r.repo, encoding: 'utf8', env: r.env })
      assert.equal(run.status, 0, `git ${a.join(' ')}: ${run.stderr}`)
      return run.stdout.trim()
    }
    /** One landing: write (or, on null, delete) kernel files; the manifest lists what is left. */
    const land = (files: Record<string, string | null>) => {
      for (const [f, body] of Object.entries(files)) {
        if (body === null) rmSync(join(r.repo, f))
        else writeFileSync(join(r.repo, f), body)
      }
      const left = [KA, KB, KC, KD, KE].filter(f => existsSync(join(r.repo, f)))
      writeFileSync(join(r.repo, MANIFEST), JSON.stringify({ version: 1, files: left }))
      git('add', '-A')
      git('commit', '-q', '-m', 'landing')
      return git('rev-parse', 'HEAD')
    }
    // The change under review: it adds KC, or edits it when `existing`.
    const base = existing ? land({ [KC]: logic('kept') }) : git('rev-parse', 'HEAD')
    const landed = { base, head: land({ [KC]: logic('kept') + logic('change') }) }
    const window = () => {
      const o = { repoDir: r.repo, env: r.env, id: 'old-rev', landed }
      return currentFormWindow({ ...o, tip: git('rev-parse', 'HEAD') })
    }
    const shown = () => {
      const w = window()
      assert.ok(w.kind === 'window', JSON.stringify(w))
      return git('diff', '--no-renames', w.base, w.head)
    }
    const put = (f: string, text: string) => {
      mkdirSync(dirname(join(r.repo, f)), { recursive: true })
      writeFileSync(join(r.repo, f), text)
    }
    return { land, window, shown, put }
  }
  const body = logic('kept') + logic('change')

  for (const existing of [false, true]) {
    const moved = setup(existing)
    moved.land({ [KC]: null, [KD]: body })
    assert.match(moved.shown(), /^\+export const change3 /m, `moved once, existing=${existing}`)
    moved.land({ [KD]: null, [KE]: body })
    assert.match(moved.shown(), /^\+export const change3 /m, `moved twice, existing=${existing}`)
  }

  const inPlace = setup(true)
  inPlace.land({ [KC]: logic('kept'), [KD]: logic('change') })
  assert.match(inPlace.shown(), /^\+export const change3 /m, 'split out of a file that stayed')

  const split = setup(true)
  split.land({ [KC]: null, [KD]: logic('kept'), [KE]: logic('change') })
  assert.match(split.shown(), /^\+export const kept3 /m, 'first half')
  assert.match(split.shown(), /^\+export const change3 /m, 'second half')

  const copied = setup(true)
  copied.land({ [KD]: body })
  copied.land({ [KC]: null })
  assert.match(
    copied.shown(),
    /^\+export const change3 /m,
    'copied out, deleted by a later landing',
  )

  // Rewritten into a file git cannot pair: only the path-move ledger names the successor.
  const rewritten = { [KC]: null, [KB]: 'export const other = 1\n' }
  const ledger = setup(true)
  const move = { from: KC, to: KB, wave: 'W1', shimExpiresWave: 'W1', kind: 'move' }
  ledger.put('scripts/path-moves.d/x.json', JSON.stringify({ version: 1, moves: [move] }))
  ledger.land(rewritten)
  assert.match(ledger.shown(), /^\+export const other /m, 'named by the ledger')

  const gone = setup(true)
  gone.land(rewritten)
  const refused = gone.window()
  assert.ok(refused.kind === 'refused' && refused.reason.includes(KC), JSON.stringify(refused))

  const reverted = setup(true)
  reverted.land({ [KC]: logic('kept') })
  const empty = reverted.window()
  assert.ok(empty.kind === 'refused' && /empty diff/.test(empty.reason), JSON.stringify(empty))
})

const READINESS = join(ROOT, 'scripts/lib/release-readiness.mts')

test('release readiness: the newest commit both release checks pass, kept while a later tip is blocked', t => {
  const r = makeRepo(t)
  const stateDir = resolveStateDir(r.env)
  const git = (...a: string[]) =>
    spawnSync('git', a, { cwd: r.repo, encoding: 'utf8', env: r.env }).stdout.trim()
  const tip = () => git('rev-parse', 'HEAD')
  const ledger = ledgerPath(stateDir)
  mkdirSync(stateDir, { recursive: true })
  const kinds = () => evaluateReleaseReadiness(r.repo, stateDir).blockers.map(b => b.kind)
  /** The landing's range review row, as the train ledgers one for every tip. */
  const reviewed = () =>
    appendLedger(ledger, [
      {
        ...{
          kind: 'review_skipped',
          reviewId: `rv-${tip().slice(0, 10)}`,
          base: tip(),
          head: tip(),
        },
        ...{ landed: ['agents/x'], reason: 'no_prod_files', ts: new Date().toISOString() },
      },
    ])
  const record = (...flags: string[]) => {
    const args = [READINESS, '--json', ...flags, '--root', r.repo, '--state-dir', stateDir]
    const p = spawnSync(process.execPath, args, { encoding: 'utf8', env: r.env })
    assert.equal(p.status, 0, p.stderr)
    return JSON.parse(p.stdout)
  }
  r.land([KA], OLD)
  assert.deepEqual(kinds(), ['kernel_review', 'unreviewed_head'])
  reviewed()
  assert.deepEqual(kinds(), ['kernel_review'])
  const clean = r.close('old-rev')
  reviewed()
  assert.deepEqual([record('--record').releasable, record().newest.sha], [true, clean])

  r.land([KB], 'feat(kernel): next\n\nPost-review: pending next-rev')
  reviewed()
  const now = record('--record')
  assert.deepEqual([now.releasable, now.newest.sha, now.behind], [false, clean, 1])
  const day = 24 * 60 * 60_000
  const line = (ms: number) => releaseReadinessLine(now, r.repo, Date.parse(now.checkedAt) + ms)
  assert.match(
    line(0),
    / newest=\w{10} seen=0m_ago behind=1 now=blocked kernel_review=1\(oldest=\S+ next-rev\) /,
  )
  assert.ok(!line(day / 2).includes('STALE') && line(day).includes('release_ready:       STALE '))
  assert.match(releaseReadinessLine(null, r.repo, 0), /never evaluated/)
})

test('release readiness watch: one child at a time, and a ledger write during a run starts one more', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-readiness-watch-'))
  const children: EventEmitter[] = []
  const spawnChild = (() => {
    const child = Object.assign(new EventEmitter(), { stderr: new EventEmitter() })
    children.push(child)
    return child
  }) as unknown as typeof spawn
  const log: string[] = []
  const w = startReleaseReadinessWatch({
    ...{ repo: dir, stateDir: dir, log: l => void log.push(l), spawnChild },
  })
  t.after(() => {
    w.stop()
    rmSync(dir, { recursive: true, force: true })
  })
  assert.equal(children.length, 1, 'evaluated at start')
  const seen = new Promise<void>(done => watch(dir, () => done()).unref())
  writeFileSync(ledgerPath(dir), '{}\n')
  writeFileSync(join(dir, 'other.json'), '')
  await seen
  await new Promise(done => setImmediate(done))
  assert.equal(children.length, 1, 'never two at once')
  children[0]!.emit('close', 1)
  assert.equal(children.length, 2, 'the write during the run is evaluated after it')
  children[1]!.emit('close', 0)
  assert.equal(children.length, 2)
  assert.deepEqual(
    log.map(l => l.split(':')[0]),
    ['RELEASE_READINESS_FAULT child exit=1'],
  )
})

const finding = (over: Partial<RedblueFinding>): RedblueFinding => ({
  ...{
    index: 1,
    file: KA,
    line: 2,
    invariant: null,
    probeClass: null,
    summary: 'kernel FP',
    reproTest: null,
  },
  ...{
    classification: 'blocking_fp_regression',
    severity: 'P0',
    provenance: { kind: 'reviewer_typed' },
  },
  ...over,
})
const rejected = (blocking: RedblueFinding[]): ReviewResult => ({
  kind: 'rejected',
  blocking,
  advisories: [],
  source: { kind: 'reviewer', startedAt: 0 },
})

test('churn pin: a formatting-only range never files a blocking P0; behavioral and host-attested P0s stay', t => {
  const r = makeRepo(t)
  const git = (...a: string[]) =>
    spawnSync('git', ['-c', 'commit.gpgsign=false', ...a], {
      cwd: r.repo,
      encoding: 'utf8',
      env: r.env,
    }).stdout.trim()
  const base = git('rev-parse', 'HEAD')
  writeFileSync(
    join(r.repo, KA),
    'export function a(x: number): number {\n\n    return x + 1;\n}\n',
  )
  git('commit', '-q', '-am', 'style: oxfmt sweep')
  const cosmetic = git('rev-parse', 'HEAD')
  const proof = proveCosmeticRange(r.repo, base, cosmetic)
  assert.equal(proof.kind, 'cosmetic', JSON.stringify(proof))

  const demoted = demoteCosmeticOnlyP0s(rejected([finding({})]), () => proof)
  assert.equal(demoted.demoted, 1)
  assert.equal(demoted.result.kind, 'advisory')
  if (demoted.result.kind !== 'advisory') return
  assert.deepEqual(
    demoted.result.advisories.map(f => [f.severity, f.classification]),
    [['P1', 'hardening_advisory']],
  )

  // Host-attested P0s (verified repro, fail-closed unclassified) are never demoted, even over a cosmetic range.
  const verified = finding({
    provenance: { kind: 'repro_verified', reproPath: 'r.mjs', detail: 'host repro' },
  })
  const legacy = finding({ index: 2, provenance: { kind: 'legacy_unclassified' } })
  const kept = demoteCosmeticOnlyP0s(rejected([verified, legacy]), () => proof)
  assert.equal(kept.demoted, 0)
  assert.equal(kept.result.kind, 'rejected')

  // A behavioral kernel edit keeps the reviewer P0 blocking.
  writeFileSync(join(r.repo, KA), 'export function a(x: number): number {\n  return x + 2\n}\n')
  git('commit', '-q', '-am', 'fix: behavior')
  const behavioral = proveCosmeticRange(r.repo, base, git('rev-parse', 'HEAD'))
  assert.equal(behavioral.kind, 'behavioral')
  const blocked = demoteCosmeticOnlyP0s(rejected([finding({})]), () => behavioral)
  assert.equal(blocked.result.kind, 'rejected')
  if (blocked.result.kind === 'rejected') assert.equal(blocked.result.blocking[0]!.severity, 'P0')
})
