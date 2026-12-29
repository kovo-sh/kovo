/**
 * DJ-PROCESS-V5 stream 2: the sign-off hygiene digest (signoff-audit-digest.mts, `pending-signoffs.mts digest`) and
 * the stale R3-05 review age check of the merge-train stall watchdog (merge-train-stall-watchdog.mts
 * `staleKernelReviews`): pure evaluators + both real CLIs against a temp git repo / temp state dir.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  type ChangedFile,
  LARGE_FILE_LINES,
  countLines,
  signoffAuditDigest,
  signoffAuditMarkdown,
} from '../scripts/lib/signoff-audit-digest.mts'
import {
  KERNEL_REVIEW_SLA_MIN,
  KERNEL_REVIEW_STALE,
  staleKernelReviews,
} from '../scripts/lib/merge-train-stall-watchdog.mts'
import { foldReviewStates } from '../scripts/lib/post-merge-review-state.mts'

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const WATCHDOG = join(ROOT, 'scripts/lib/merge-train-stall-watchdog.mts')
const SIGNOFFS = join(ROOT, 'scripts/pending-signoffs.mts')
const MIN = 60_000
const NOW = Date.parse('2026-12-20T12:00:00.000Z')

// ── Sign-off hygiene digest (pure) ───────────────────────────────────────────────────────────────────────────────

const changed = (path: string, lines: number): ChangedFile => ({ path, status: 'changed', lines })
const digestOf = (files: ChangedFile[], texts: Record<string, string> = {}) =>
  signoffAuditDigest({
    base: 'a'.repeat(40),
    head: 'b'.repeat(40),
    files,
    texts: new Map(
      files.flatMap(f => (f.status === 'changed' ? [[f.path, texts[f.path] ?? '']] : [])),
    ),
    ossScan: { kind: 'pass' },
  })
// Parked-test markers spelled split, so this very file never trips its own digest.
const TODO_CALL = '.to' + 'do('
const SKIP_CALL = '.sk' + 'ip('
const TODO_OPT = '{ to' + 'do:'
const SKIP_OPT = '{ sk' + 'ip:'
const CASES = 'scripts/lib/flash-gauntlet/cases/'

test('digest: verdict.ts untouched vs touched (both verdict modules)', () => {
  const clean = digestOf([changed('scripts/lib/app-a.mts', 10)])
  assert.equal(clean.verdictUntouched, true)
  assert.deepEqual(clean.verdictFilesTouched, [])
  for (const v of [
    'src/server/kernel/verdict.ts',
    'src/server/verify/policy-corroboration/verdict.ts',
  ]) {
    const d = digestOf([changed('scripts/lib/app-a.mts', 10), changed(v, 40)])
    assert.equal(d.verdictUntouched, false, v)
    assert.deepEqual(d.verdictFilesTouched, [v])
    assert.match(signoffAuditMarkdown(d), new RegExp(`verdict\\.ts untouched: NO \\(${v}\\)`))
  }
  const deleted = digestOf([
    { path: 'src/server/kernel/verdict.ts', status: 'deleted', lines: null },
  ])
  assert.equal(deleted.verdictUntouched, false)
})

test(`digest: files > ${LARGE_FILE_LINES} lines are flagged; kernel count and baselines are reported`, () => {
  const d = digestOf([
    changed('src/server/kernel/support/app-a.ts', LARGE_FILE_LINES + 1),
    changed('src/server/kernel/app-b.ts', LARGE_FILE_LINES),
    changed('scripts/app-a-baseline.json', 3),
    changed('scripts/lib/app-b-baseline.json', 3),
    { path: 'scripts/lib/app-c.mts', status: 'deleted', lines: null },
  ])
  assert.deepEqual(d.largeFiles, [
    { path: 'src/server/kernel/support/app-a.ts', lines: LARGE_FILE_LINES + 1 },
  ])
  assert.equal(d.kernelFilesTouched, 2)
  assert.deepEqual(d.baselineFiles, ['scripts/app-a-baseline.json'])
  assert.deepEqual(
    d.files.map(f => f.path),
    [...d.files.map(f => f.path)].sort(),
  )
  const md = signoffAuditMarkdown(d)
  assert.match(md, /files > 700 lines: src\/server\/kernel\/support\/app-a\.ts \(701\)/)
  assert.match(md, /\| scripts\/lib\/app-c\.mts \| deleted \|/)
  assert.equal(countLines(''), 0)
  assert.equal(countLines('a\nb'), 2)
  assert.equal(countLines('a\nb\n'), 2)
})

test('digest: parked tests in changed tests/** are flagged with path, line and marker; clean files pass', () => {
  const parked = [
    `import { test } from 'node:test'`,
    `test${TODO_CALL}'app-a later')`,
    `test('app-b', ${SKIP_OPT} 'flaky' }, () => {})`,
    `describe${SKIP_CALL}'app-c', () => test('x', ${TODO_OPT} true }, () => {}))`,
  ].join('\n')
  const d = digestOf(
    [
      changed('tests/app-a.test.ts', 4),
      changed('tests/app-clean.test.ts', 1),
      changed('scripts/lib/app-a.mts', 1),
      { path: 'tests/app-gone.test.ts', status: 'deleted', lines: null },
    ],
    {
      'tests/app-a.test.ts': parked,
      'tests/app-clean.test.ts': `test('app-a', () => {})\n`,
      'scripts/lib/app-a.mts': `x${SKIP_CALL})\n`,
    },
  )
  assert.deepEqual(d.parkedTests, [
    { path: 'tests/app-a.test.ts', line: 2, match: TODO_CALL },
    { path: 'tests/app-a.test.ts', line: 3, match: SKIP_OPT },
    { path: 'tests/app-a.test.ts', line: 4, match: SKIP_CALL },
    { path: 'tests/app-a.test.ts', line: 4, match: TODO_OPT },
  ])
  assert.ok(
    signoffAuditMarkdown(d).includes(
      `- parked tests (todo/skip) in changed tests/**: tests/app-a.test.ts:2 \`${TODO_CALL}\``,
    ),
  )
  const clean = digestOf([changed('tests/app-clean.test.ts', 1)], {
    'tests/app-clean.test.ts': `test('app-a', () => {})\n`,
  })
  assert.deepEqual(clean.parkedTests, [])
  assert.match(
    signoffAuditMarkdown(clean),
    /parked tests \(todo\/skip\) in changed tests\/\*\*: none/,
  )
})

test('digest: gauntlet cases importing no kernel/broker/prove/kovo module are flagged (template imports ignored)', () => {
  const mockOnly = [
    `import type { GauntletCase } from '../types.mts'`,
    `import { send } from '../wire-helpers.mts'`,
    `const route = (): string => \`import { decide } from '../../../../src/server/kernel/app-a.ts'\``,
  ].join('\n')
  const d = digestOf(
    [
      changed(`${CASES}app-a.mts`, 3),
      changed(`${CASES}app-b.mts`, 2),
      changed(`${CASES}app-c.mts`, 1),
      changed(`${CASES}nested/app-d.mts`, 1),
      { path: `${CASES}app-e.mts`, status: 'deleted', lines: null },
    ],
    {
      [`${CASES}app-a.mts`]: mockOnly,
      [`${CASES}app-b.mts`]: `import { send } from '../wire-helpers.mts'\nimport { settle } from '../../../../src/server/kernel/app-b.ts'\n`,
      [`${CASES}app-c.mts`]: `export { runProbe } from '../prove-host-app-c.mts'\n`,
      [`${CASES}nested/app-d.mts`]: '',
    },
  )
  assert.deepEqual(d.gauntletCasesWithoutKernelImport, [`${CASES}app-a.mts`])
  assert.ok(
    signoffAuditMarkdown(d).includes(
      `- gauntlet cases with no kernel/broker/prove/kovo import (mock-only): ${CASES}app-a.mts`,
    ),
  )
  const clean = digestOf([changed(`${CASES}app-b.mts`, 1)], {
    [`${CASES}app-b.mts`]: `import { broker } from '../../broker/app-b.mts'\n`,
  })
  assert.deepEqual(clean.gauntletCasesWithoutKernelImport, [])
  assert.match(signoffAuditMarkdown(clean), /\(mock-only\): none/)
  assert.throws(
    () =>
      signoffAuditDigest({
        base: 'a',
        head: 'b',
        files: [changed('tests/app-a.test.ts', 1)],
        texts: new Map(),
        ossScan: { kind: 'pass' },
      }),
    /no head text for changed file tests\/app-a\.test\.ts/,
  )
})

// ── Stale R3-05 review age (pure) ───────────────────────────────────────────────────────────────────────────────

const range = (id: string) => ({
  reviewId: id,
  base: 'a'.repeat(40),
  head: 'c'.repeat(40),
  landed: ['d'.repeat(40)],
})
const started = (id: string, ageMin: number) => ({
  kind: 'review_started' as const,
  ...range(id),
  ts: new Date(NOW - ageMin * MIN).toISOString(),
  backstopSec: 60,
  reviewer: null,
})

test(`R3-05 age: < ${KERNEL_REVIEW_SLA_MIN}m clean, >= ${KERNEL_REVIEW_SLA_MIN}m flagged; closed and 8-Rule reviews ignored`, () => {
  const states = foldReviewStates([
    started('kernel-r305-young', KERNEL_REVIEW_SLA_MIN - 1),
    started('kernel-r305-old', KERNEL_REVIEW_SLA_MIN + 30),
    started('kernel-r305-older-errored', 300),
    {
      kind: 'review_error',
      ...range('kernel-r305-older-errored'),
      ts: new Date(NOW).toISOString(),
      reason: 'x',
      errorClass: 'review_failed',
      gateFailures: [],
    },
    started('kernel-r305-done', 400),
    {
      kind: 'review_done',
      ...range('kernel-r305-done'),
      ts: new Date(NOW).toISOString(),
      verdict: 'R305_APPROVED',
      findings: 0,
      openP0: 0,
    },
    started('rv-000000000001', 400),
  ])
  const unreviewed = [
    { id: 'r305-older-errored', ageMin: 300, targetSha: 'c'.repeat(40) },
    { id: 'r305-old', ageMin: KERNEL_REVIEW_SLA_MIN + 30, targetSha: 'c'.repeat(40) },
  ]
  assert.deepEqual(staleKernelReviews(states.values(), [], NOW), unreviewed)
  // A verdict that closed nothing leaves the id open in the backlog scan: it stays stale, reviewed or never started.
  const openId = (id: string, ageMin: number) => ({
    ...{ kind: 'kernel_review' as const, id, commit: 'e'.repeat(40) },
    since: new Date(NOW - ageMin * MIN).toISOString(),
  })
  const open = [openId('r305-done', 1), openId('r305-unseen', 200), openId('r305-new', 5)]
  assert.deepEqual(staleKernelReviews(states.values(), open, NOW), [
    { id: 'r305-done', ageMin: 400, targetSha: 'c'.repeat(40) },
    unreviewed[0],
    { id: 'r305-unseen', ageMin: 200, targetSha: 'e'.repeat(40) },
    unreviewed[1],
  ])
  assert.deepEqual(
    staleKernelReviews(foldReviewStates([started('kernel-r305-young', 119)]).values(), [], NOW),
    [],
  )
  const torn = foldReviewStates([{ ...started('kernel-r305-torn', 0), ts: 'not-a-time' }])
  assert.deepEqual(staleKernelReviews(torn.values(), [], NOW), [
    { id: 'r305-torn', ageMin: null, targetSha: 'c'.repeat(40) },
  ])
})

// ── Real processes ───────────────────────────────────────────────────────────────────────────────────────────────

test('watchdog CLI (real process): staleKernelReviews in --json, R305_REVIEW_STALE text lines, verdict unchanged', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-r305-age-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  writeFileSync(
    join(dir, 'merge-train-queue.json'),
    JSON.stringify({ schema: 'kovo.merge-train-queue/v1', entries: [] }),
  )
  const now = Date.now()
  const row = (id: string, ageMin: number) =>
    JSON.stringify({ ...started(id, 0), ts: new Date(now - ageMin * MIN).toISOString() })
  writeFileSync(
    join(dir, 'post-merge-reviews.jsonl'),
    `${row('kernel-r305-stale', 150)}\n${row('kernel-r305-fresh', 5)}\n`,
  )
  const env = { ...process.env, KOVO_STATE_DIR: dir, KOVO_GATE_STATE_DIR: dir }
  const j = spawnSync(process.execPath, [WATCHDOG, '--json'], { env, encoding: 'utf8' })
  assert.equal(j.status, 0, j.stderr)
  const v = JSON.parse(j.stdout)
  assert.equal(v.kind, 'healthy')
  assert.equal(v.reason, 'queue_empty')
  assert.deepEqual(v.staleKernelReviews, [
    { id: 'r305-stale', ageMin: 150, targetSha: 'c'.repeat(40) },
  ])
  const txt = spawnSync(process.execPath, [WATCHDOG], { env, encoding: 'utf8' })
  assert.equal(txt.status, 0, txt.stderr)
  assert.deepEqual(txt.stdout.trim().split('\n').slice(1), [
    `${KERNEL_REVIEW_STALE} id=r305-stale age_min=150 target=${'c'.repeat(40)}`,
  ])
  assert.match(txt.stderr, /^RELEASE_READINESS_MISSING /m)
  // A rejected review the readiness record still lists as open is stale too.
  const rejected = { ...range('kernel-r305-rejected'), ts: new Date(now).toISOString() }
  const verdict = {
    kind: 'review_done',
    ...rejected,
    verdict: 'R305_REJECTED',
    findings: 1,
    openP0: 0,
  }
  writeFileSync(
    join(dir, 'post-merge-reviews.jsonl'),
    `${row('kernel-r305-rejected', 130)}\n${JSON.stringify(verdict)}\n`,
  )
  const blocker = { kind: 'kernel_review', id: 'r305-rejected', commit: 'e'.repeat(40), since: '' }
  const record = { schema: 'kovo.release-readiness/v1', blockers: [blocker], newest: null }
  writeFileSync(join(dir, 'release-readiness.json'), JSON.stringify(record))
  const open = spawnSync(process.execPath, [WATCHDOG], { env, encoding: 'utf8' })
  assert.equal(open.stderr, '')
  assert.match(
    open.stdout,
    new RegExp(`^${KERNEL_REVIEW_STALE} id=r305-rejected age_min=130 `, 'm'),
  )
  // A malformed ledger line: the verdict still prints, but the stale list is untrusted (exit 2).
  writeFileSync(join(dir, 'post-merge-reviews.jsonl'), '{torn\n')
  const bad = spawnSync(process.execPath, [WATCHDOG, '--json'], { env, encoding: 'utf8' })
  assert.equal(bad.status, 2)
  assert.match(bad.stderr, /1 malformed line/)
})

test('pending-signoffs digest (real process): temp git repo, verdict touched + >700L flagged, OSS scan run', t => {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-signoff-digest-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  const put = (path: string, text: string) => {
    mkdirSync(dirname(join(repo, path)), { recursive: true })
    writeFileSync(join(repo, path), text)
  }
  git('init', '-q', '-b', 'main')
  put('README.md', 'app-a\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const base = git('rev-parse', 'HEAD')
  put('src/server/verify/policy-corroboration/verdict.ts', 'export const v = 1\n')
  put('src/server/kernel/app-a.ts', 'x\n'.repeat(LARGE_FILE_LINES + 5))
  put('scripts/app-a-baseline.json', '{}\n')
  put(
    'tests/app-a.test.ts',
    `import { test } from 'node:test'\ntest${SKIP_CALL}'app-a', () => {})\n`,
  )
  put('tests/app-b.test.ts', `import { test } from 'node:test'\ntest('app-b', () => {})\n`)
  put(`${CASES}app-a.mts`, `import { send } from '../wire-helpers.mts'\n`)
  put(`${CASES}app-b.mts`, `import { settle } from '../../../../src/server/kernel/app-b.ts'\n`)
  git('add', '-A')
  git('commit', '-q', '-m', 'head')
  const r = spawnSync(
    process.execPath,
    [SIGNOFFS, 'digest', '--base', base, '--repo', repo, '--json'],
    {
      encoding: 'utf8',
    },
  )
  assert.equal(r.status, 0, r.stderr)
  const d = JSON.parse(r.stdout)
  assert.equal(d.base, base)
  assert.equal(d.verdictUntouched, false)
  assert.deepEqual(d.verdictFilesTouched, ['src/server/verify/policy-corroboration/verdict.ts'])
  assert.equal(d.kernelFilesTouched, 1)
  assert.deepEqual(d.baselineFiles, ['scripts/app-a-baseline.json'])
  assert.deepEqual(d.largeFiles, [
    { path: 'src/server/kernel/app-a.ts', lines: LARGE_FILE_LINES + 5 },
  ])
  assert.deepEqual(d.ossScan, { kind: 'pass' })
  assert.deepEqual(d.parkedTests, [{ path: 'tests/app-a.test.ts', line: 2, match: SKIP_CALL }])
  assert.deepEqual(d.gauntletCasesWithoutKernelImport, [`${CASES}app-a.mts`])
  // A --head that is not the checkout never borrows the checkout's OSS verdict.
  const off = spawnSync(
    process.execPath,
    [SIGNOFFS, 'digest', '--base', base, '--head', base, '--repo', repo],
    {
      encoding: 'utf8',
    },
  )
  assert.equal(off.status, 0, off.stderr)
  assert.match(off.stdout, /OSS-name scan: SKIPPED/)
  assert.match(off.stdout, /verdict\.ts untouched: yes/)
  assert.match(off.stdout, /parked tests \(todo\/skip\) in changed tests\/\*\*: none/)
  assert.match(off.stdout, /\(mock-only\): none/)
  const usage = spawnSync(process.execPath, [SIGNOFFS, 'digest', '--repo', repo], {
    encoding: 'utf8',
  })
  assert.equal(usage.status, 2)
  assert.match(usage.stderr, /digest needs --base/)
})
