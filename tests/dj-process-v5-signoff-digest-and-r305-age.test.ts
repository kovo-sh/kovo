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
const digestOf = (files: ChangedFile[]) =>
  signoffAuditDigest({
    base: 'a'.repeat(40),
    head: 'b'.repeat(40),
    files,
    ossScan: { kind: 'pass' },
  })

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

test(`R3-05 age: < ${KERNEL_REVIEW_SLA_MIN}m clean, >= ${KERNEL_REVIEW_SLA_MIN}m flagged; settled and 8-Rule reviews ignored`, () => {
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
  assert.deepEqual(staleKernelReviews(states.values(), NOW), [
    { id: 'r305-older-errored', ageMin: 300, targetSha: 'c'.repeat(40) },
    { id: 'r305-old', ageMin: KERNEL_REVIEW_SLA_MIN + 30, targetSha: 'c'.repeat(40) },
  ])
  assert.deepEqual(
    staleKernelReviews(foldReviewStates([started('kernel-r305-young', 119)]).values(), NOW),
    [],
  )
  const torn = foldReviewStates([{ ...started('kernel-r305-torn', 0), ts: 'not-a-time' }])
  assert.deepEqual(staleKernelReviews(torn.values(), NOW), [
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
  const usage = spawnSync(process.execPath, [SIGNOFFS, 'digest', '--repo', repo], {
    encoding: 'utf8',
  })
  assert.equal(usage.status, 2)
  assert.match(usage.stderr, /digest needs --base/)
})
