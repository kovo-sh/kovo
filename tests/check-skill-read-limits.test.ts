/**
 * `.agents/skills/**` single-read hard gate (`scripts/check-skill-read-limits.ts`): every real skill doc fits
 * the read_file platform boundary (<= 46,080 bytes AND <= 800 lines), synthetic files exactly at either
 * boundary pass, one byte / one line over fails with an actionable message, an unreadable tree fails closed,
 * and worker-gate registers the check as an in-process static check.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  MAX_SKILL_READ_BYTES,
  MAX_SKILL_READ_LINES,
  checkSkillReadLimits,
  countLines,
  main,
} from '../scripts/check-skill-read-limits.ts'
import { parseStaticCheckSpecs, specId, supportsInProcess } from '../scripts/run-static-checks.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

function tempRepo(
  t: { after: (fn: () => void) => void },
  files: Record<string, string | Buffer>,
): string {
  const root = mkdtempSync(join(tmpdir(), 'skill-read-limits-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, body] of Object.entries(files)) {
    const path = join(root, '.agents', 'skills', rel)
    mkdirSync(join(path, '..'), { recursive: true })
    writeFileSync(path, body)
  }
  return root
}

const lines = (n: number): string => 'x\n'.repeat(n)

test('boundaries are the read_file platform limits (46,080 bytes / 800 lines)', () => {
  assert.equal(MAX_SKILL_READ_BYTES, 46080)
  assert.equal(MAX_SKILL_READ_LINES, 800)
})

test('countLines ignores a trailing newline and counts an unterminated last line', () => {
  assert.equal(countLines(''), 0)
  assert.equal(countLines('a'), 1)
  assert.equal(countLines('a\n'), 1)
  assert.equal(countLines('a\nb'), 2)
  assert.equal(countLines('a\nb\n'), 2)
})

test('every real .agents/skills/**/*.md file fits in one read_file call', () => {
  const report = checkSkillReadLimits()
  assert.equal(report.ok, true, report.errors.join('\n'))
  assert.ok(
    report.files.some(f => f.file === join('.agents', 'skills', 'room-manager', 'SKILL.md')),
  )
  assert.ok(report.files.some(f => f.file === join('.agents', 'skills', 'coordinator', 'SKILL.md')))
  for (const f of report.files)
    assert.ok(f.bytes <= 46080 && f.lines <= 800, `${f.file}: ${f.bytes} B / ${f.lines} L`)
})

test('files exactly at both boundaries pass, including nested reference docs', t => {
  const root = tempRepo(t, {
    'a/SKILL.md': Buffer.alloc(46080, 'a'),
    'b/SKILL.md': lines(800),
    'b/ref/deep.md': 'ok\n',
  })
  const report = checkSkillReadLimits(root)
  assert.equal(report.ok, true, report.errors.join('\n'))
  assert.equal(report.files.length, 3)
})

test('one byte over fails with an actionable message', t => {
  const root = tempRepo(t, { 'a/SKILL.md': Buffer.alloc(46081, 'a') })
  const report = checkSkillReadLimits(root)
  assert.equal(report.ok, false)
  assert.equal(report.errors.length, 1)
  assert.match(
    report.errors[0]!,
    /a\/SKILL\.md is over the read_file single-read limit \(46081 bytes > 46080\)/,
  )
  assert.match(report.errors[0]!, /on-demand reference doc/)
})

test('one line over fails, even in a non-SKILL reference doc', t => {
  const root = tempRepo(t, { 'a/SKILL.md': 'ok\n', 'a/ref.md': lines(801) })
  const report = checkSkillReadLimits(root)
  assert.equal(report.ok, false)
  assert.match(report.errors.join('\n'), /a\/ref\.md .*\(801 lines > 800\)/)
})

test('a missing or empty skills tree fails closed instead of throwing', t => {
  const missing = checkSkillReadLimits(join(tmpdir(), 'no-such-dir-skill-read-limits'))
  assert.equal(missing.ok, false)
  assert.match(missing.errors.join('\n'), /cannot read/)
  const root = mkdtempSync(join(tmpdir(), 'skill-read-limits-empty-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, '.agents', 'skills'), { recursive: true })
  const empty = checkSkillReadLimits(root)
  assert.equal(empty.ok, false)
  assert.match(empty.errors.join('\n'), /no \*\.md files/)
})

test('main() returns 0/1 and honours --root', async t => {
  const good = tempRepo(t, { 'a/SKILL.md': 'ok\n' })
  const bad = tempRepo(t, { 'a/SKILL.md': lines(801) })
  const origLog = console.log
  const origErr = console.error
  console.log = () => {}
  console.error = () => {}
  try {
    assert.equal(await main(['--root', good]), 0)
    assert.equal(await main(['--root', bad, '--json']), 1)
    assert.equal(await main(['--root']), 1)
  } finally {
    console.log = origLog
    console.error = origErr
  }
})

test('worker-gate registers the skill read-limit gate as an in-process static check', () => {
  const res = spawnSync(
    'bash',
    [join(REPO_ROOT, 'scripts/worker-gate.sh'), '--print-static-checks'],
    { cwd: REPO_ROOT, encoding: 'utf8', timeout: 30_000 },
  )
  assert.equal(res.status, 0, res.stderr)
  const spec = parseStaticCheckSpecs(res.stdout).find(s => specId(s) === 'check-skill-read-limits')
  assert.ok(spec, 'check-skill-read-limits must be registered in worker-gate.sh')
  assert.ok(supportsInProcess(readFileSync(join(REPO_ROOT, spec.script), 'utf8')))
})
