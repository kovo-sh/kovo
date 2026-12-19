/**
 * `.agents/skills/**` + `.agents/rules/**` single-read hard gate (`scripts/check-skill-read-limits.ts`): every
 * real skill and rule doc fits the read_file platform boundary (<= 46,080 bytes AND <= 800 lines), synthetic files exactly at either
 * boundary pass, one byte / one line over fails with an actionable message, an unreadable tree fails closed,
 * and worker-gate registers the check as an in-process static check.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  MAX_SKILL_READ_BYTES,
  MAX_SKILL_READ_LINES,
  ROOM_SKILLS_DIR,
  SKILLS_DIR,
  checkSkillReadLimits,
  countLines,
  main,
} from '../scripts/check-skill-read-limits.ts'
import {
  parseStaticCheckSpecs,
  specId,
  supportsInProcess,
} from '../scripts/lib/static-check-specs.mts'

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

/** Writes `files` (paths relative to `.agents/<tree>/`) into an existing temp repo. */
function writeTree(root: string, tree: string, files: Record<string, string | Buffer>): void {
  for (const [rel, body] of Object.entries(files)) {
    const path = join(root, '.agents', tree, rel)
    mkdirSync(join(path, '..'), { recursive: true })
    writeFileSync(path, body)
  }
}

const writeRules = (root: string, files: Record<string, string | Buffer>): void =>
  writeTree(root, 'rules', files)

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

test('every real .agents/{skills,room-skills}/**/*.md file fits in one read_file call', () => {
  const report = checkSkillReadLimits()
  assert.equal(report.ok, true, report.errors.join('\n'))
  // Room-host-only skills may live under either tree (dual path across the room-skills move).
  for (const skill of ['room-manager', 'coordinator'])
    assert.ok(
      report.files.some(f =>
        [ROOM_SKILLS_DIR, SKILLS_DIR].some(dir => f.file === join(dir, skill, 'SKILL.md')),
      ),
      `${skill}/SKILL.md must be scanned under .agents/room-skills/ or .agents/skills/`,
    )
  for (const f of report.files)
    assert.ok(f.bytes <= 46080 && f.lines <= 800, `${f.file}: ${f.bytes} B / ${f.lines} L`)
})

test('every real .agents/rules/*.md file is scanned and fits in one read_file call', () => {
  const report = checkSkillReadLimits()
  assert.equal(report.ok, true, report.errors.join('\n'))
  const ruleFiles = readdirSync(join(REPO_ROOT, '.agents', 'rules')).filter(n => n.endsWith('.md'))
  assert.ok(ruleFiles.length > 0)
  for (const name of ruleFiles)
    assert.ok(
      report.files.some(f => f.file === join('.agents', 'rules', name)),
      `${name} must be scanned`,
    )
})

test('an oversized .agents/rules doc fails closed with a rule-specific fix', t => {
  const root = tempRepo(t, { 'a/SKILL.md': 'ok\n' })
  writeRules(root, {
    'ok.md': lines(800),
    'big.md': Buffer.alloc(46081, 'r'),
    'long.md': lines(801),
  })
  const report = checkSkillReadLimits(root)
  assert.equal(report.ok, false)
  assert.equal(report.errors.length, 2)
  const text = report.errors.join('\n')
  assert.match(text, /\.agents\/rules\/big\.md is over .*\(46081 bytes > 46080\)/)
  assert.match(text, /\.agents\/rules\/long\.md is over .*\(801 lines > 800\)/)
  assert.match(text, /narrower single-topic rule files/)
  assert.doesNotMatch(text, /ok\.md/)
})

test('.agents/rules is optional when absent but fails closed when empty or unreadable', t => {
  const absent = tempRepo(t, { 'a/SKILL.md': 'ok\n' })
  assert.equal(checkSkillReadLimits(absent).ok, true)
  const empty = tempRepo(t, { 'a/SKILL.md': 'ok\n' })
  mkdirSync(join(empty, '.agents', 'rules'))
  const emptyReport = checkSkillReadLimits(empty)
  assert.equal(emptyReport.ok, false)
  assert.match(emptyReport.errors.join('\n'), /no \*\.md files under .*rules/)
  const notDir = tempRepo(t, { 'a/SKILL.md': 'ok\n' })
  writeFileSync(join(notDir, '.agents', 'rules'), 'not a directory\n')
  const notDirReport = checkSkillReadLimits(notDir)
  assert.equal(notDirReport.ok, false)
  assert.match(notDirReport.errors.join('\n'), /cannot read .*rules/)
})

test('.agents/room-skills is scanned and fails closed when oversized, empty, or unreadable', t => {
  const absent = tempRepo(t, { 'a/SKILL.md': 'ok\n' })
  assert.equal(checkSkillReadLimits(absent).ok, true)
  const good = tempRepo(t, { 'a/SKILL.md': 'ok\n' })
  writeTree(good, 'room-skills', { 'r/SKILL.md': lines(800), 'r/ref/deep.md': 'ok\n' })
  const goodReport = checkSkillReadLimits(good)
  assert.equal(goodReport.ok, true, goodReport.errors.join('\n'))
  assert.ok(goodReport.files.some(f => f.file === join(ROOM_SKILLS_DIR, 'r', 'ref', 'deep.md')))
  const big = tempRepo(t, { 'a/SKILL.md': 'ok\n' })
  writeTree(big, 'room-skills', { 'r/SKILL.md': Buffer.alloc(46081, 'r'), 'r/ref.md': lines(801) })
  const bigText = checkSkillReadLimits(big).errors.join('\n')
  assert.match(bigText, /\.agents\/room-skills\/r\/SKILL\.md is over .*\(46081 bytes > 46080\)/)
  assert.match(bigText, /\.agents\/room-skills\/r\/ref\.md is over .*\(801 lines > 800\)/)
  assert.match(bigText, /on-demand reference doc/)
  const empty = tempRepo(t, { 'a/SKILL.md': 'ok\n' })
  mkdirSync(join(empty, ROOM_SKILLS_DIR))
  const emptyReport = checkSkillReadLimits(empty)
  assert.equal(emptyReport.ok, false)
  assert.match(emptyReport.errors.join('\n'), /no \*\.md files under .*room-skills/)
  const notDir = tempRepo(t, { 'a/SKILL.md': 'ok\n' })
  writeFileSync(join(notDir, ROOM_SKILLS_DIR), 'not a directory\n')
  const notDirReport = checkSkillReadLimits(notDir)
  assert.equal(notDirReport.ok, false)
  assert.match(notDirReport.errors.join('\n'), /cannot read .*room-skills/)
})

test('real CLI process exits 1 on an oversized rule and 0 on a clean tree', t => {
  const script = join(REPO_ROOT, 'scripts', 'check-skill-read-limits.ts')
  const good = tempRepo(t, { 'a/SKILL.md': 'ok\n' })
  writeRules(good, { 'r.md': 'ok\n' })
  writeTree(good, 'room-skills', { 'x/SKILL.md': 'ok\n' })
  const pass = spawnSync(process.execPath, [script, '--root', good], {
    encoding: 'utf8',
    timeout: 5_000,
  })
  assert.equal(pass.status, 0, pass.stderr)
  assert.match(pass.stdout, /skill-read-limits PASS 3 files/)
  const bad = tempRepo(t, { 'a/SKILL.md': 'ok\n' })
  writeRules(bad, { 'r.md': lines(801) })
  const fail = spawnSync(process.execPath, [script, '--root', bad], {
    encoding: 'utf8',
    timeout: 5_000,
  })
  assert.equal(fail.status, 1)
  assert.match(fail.stderr, /\.agents\/rules\/r\.md is over the read_file single-read limit/)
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
