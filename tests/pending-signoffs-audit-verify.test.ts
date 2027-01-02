/**
 * Read-only Opus 5.6 audits stay `overdue` until verified: kovo-dispatch records each clean research
 * row that ran claude-opus-5-6 in the sign-off ledger, `pending-signoffs.mts overdue` lists it from 15 minutes on,
 * and `verify-audit` / `mark-verified` closes it. The dispatch case runs the real CLI end to end (dispatch ->
 * run-batch -> worker-exec -> dispatch-worker -> job-done); only the `claude` binary is a shim.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { type TestContext, describe, test } from 'node:test'
import { recordAuditDeliveries } from '../scripts/lib/kovo-dispatch-signoff.mts'
import { loadPendingSignoffs, main, registerPendingSignoff } from '../scripts/pending-signoffs.mts'
import {
  type ChangedFile,
  LARGE_FILE_LINES,
  countLines,
  signoffAuditDigest,
  signoffAuditMarkdown,
} from '../scripts/lib/signoff-audit-digest.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO = resolve(import.meta.dirname, '..')
const DISPATCH = join(REPO, 'scripts', 'kovo-dispatch.mjs')
const T0 = Date.parse('2026-01-01T00:00:00.000Z')
const at = (minutes: number): string => new Date(T0 + minutes * 60_000).toISOString()

type Audit = { status: string; stream: string; model: string; report: string; verifier: string }
type Overdue = { reason: string; record: Audit }

/** The ledger CLI's own `main` in-process, output captured; `pending-signoffs-ledger.test.ts` spawns the real CLI. */
function ledgerMain(
  args: readonly string[],
  opts: Pick<NonNullable<Parameters<typeof main>[1]>, 'env' | 'cwd' | 'now'>,
) {
  const io = { stdout: '', stderr: '' }
  const code = main(args, {
    ...opts,
    stdout: { write: (s: string) => (io.stdout += s) },
    stderr: { write: (s: string) => (io.stderr += s) },
  })
  return { code, ...io }
}

function sandbox(t: TestContext) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'audit-verify-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'pending-signoffs.jsonl')
  const env = { PATH: process.env.PATH ?? '', HOME: dir, KOVO_PENDING_SIGNOFFS_PATH: file }
  /** The CLI's own `main` with the clock set to T0 + `minutes`. */
  const cli = (minutes: number, ...args: string[]) =>
    ledgerMain(args, { env, cwd: dir, now: () => at(minutes) })
  const overdue = (minutes: number, ...extra: string[]) =>
    JSON.parse(cli(minutes, 'overdue', '--json', ...extra).stdout) as Overdue[]
  const lines: string[] = []
  const deliver = (minutes: number, row: Partial<Parameters<typeof recordAuditDeliveries>[0][0]>) =>
    recordAuditDeliveries(
      [
        {
          stream: 'a',
          mode: 'research',
          model: 'opus-56',
          exit: 0,
          out: join(dir, 'a.md'),
          ...row,
        },
      ],
      { env, say: l => lines.push(l), now: () => at(minutes) },
    )
  return { dir, file, env, cli, overdue, deliver, lines }
}

describe('unverified Opus 5.6 audit deliveries', () => {
  for (const [model, verb] of [
    ['opus-56', 'verify-audit'],
    ['opus-cyber-56', 'mark-verified'],
    ['claude-opus-5-6', 'verify-audit'],
  ] as const)
    test(`${model}: overdue from 15 minutes on, closed by ${verb}`, t => {
      const s = sandbox(t)
      s.deliver(0, { model })
      assert.match(s.lines[0] ?? '', /AUDIT_DELIVERED stream=a /)
      assert.deepEqual(s.overdue(14), [])
      assert.equal(s.overdue(6, '--minutes', '5').length, 1)
      const [late, ...rest] = s.overdue(16)
      assert.equal(rest.length, 0)
      assert.equal(late?.reason, 'audit_unverified')
      assert.equal(late?.record.model, model)
      assert.match(
        s.cli(16, 'overdue').stdout,
        /^OVERDUE reason=audit_unverified AUDIT_DELIVERED {2}stream=a /,
      )
      const closed = s.cli(17, verb, '--stream', 'a', '--verifier', 'neon-high:run-7')
      assert.equal(closed.code, 0, closed.stderr)
      assert.equal(s.cli(60, 'overdue').stdout, 'no overdue sign-offs\n')
      const [kept] = JSON.parse(s.cli(60, 'list', '--status', 'AUDIT_VERIFIED', '--json').stdout)
      assert.equal(kept.verifier, 'neon-high:run-7')
      assert.equal(kept.verifiedAt, at(17))
      assert.equal(s.cli(61, verb, '--stream', 'a', '--verifier', 'again').code, 2)
    })

  test('failed, non-research and other-model rows are never recorded', t => {
    const s = sandbox(t)
    s.deliver(0, { exit: 1 })
    s.deliver(0, { mode: 'implement' })
    s.deliver(0, { model: 'fable' })
    s.deliver(0, { model: 'fable-cyber' })
    assert.equal(s.cli(60, 'list').stdout, 'no pending sign-offs\n')
    assert.deepEqual(s.lines, [])
  })

  test('verification needs a verifier and one unambiguous report; a re-delivery is unverified again', t => {
    const s = sandbox(t)
    s.deliver(0, {})
    s.deliver(0, { out: null, log: join(s.dir, 'b.log') })
    const noRef = s.cli(1, 'verify-audit', '--stream', 'a')
    assert.equal(noRef.code, 2)
    assert.match(noRef.stderr, /--verifier must be a non-empty string/)
    const verify = (...extra: string[]) =>
      s.cli(1, 'verify-audit', '--stream', 'a', '--verifier', 'neon', ...extra)
    assert.match(verify().stderr, /2 unverified audits; pass --report/)
    assert.equal(verify('--report', 'a.md').code, 0)
    assert.deepEqual(
      s.overdue(20).map(o => o.record.report),
      [join(s.dir, 'b.log')],
    )
    s.deliver(30, {})
    assert.equal(s.overdue(46).length, 2)
  })

  test('audits and milestone sign-offs share the file without disturbing each other', t => {
    const s = sandbox(t)
    s.deliver(0, {})
    const signoff = { originRoom: 'jam', milestoneId: 'm', expectedBranches: [], dagRunIds: [] }
    registerPendingSignoff({ ...signoff, baseSha: null, note: null, now: at(0) }, s.file)
    assert.equal(s.cli(0, 'mark-due', '--room', 'jam', '--milestone', 'm').code, 0)
    assert.deepEqual(
      s.overdue(20).map(o => o.reason),
      ['due_elapsed', 'audit_unverified'],
    )
    assert.equal(s.cli(20, 'accept', '--room', 'jam').code, 0)
    assert.deepEqual(
      s.overdue(20).map(o => o.reason),
      ['audit_unverified'],
    )
    assert.equal(loadPendingSignoffs(s.file).length, 1)
    writeFileSync(s.file, '{"status":"AUDIT_DELIVERED","stream":"a"}\n')
    const torn = s.cli(20, 'overdue')
    assert.equal(torn.code, 1)
    assert.match(torn.stderr, /pending-signoffs\.jsonl:1: model must be a non-empty string/)
  })

  test('a ledger failure is reported and never throws into the settled dispatch', t => {
    const s = sandbox(t)
    writeFileSync(s.file, 'not json\n')
    s.deliver(0, {})
    assert.match(s.lines[0] ?? '', /AUDIT_LEDGER_FAILED stream=a /)
    assert.equal(readFileSync(s.file, 'utf8'), 'not json\n')
  })
})

const CLAUDE_SHIM = `#!/usr/bin/env node
const out = (v) => process.stdout.write(JSON.stringify(v) + '\\n')
out({ type: 'system', subtype: 'init', model: 'claude-opus-5-6', session_id: 's1' })
const text = 'audit report'
out({ type: 'assistant', message: { model: 'claude-opus-5-6', content: [{ type: 'text', text }] } })
out({ type: 'result', subtype: 'success', is_error: false, result: text })
`

test('kovo-dispatch (real processes) records a finished opus-56 research job; the CLI main closes it', async t => {
  const s = sandbox(t)
  const repo = join(s.dir, 'repo')
  mkdirSync(repo)
  const env = {
    ...s.env,
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@example.invalid',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@example.invalid',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_POOL_OFF: '1',
    KOVO_STATE_DIR: join(s.dir, 'state'),
    KOVO_TMP_DIR: join(s.dir, 'tmp'),
    KOVO_DISPATCH_CLAUDE_BIN: join(s.dir, 'claude'),
  }
  const git = (...args: string[]) => execFileSync('git', args, { cwd: repo, env })
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'a.txt'), 'a\n')
  git('add', '.')
  git('commit', '-qm', 'init')
  writeFileSync(join(s.dir, 'claude'), CLAUDE_SHIM, { mode: 0o755 })
  const brief = join(s.dir, 'brief.md')
  writeFileSync(brief, '# Task audit\n\nRead the helper module and summarize it.\n')
  const out = join(s.dir, 'report.md')
  const job = ['--stream', 'audit-x', '--prompt-file', brief, '--mode', 'research']
  const flags = ['--model', 'opus-56', '--out', out, '--repo', repo, '--pool', 'local']
  const r = await spawnAsync(t, process.execPath, [DISPATCH, ...job, ...flags], {
    cwd: REPO,
    env,
    signal: t.signal,
  })
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  assert.equal(readFileSync(out, 'utf8'), 'audit report\n')
  const cli = (...args: string[]) => ledgerMain(args, { env, cwd: repo })
  const [late] = JSON.parse(cli('overdue', '--minutes', '0', '--json').stdout) as Overdue[]
  assert.equal(late?.reason, 'audit_unverified')
  assert.deepEqual(
    [late?.record.stream, late?.record.model, late?.record.report],
    ['audit-x', 'opus-56', out],
  )
  const done = cli('verify-audit', '--stream', 'audit-x', '--verifier', 'neon-high')
  assert.equal(done.code, 0, done.stderr)
  assert.equal(cli('overdue', '--minutes', '0').stdout, 'no overdue sign-offs\n')
})

const SIGNOFFS = join(REPO, 'scripts/pending-signoffs.mts')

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

// ── Real process ───────────────────────────────────────────────────────────────────────────────────────────────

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
