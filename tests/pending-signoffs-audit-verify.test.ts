/**
 * Read-only Opus 5.6 audits stay `overdue` until verified: kovo-dispatch records each clean `opus-56` /
 * `opus-cyber-56` research row in the sign-off ledger, `pending-signoffs.mts overdue` lists it from 15 minutes on,
 * and `verify-audit` / `mark-verified` closes it. The dispatch case runs the real CLI end to end (dispatch ->
 * run-batch -> worker-exec -> dispatch-worker -> job-done); only the `claude` binary is a shim.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { type TestContext, describe, test } from 'node:test'
import { recordAuditDeliveries } from '../scripts/lib/kovo-dispatch-signoff.mts'
import { loadPendingSignoffs, main, registerPendingSignoff } from '../scripts/pending-signoffs.mts'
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
    s.deliver(0, { model: 'opus' })
    s.deliver(0, { model: 'opus-cyber' })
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
