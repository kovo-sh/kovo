/**
 * ci-auto-heal post-merge `git push` budget: once the heal branch lands locally (merge-stream with
 * KOVO_DEFER_RED_LOCK_CLEAR=1), the push to origin runs while the single-healer pid lock is held and
 * before main-red.lock is cleared. A stalled origin (half-open TCP, credential-helper wait) must not
 * pin both locks forever: the push exec must carry a finite timeout (defaultExec forwards
 * `opts.timeout` to spawnSync; without it spawnSync never returns). A timed-out push (defaultExec's
 * signal-kill shape, code 1) must escalate, keep main-red.lock, and release the pid lock.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
type Fn = (...args: any[]) => any
const mod = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'ci-auto-heal.mjs')).href
)) as Record<string, any> & { main: Fn }

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})

const HEAD = 'c'.repeat(40)
const JOBS = {
  jobs: [
    {
      name: 'fast-tests (1)',
      conclusion: 'failure',
      steps: [{ name: 'Run fast hermetic unit suites', conclusion: 'failure' }],
    },
  ],
}
const LOG =
  'fast-tests (1)\tRun fast hermetic unit suites\t2026-12-04T10:01:00.000Z   ' +
  'FAIL tests/widget.test.ts (1 unlisted / 4 cases, 120ms) — exit 1\n' +
  'fast-tests (1)\tRun fast hermetic unit suites\t2026-12-04T10:01:00.000Z       ' +
  'AssertionError: expected 1 to equal 2'
const RUNS = [
  {
    databaseId: 900,
    headSha: HEAD,
    status: 'completed',
    conclusion: 'failure',
    createdAt: '2026-12-04T10:00:00Z',
    url: 'https://example.invalid/runs/900',
  },
]

interface ExecOpts {
  cwd?: string
  timeout?: number
  env?: Record<string, string>
}
type Reply = { code: number; stdout: string; stderr: string; timedOut?: boolean }

function healOnce(pushReply: Reply, fetchReply: Reply = { code: 0, stdout: '', stderr: '' }) {
  const dir = mkdtempSync(join(tmpdir(), 'ci-heal-push-budget-'))
  tmpRoots.push(dir)
  const root = join(dir, 'repo')
  mkdirSync(join(root, 'scripts'), { recursive: true })
  writeFileSync(
    join(root, 'scripts', 'kernel-manifest.json'),
    JSON.stringify({ version: 1, files: [], entries: [] }),
  )
  const state = join(dir, 'state')
  const env = {
    KOVO_CI_HEAL_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'),
    KOVO_GH_BIN: 'gh',
  }
  const pushCalls: ExecOpts[] = []
  const remoteCalls: { argv: string; timeout: number | undefined }[] = []
  const exec = (cmd: string, args: string[], opts: ExecOpts = {}): Reply => {
    const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
    if (cmd === 'gh' || (cmd === 'git' && (args.includes('push') || args.includes('fetch'))))
      remoteCalls.push({ argv: `${cmd} ${args.join(' ')}`, timeout: opts.timeout })
    if (cmd === 'git' && args.includes('fetch')) return fetchReply
    if (cmd === 'gh' && args[1] === 'list') return ok(JSON.stringify(RUNS))
    if (cmd === 'gh' && args[1] === 'view' && args.includes('--json'))
      return ok(JSON.stringify(JOBS))
    if (cmd === 'gh' && args[1] === 'view') return ok(LOG)
    if (cmd === 'git' && args.includes('rev-parse')) return ok(`${HEAD}\n`)
    if (cmd === 'git' && args.includes('push')) {
      pushCalls.push(opts)
      return pushReply
    }
    return ok()
  }
  const out: string[] = []
  const errs: string[] = []
  const code = mod.main(['--heal', '--json', '--root', root], {
    exec,
    env,
    stderr: (s: string) => errs.push(s),
    now: () => '2026-12-04T00:00:00Z',
    stdout: (s: string) => out.push(s),
  })
  const json = JSON.parse(out.join('').trim().split('\n').pop()!)
  const lockFile = join(state, 'main-red.lock')
  const pidFile = join(state, 'ci-heal.pid')
  return { code, json, pushCalls, remoteCalls, errs, state, lockFile, pidFile }
}

describe('ci-auto-heal post-merge push budget', () => {
  it('the post-merge git push carries a finite exec timeout (a stalled origin cannot pin the locks)', () => {
    const r = healOnce({ code: 0, stdout: '', stderr: '' })
    assert.equal(r.json.status, 'HEALED', JSON.stringify(r.json))
    assert.equal(r.pushCalls.length, 1, 'exactly one push after the local merge')
    const timeout = r.pushCalls[0].timeout
    assert.ok(
      typeof timeout === 'number' && Number.isFinite(timeout) && timeout > 0,
      `git push must run with a bounded timeout while holding ci-heal.pid + main-red.lock; got ${String(timeout)}`,
    )
  })

  it('a timed-out push escalates, keeps main-red.lock, and releases the pid lock', () => {
    // defaultExec reports a spawnSync timeout kill (status null, signal set) as code 1.
    const r = healOnce({ code: 1, stdout: '', stderr: '' })
    assert.equal(r.code, 2)
    assert.equal(r.json.status, 'COORDINATOR_ESCALATE')
    assert.equal(r.json.reason, 'push_failed_after_local_merge')
    assert.ok(existsSync(r.lockFile), 'main-red.lock stays until a push succeeds')
    assert.match(readFileSync(r.lockFile, 'utf8'), /source=ci_auto_heal/)
    assert.equal(existsSync(r.pidFile), false, 'single-healer pid lock released')
  })

  it('every origin / GitHub round-trip (gh, git fetch, git push) carries the registered remote budget', () => {
    const r = healOnce({ code: 0, stdout: '', stderr: '' })
    const kinds = new Set(r.remoteCalls.map(c => c.argv.split(' ').slice(0, 2).join(' ')))
    for (const k of ['gh run', 'git -C']) assert.ok(kinds.has(k), [...kinds].join(','))
    for (const c of r.remoteCalls)
      assert.equal(c.timeout, mod.REMOTE_EXEC_TIMEOUT_MS, `unbounded remote wait: ${c.argv}`)
    assert.ok(mod.REMOTE_EXEC_TIMEOUT_MS > 0 && Number.isFinite(mod.REMOTE_EXEC_TIMEOUT_MS))
  })

  it('a budget-killed push escalates as push_timed_out_after_local_merge (loud, lock kept)', () => {
    const r = healOnce({
      code: 1,
      stdout: '',
      stderr: 'ci-auto-heal: git -C timed out',
      timedOut: true,
    })
    assert.equal(r.json.status, 'COORDINATOR_ESCALATE')
    assert.equal(r.json.reason, 'push_timed_out_after_local_merge')
    assert.ok(existsSync(r.lockFile))
    assert.equal(existsSync(r.pidFile), false)
  })

  it('a failed origin fetch is reported on stderr and in the event log (never silently ignored)', () => {
    const r = healOnce(
      { code: 0, stdout: '', stderr: '' },
      { code: 1, stdout: '', stderr: 'boom', timedOut: true },
    )
    assert.ok(
      r.errs.some(l => /git fetch origin main failed: boom/.test(l)),
      r.errs.join(''),
    )
    const events = readFileSync(join(r.state, 'ci-heal-log.jsonl'), 'utf8')
    assert.match(events, /"type":"origin_fetch_failed","timedOut":true/)
  })

  it('real process: defaultExec kills a child past its budget and reports timedOut + a loud stderr line', () => {
    const t0 = Date.now()
    const r = mod.defaultExec(process.execPath, ['-e', 'setTimeout(() => {}, 30000)'], {
      timeout: 200,
    })
    checkPerfBudget({
      file: import.meta.filename,
      name: 'budget-kill',
      ms: Date.now() - t0,
      budgetMs: 10_000,
    })
    assert.equal(r.code, 1)
    assert.equal(r.timedOut, true)
    assert.match(r.stderr, /timed out after 200ms/)
    const clean = mod.defaultExec(process.execPath, ['-e', 'process.stdout.write("ok")'], {
      timeout: 5000,
    })
    assert.deepEqual([clean.code, clean.stdout, clean.timedOut], [0, 'ok', false])
  })
})
