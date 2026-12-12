/**
 * kovo-dispatch DONE rows carry an inline 1-line root cause (`cause="<tag>"`) right after the status word, so a
 * coordinator reads WHY a job failed from the <= 2 KB compact terminal output instead of opening the log.
 * In-process cases feed the REAL producer (`formatSummary`) through the REAL capped console; the CLI case spawns
 * the actual `kovo-dispatch.mjs` against a temp repo with a PATH-shim `claude` that fails.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  DISPATCH_OUTPUT_CAP_BYTES,
  LINE_MAX_BYTES,
  ROOT_CAUSE_MAX_BYTES,
  clipSummaryRow,
  createCompactConsole,
  failureRootCause,
} from '../scripts/lib/kovo-dispatch-compact-output.mts'

type Fn = (...a: any[]) => any
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const results = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-results.mjs')).href
)) as Record<string, Fn>

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const bytes = (s: string) => Buffer.byteLength(s, 'utf8')

function row(over: Record<string, unknown>) {
  return {
    stream: 'rc-job',
    mode: 'implement',
    model: 'opus',
    node: 'kovo-worker-2',
    exit: 1,
    detail: 'merge-failed',
    branch: 'agents/rc-job',
    sha: 'fedcba9876543210',
    merge: null,
    log: '/logs/rc-job.log',
    tail: '',
    ...over,
  }
}
const gate = (phase: string, ...tail: string[]) =>
  [
    `-- FAIL ${phase} (last ${tail.length} log lines)`,
    ...tail.map(l => `   | ${l}`),
    `worker-gate: FAILED_PHASES=${phase}`,
  ].join('\n')
const bounced = (summary: string) =>
  row({ merge: { exit: 1, line: 'merge-train: FAILED gate', summary } })

/** The STATUS cell of the single formatSummary row (between EXIT and LOG). */
function statusCell(r: Record<string, unknown>): string {
  const line = results.formatSummary([r], 1).split('\n')[2]!
  return line.split(' | ')[5]!
}

describe('DONE row root cause: extraction', () => {
  it('preflight test failure -> failed=<test file> (PRE_ENQUEUE_FAIL and merge-stream first-failing-test)', () => {
    const pre = bounced(
      'PRE_ENQUEUE_FAIL rc-job reason=test-failure selected=3 failed=tests/foo.test.ts first_error="expected 1"',
    )
    assert.equal(
      statusCell(pre).split(' ').slice(0, 2).join(' '),
      'merge-failed cause="failed=tests/foo.test.ts"',
    )
    const ms = bounced(
      gate('fast tests', 'not ok 3 - widget', '  first-failing-test: tests/bar.test.ts'),
    )
    assert.equal(failureRootCause(ms), 'failed=tests/bar.test.ts')
  })

  it('tsc error -> TS<code> <file>', () => {
    const r = bounced(
      gate(
        'typecheck',
        "worker/bridge.ts(3,9): error TS2307: Cannot find module './gone' or its corresponding type declarations.",
      ),
    )
    assert.equal(failureRootCause(r), 'TS2307 worker/bridge.ts')
    assert.match(
      statusCell(r),
      /^merge-failed cause="TS2307 worker\/bridge\.ts" merge=failed checks=ok /,
    )
  })

  it('provenance failure -> missing_fixes_trailer <sha>', () => {
    const r = bounced(
      gate(
        'fix provenance trailer guard',
        "missing_fixes_trailer: commit abcdef12 touches kernel files — add a 'Fixes: <ID>' trailer resolving in plans/*.md",
      ),
    )
    assert.equal(failureRootCause(r), 'missing_fixes_trailer abcdef12')
  })

  it('unwired export -> new-unwired-export: <key>', () => {
    const r = bounced(
      gate(
        'check-unwired',
        'FAIL [new-unwired-export]: scripts/lib/foo.mts#foo (function; tests=[])',
      ),
    )
    assert.equal(failureRootCause(r), 'new-unwired-export: scripts/lib/foo.mts#foo')
  })

  it('hard stops win over gate noise; lease violations; FAILED_PHASES is the structured fallback', () => {
    const review = bounced(
      `KERNEL_REVIEW_REJECT counterexample: x\nsrc/a.ts(1,1): error TS1005: ';' expected`,
    )
    assert.equal(failureRootCause(review), 'KERNEL_REVIEW_REJECT')
    const lease = row({
      merge: null,
      tail: 'lease-violation (2 file(s) outside lease): src/a.ts,src/b.ts',
    })
    assert.equal(failureRootCause(lease), 'lease-violation: src/a.ts,src/b.ts')
    assert.equal(
      failureRootCause(bounced(gate('oxfmt-changed', 'some unformatted output'))),
      'phase=oxfmt-changed',
    )
  })

  it('a clean row has no cause; a failed merge ignores the worker tail (errors it may have fixed)', () => {
    const clean = row({ exit: 0, detail: null, merge: { exit: 0 }, tail: 'error TS2307 stale' })
    assert.equal(failureRootCause(clean), null)
    assert.doesNotMatch(statusCell(clean), /cause=/)
    const r = row({
      merge: {
        exit: 1,
        line: 'merge-train: FAILED gate',
        summary: gate('fast tests', '  first-failing-test: tests/x.test.ts'),
      },
      tail: 'src/old.ts(1,1): error TS2307: fixed long ago',
    })
    assert.equal(failureRootCause(r), 'failed=tests/x.test.ts')
  })

  it('worker tail: dispatch-worker reason first, newest line wins, unknown prose yields no cause', () => {
    const tail = [
      'src/old.ts(1,1): error TS2304: quoted in the result body',
      'handoff: /h/x.kovo-handoff.json reason=claude-exit:1 (after transient retry: claude-exit:1)',
    ].join('\n')
    assert.equal(
      failureRootCause(row({ tail })),
      'claude-exit:1 (after transient retry: claude-exit:1)',
    )
    const newest = row({ tail: 'Error: first boom\nTypeError: second boom' })
    assert.equal(failureRootCause(newest), 'TypeError: second boom')
    const prose = row({ tail: 'the gate output explains a failure in detail\nmore prose' })
    assert.equal(failureRootCause(prose), null)
  })

  it('the field is secret-redacted, quote/pipe-safe and clipped to ROOT_CAUSE_MAX_BYTES', () => {
    const r = row({ tail: `Error: auth "failed" | token=ghp_${'a'.repeat(40)} ${'x'.repeat(300)}` })
    const cell = statusCell(r)
    const cause = /cause="([^"]*)"/.exec(cell)?.[1]
    assert.ok(cause, cell)
    assert.ok(bytes(cause) <= ROOT_CAUSE_MAX_BYTES, cause)
    assert.ok(cause.endsWith('…'), cause)
    assert.doesNotMatch(cell, /ghp_a{12}/)
    assert.doesNotMatch(cause, /\|/)
    assert.match(cause, /^Error: auth 'failed' \/ token=<redacted>/)
  })
})

describe('DONE row root cause: 2 KB compact output', () => {
  it('5 failed jobs with multi-KB tails: <= 2048 bytes, every row keeps its cause and its LOG path', () => {
    const term = { out: '', err: '' }
    const path = '/state/logs/kovo-dispatch-20261212T000000000Z-1-abcd.log'
    let logged = ''
    const con = createCompactConsole({
      out: { write: (c: string) => (term.out += c) },
      err: { write: (c: string) => (term.err += c) },
      log: { path, write: c => (logged += String(c)), close() {} },
    })
    con.arm()
    con.stderr.write('[kovo-dispatch] start jobs=5 pool=auto base=0123abcd auto_merge=1\n')
    for (let i = 0; i < 5; i++)
      con.stderr.write(
        `[run-batch] HANDOFF_IMMEDIATE job=feat-root-cause-stream-number-${i} exit=1\n`,
      )
    const deep = '/home/u/.local/state/kovo/logs'
    const causes = [
      'PRE_ENQUEUE_FAIL s reason=test-failure failed=tests/foo.test.ts',
      gate('typecheck', 'worker/bridge.ts(3,9): error TS2307: Cannot find module'),
      gate('fix provenance trailer guard', 'missing_fixes_trailer: commit abcdef12 touches kernel'),
      gate('check-unwired', 'FAIL [new-unwired-export]: scripts/lib/foo.mts#foo (function)'),
      'KERNEL_REVIEW_REJECT counterexample',
    ]
    const rows = causes.map((summary, i) =>
      row({
        stream: `feat-root-cause-stream-number-${i}`,
        branch: `agents/feat-root-cause-stream-number-${i}`,
        merge: { exit: 1, line: 'merge-train: FAILED gate', summary },
        log: `${deep}/batch-20261212T000000Z-1-feat-root-cause-stream-number-${i}.log`,
        tail: Array.from(
          { length: 40 },
          (_, k) => `worker prose ${k}: ${'lorem ipsum '.repeat(20)}`,
        ).join('\n'),
      }),
    )
    con.stdout.write(results.formatSummary(rows, 1))
    con.finish()
    const all = `${term.out}${term.err}`
    assert.ok(bytes(all) <= DISPATCH_OUTPUT_CAP_BYTES, `${bytes(all)} bytes:\n${all}`)
    const want = [
      'failed=tests/foo.test.ts',
      'TS2307 worker/bridge.ts',
      'missing_fixes_trailer abcdef12',
      'new-unwired-export: scripts/lib/foo.mts#foo',
      'KERNEL_REVIEW_REJECT',
    ]
    for (const [i, r] of rows.entries()) {
      const line = term.out.split('\n').find(l => l.startsWith(`${r.stream} | `))
      assert.ok(line, term.out)
      assert.ok(bytes(line) <= LINE_MAX_BYTES, line)
      assert.ok(line.includes(`| merge-failed cause="${want[i]}"`), line)
      assert.ok(line.endsWith(` | ${r.log}`), line)
    }
    assert.doesNotMatch(all, /worker prose/)
    assert.match(logged, /worker prose 39: /, 'the full tail stays in the dispatch log')
  })

  it('a long LOG path squeezes the trailing status facts first; the cause and the whole LOG path stay', () => {
    const log = `/${'very-deep-state-dir/'.repeat(5)}batch-20261212T000000Z-1-rc-job.log`
    const r = bounced(gate('typecheck', 'worker/bridge.ts(3,9): error TS2307: Cannot find module'))
    const full = results.formatSummary([{ ...r, log }], 1).split('\n')[2]!
    assert.ok(bytes(full) > LINE_MAX_BYTES, full)
    const clipped = clipSummaryRow(full)
    assert.ok(bytes(clipped) <= LINE_MAX_BYTES, clipped)
    assert.match(clipped, /\| merge-failed cause="TS2307 worker\/bridge\.ts"/)
    assert.ok(clipped.endsWith(` | ${log}`), clipped)
    assert.doesNotMatch(clipped, /sha=fedcba98/, 'the trailing facts were cut, not the cause')
  })
})

describe('kovo-dispatch CLI (real process): failing worker', () => {
  it(
    'DONE row carries the worker exit reason inline, total output <= 2048 bytes',
    { timeout: 20_000 },
    () => {
      const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-root-cause-')))
      roots.push(root)
      const repo = join(root, 'repo')
      mkdirSync(repo)
      const git = (...a: string[]) =>
        execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a])
      git('init', '-q', '-b', 'main')
      writeFileSync(join(repo, 'README.md'), 'x\n')
      symlinkSync(join(REPO_ROOT, 'scripts'), join(repo, 'scripts'))
      git('add', '-A')
      git('commit', '-q', '-m', 'init')
      const bin = join(root, 'bin')
      mkdirSync(bin)
      const claude = join(bin, 'claude')
      writeFileSync(
        claude,
        `#!/usr/bin/env node
process.stdin.resume()
process.stdin.on('end', () => {
  for (let i = 0; i < 60; i++) console.error('worker prose ' + i + ': ' + 'lorem ipsum '.repeat(10))
  process.exit(1)
})
`,
      )
      chmodSync(claude, 0o755)
      writeFileSync(join(root, 'brief.md'), 'Report on the seam.\n')
      const state = join(root, 'state')
      const env: Record<string, string | undefined> = {
        ...process.env,
        PATH: `${bin}:${process.env.PATH}`,
        KOVO_DISPATCH_CLAUDE_BIN: claude,
        KOVO_DISPATCH_TRANSIENT_RETRY_MS: '0',
        KOVO_COMPUTE_POOL: 'local',
        KOVO_POOL_OFF: '1',
        CI: '',
        KOVO_STATE_DIR: state,
        KOVO_DISPATCH_LOG_DIR: join(state, 'logs'),
        KOVO_DISPATCH_RESEARCH_HANDOFF_DIR: join(state, 'handoffs'),
        KOVO_WORKER_REGISTRY: '0',
        KOVO_WORKER_MEM_CAP: '0',
        KOVO_DISPATCH_AUTO_FALLBACK: 'none',
        KOVO_NO_REMOTE_SYNC: '1',
      }
      delete env.KOVO_DISPATCH_VERBOSE
      const r = spawnSync(
        process.execPath,
        [SCRIPT, '--stream', 'rc-cli', '--prompt-file', join(root, 'brief.md'), '--mode', 'ops'],
        { cwd: repo, env, encoding: 'utf8', timeout: 15_000 },
      )
      const all = `${r.stdout}${r.stderr}`
      assert.notEqual(r.status, 0, all)
      assert.ok(bytes(all) <= DISPATCH_OUTPUT_CAP_BYTES, `${bytes(all)} bytes:\n${all}`)
      assert.match(
        r.stdout,
        /^rc-cli \| ops \| opus \| local \| \d+ \| handoff cause="claude-exit:1[^"]*" .* \| \S+\.log$/m,
        all,
      )
      assert.doesNotMatch(all, /worker prose/)
    },
  )
})
