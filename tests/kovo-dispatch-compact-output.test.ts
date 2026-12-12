/**
 * kovo-dispatch compact output (scripts/lib/kovo-dispatch-compact-output.mts): a coordinator run emits <= 2048 bytes
 * on stdout + stderr (what lands in the calling room's background-task result) while the full transcript goes to
 * an on-disk dispatch log. In-process cases feed the REAL summary producers (formatSummary / formatDagSummary)
 * through the capped console; the end-to-end case spawns the real CLI on a 12-node `cmd` DAG.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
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
  compactOutputMode,
  createCompactConsole,
  installCompactDispatchOutput,
  terminalLine,
} from '../scripts/lib/kovo-dispatch-compact-output.mts'

type Fn = (...a: any[]) => any
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const results = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-results.mjs')).href
)) as Record<string, Fn>
const dag = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-dag.mjs')).href
)) as Record<string, Fn>
const dw = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/dispatch-worker.mjs')).href
)) as Record<string, Fn>

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
function tmp(): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-compact-out-')))
  roots.push(d)
  return d
}
const bytes = (s: string) => Buffer.byteLength(s, 'utf8')
const prose = (tag: string, n: number) =>
  Array.from(
    { length: n },
    (_, i) =>
      `${tag} worker prose line ${i}: ${'the gate output explains a failure in detail '.repeat(4)}`,
  )

/** A capped console over string terminals + a real dispatch-worker log sink; `run(feed)` returns terminal + log. */
function harness() {
  const term = { out: '', err: '' }
  const path = join(tmp(), 'worker-logs', 'kovo-dispatch-test.log')
  const log = dw.createLogSink(path)
  const con = createCompactConsole({
    out: { write: (c: string) => (term.out += c) },
    err: { write: (c: string) => (term.err += c) },
    log,
  })
  con.arm()
  return {
    path,
    con,
    done() {
      con.finish()
      log.close()
      return { ...term, all: term.out + term.err, log: readFileSync(path, 'utf8') }
    },
  }
}

/** The chatty pre-summary transcript of one implement job (reprobes, gate excerpts, timing lines, prose). */
function chatter(stream: string, write: (s: string) => unknown) {
  write(
    `[kovo-dispatch] start jobs=1 pool=auto base=0123abcd auto_merge=1 ${stream}:implement/opus title="Ship it"\n`,
  )
  for (let i = 1; i <= 8; i++)
    write(
      `[run-batch] POOL_REPROBE job=${stream} probes=${i} waited=${i * 5}s reason=pool_saturated\n`,
    )
  write(
    `PRE_ENQUEUE_FAIL ${stream} reason=test-failure selected=40 elapsed_ms=9123 first_error="boom"\n`,
  )
  for (const l of prose('excerpt', 30)) write(`${l}\n`)
  for (let i = 0; i < 20; i++) write(`GATE_FILE_MS {"tests/f${i}.test.ts":${i * 100}}\n`)
}

describe('compact console: single job', () => {
  it('pass: <= 2048 bytes with status, branch, sha, checks, merge and the log path; the log keeps everything', () => {
    const h = harness()
    chatter('cmp-a', h.con.stderr.write)
    const row = {
      stream: 'cmp-a',
      mode: 'implement',
      model: 'opus',
      node: 'local',
      exit: 0,
      detail: null,
      branch: 'agents/cmp-a',
      sha: 'abcdef1234567890',
      merge: { exit: 0, line: 'merge-train: LANDED' },
      log: '/logs/cmp-a.log',
      tail: '',
    }
    h.con.stdout.write(results.formatSummary([row], 0))
    const t = h.done()
    assert.ok(bytes(t.all) <= DISPATCH_OUTPUT_CAP_BYTES, `${bytes(t.all)} bytes:\n${t.all}`)
    assert.match(t.out, /^\[kovo-dispatch\] DONE exit=0 jobs=1 ok=1 handoff=0 failed=0 merged=1$/m)
    assert.match(
      t.out,
      /cmp-a \| implement \| opus \| local \| 0 \| clean merge=landed checks=ok branch=agents\/cmp-a sha=abcdef12 /,
    )
    assert.ok(t.out.trimEnd().endsWith(`[kovo-dispatch] LOG path=${h.path}`), t.out)
    assert.doesNotMatch(t.all, /POOL_REPROBE|GATE_FILE_MS|worker prose|STREAM \| MODE/)
    assert.match(t.err, /PRE_ENQUEUE_FAIL cmp-a reason=test-failure/)
    // full transcript on disk
    assert.equal((t.log.match(/POOL_REPROBE/g) ?? []).length, 8)
    assert.equal((t.log.match(/GATE_FILE_MS/g) ?? []).length, 20)
    assert.match(t.log, /excerpt worker prose line 29: /)
    assert.match(t.log, /STREAM \| MODE \| MODEL/)
  })

  it('fail: multi-KB worker tail stays in the log; the terminal keeps the 1-line reason under the cap', () => {
    const h = harness()
    chatter('cmp-b', h.con.stderr.write)
    const row = {
      stream: 'cmp-b',
      mode: 'implement',
      model: 'opus',
      node: 'kovo-worker-2',
      exit: 1,
      detail: 'merge-failed',
      branch: 'agents/cmp-b',
      sha: 'fedcba9876543210',
      merge: { exit: 1, line: 'merge-train: FAILED gate' },
      log: '/logs/cmp-b.log',
      tail: prose('tail', 12).join('\n'),
    }
    h.con.stdout.write(results.formatSummary([row], 1))
    const t = h.done()
    assert.ok(bytes(t.all) <= DISPATCH_OUTPUT_CAP_BYTES, `${bytes(t.all)} bytes:\n${t.all}`)
    assert.match(t.out, /^\[kovo-dispatch\] DONE exit=1 jobs=1 ok=0 handoff=0 failed=1 merged=0$/m)
    assert.match(
      t.out,
      /cmp-b \| implement \| opus \| kovo-worker-2 \| 1 \| merge-failed merge=failed checks=ok branch=agents\/cmp-b sha=fedcba98/,
    )
    assert.doesNotMatch(t.all, /tail worker prose/)
    assert.match(t.log, /^ {4}tail worker prose line 11: /m)
    assert.ok(t.out.trimEnd().endsWith(`LOG path=${h.path}`))
  })
})

describe('compact console: 12-job DAG', () => {
  it('head + tail truncation keeps DAG_RUN, the final DAG_DONE and the log path within 2048 bytes', () => {
    const h = harness()
    const w = (s: string) => h.con.stderr.write(`${s}\n`)
    const ids = Array.from({ length: 12 }, (_, i) => `node-${String(i).padStart(2, '0')}`)
    w(
      `[kovo-dispatch] start jobs=12 pool=auto base=0123abcd auto_merge=1 ${ids.map(i => `${i}:implement/opus`).join(' ')}`,
    )
    for (const id of ids)
      w(
        `[kovo-dispatch] spawn job=${id} title="A long descriptive title for ${id}" why="${'because '.repeat(8)}"`,
      )
    w(
      '[kovo-dispatch] DAG_RUN run_id=dag-20261211-abc append_window=600s append_until=2026-12-11T12:00:00Z',
    )
    const nodes = ids.map(id => ({ id, kind: 'job', dependsOn: [] }))
    const res = new Map<string, unknown>()
    for (const id of ids) {
      w(`[kovo-dispatch] DAG_START id=${id}`)
      for (let i = 1; i <= 4; i++)
        w(`[run-batch] POOL_REPROBE job=${id} probes=${i} waited=${i}s reason=pool_saturated`)
      for (const l of prose(id, 6)) w(l)
      const row = {
        stream: id,
        mode: 'implement',
        model: 'opus',
        node: 'local',
        exit: 0,
        detail: null,
        branch: `agents/${id}`,
        sha: '1234567890abcdef',
        merge: { exit: 0 },
        log: `/logs/${id}.log`,
        tail: '',
      }
      h.con.stdout.write(results.formatSummary([row], 0))
      w(`[kovo-dispatch] DAG_DONE id=${id} exit=0`)
      res.set(id, { status: 'ok', exit: 0, repaired: 0, detail: null })
    }
    h.con.stdout.write(dag.formatDagSummary(nodes, res, 0))
    const t = h.done()
    assert.ok(bytes(t.all) <= DISPATCH_OUTPUT_CAP_BYTES, `${bytes(t.all)} bytes:\n${t.all}`)
    assert.match(
      t.all,
      /^\[kovo-dispatch\] DAG_RUN run_id=dag-20261211-abc .*append_until=2026-12-11T12:00:00Z$/m,
    )
    assert.match(t.out, /^\[kovo-dispatch\] DAG_DONE exit=0 jobs=12 ok=12 failed=0 skipped=0$/m)
    assert.match(
      t.err,
      new RegExp(`^\\[kovo-dispatch\\] OUTPUT_TRUNCATED omitted_lines=\\d+ log=${h.path}$`, 'm'),
    )
    assert.ok(t.out.trimEnd().endsWith(`[kovo-dispatch] LOG path=${h.path}`))
    assert.match(
      t.out,
      /^node-11 \| job \| ok \| 0 \| 0 \| -$/m,
      'the newest rows survive in the tail',
    )
    for (const id of ids) assert.match(t.log, new RegExp(`${id} worker prose line 5: `))
    assert.equal((t.log.match(/POOL_REPROBE/g) ?? []).length, 48)
  })

  it('pinned lines survive held-line eviction; output that fits is emitted whole without a notice', () => {
    const big = harness()
    for (let i = 0; i < 6; i++)
      big.con.stderr.write(`[kovo-dispatch] DAG_START id=pad-${i} ${'x'.repeat(200)}\n`)
    big.con.stderr.write('[kovo-dispatch] DAG_RUN run_id=late append_until=t\n')
    for (let i = 0; i < 60; i++)
      big.con.stderr.write(`[kovo-dispatch] MERGE_WAIT batch=1 n=${i} ${'y'.repeat(120)}\n`)
    big.con.stdout.write('[kovo-dispatch] DAG_DONE exit=3 jobs=60 ok=59 failed=1 skipped=0\n')
    for (let i = 0; i < 30; i++)
      big.con.stderr.write(`[kovo-dispatch] AFTER n=${i} ${'z'.repeat(150)}\n`)
    const b = big.done()
    assert.ok(bytes(b.all) <= DISPATCH_OUTPUT_CAP_BYTES, `${bytes(b.all)} bytes`)
    assert.match(b.err, /^\[kovo-dispatch\] DAG_RUN run_id=late append_until=t$/m)
    assert.match(b.out, /^\[kovo-dispatch\] DAG_DONE exit=3 jobs=60/m)
    assert.match(b.err, /OUTPUT_TRUNCATED/)

    const small = harness()
    for (let i = 0; i < 7; i++)
      small.con.stderr.write(`[kovo-dispatch] STEP n=${i} ${'s'.repeat(200)}\n`)
    small.con.stdout.write('[kovo-dispatch] DONE exit=0 jobs=1 ok=1\n')
    const s = small.done()
    assert.ok(bytes(s.all) <= DISPATCH_OUTPUT_CAP_BYTES)
    assert.doesNotMatch(s.all, /OUTPUT_TRUNCATED/)
    for (let i = 0; i < 7; i++) assert.match(s.err, new RegExp(`STEP n=${i} `))
  })
})

describe('compact console: summary block pinning', () => {
  it('>2 KB of tagged noise before the summary still leaves the DONE line and every row with its LOG path', () => {
    const h = harness()
    for (let i = 0; i < 40; i++)
      h.con.stderr.write(`[run-batch] POOL_FLOOR job=gem-${i} node=local ${'n'.repeat(120)}\n`)
    const deep = `/${'deep-gate-tmpdir/'.repeat(8)}state/logs`
    const rows = ['gem-a', 'gem-b', 'gem-c'].map(stream => ({
      stream,
      mode: 'ops',
      model: 'carbon',
      node: 'local',
      exit: 0,
      detail: null,
      out: `${deep}/${stream}.md`,
      log: `${deep}/batch-20261211T000000Z-1-${stream}.log`,
      tail: '',
    }))
    h.con.stdout.write(results.formatSummary(rows, 0))
    h.con.stderr.write(`[run-batch] POOL_FLOOR job=late node=local ${'n'.repeat(120)}\n`)
    const t = h.done()
    assert.match(t.err, /OUTPUT_TRUNCATED/, 'the noise really overflowed the cap')
    assert.match(t.out, /^\[kovo-dispatch\] DONE exit=0 jobs=3 ok=3 /m)
    for (const r of rows) {
      const m = new RegExp(
        `^${r.stream} \\| ops \\| carbon \\| local \\| 0 \\| .* \\| (\\S+\\.log)$`,
        'm',
      )
      assert.equal(m.exec(t.out)?.[1], r.log, t.out)
    }
    assert.ok(t.out.trimEnd().endsWith(`[kovo-dispatch] LOG path=${h.path}`))
    assert.match(t.log, new RegExp(`out=${deep}/gem-c\\.md`), 'the full row stays in the log')
  })

  it('a newer DONE block supersedes an older one; only the newest rows are pinned', () => {
    const h = harness()
    for (let i = 0; i < 20; i++)
      h.con.stderr.write(`[kovo-dispatch] HEAD n=${i} ${'h'.repeat(120)}\n`)
    h.con.stdout.write(
      '[kovo-dispatch] DONE exit=1 jobs=1 ok=0\nold-job | x | y | z | 1 | gone | /old.log\n',
    )
    for (let i = 0; i < 40; i++)
      h.con.stderr.write(`[kovo-dispatch] MERGE_WAIT n=${i} ${'w'.repeat(120)}\n`)
    h.con.stdout.write(
      '[kovo-dispatch] DONE exit=0 jobs=1 ok=1\nnew-job | x | y | z | 0 | ok | /new.log\n',
    )
    const t = h.done()
    assert.ok(bytes(t.all) <= DISPATCH_OUTPUT_CAP_BYTES, `${bytes(t.all)} bytes`)
    assert.match(t.out, /^new-job \| .* \| \/new\.log$/m)
    assert.doesNotMatch(t.out, /old-job/)
  })
})

describe('compact output mode + line filter', () => {
  it('--verbose / KOVO_DISPATCH_VERBOSE=1 / --help / --dry-run / --append stay full; --verbose is stripped', () => {
    assert.deepEqual(compactOutputMode(['--dag', 'x.json'], {}), {
      argv: ['--dag', 'x.json'],
      compact: true,
    })
    assert.deepEqual(compactOutputMode(['--dag', 'x.json', '--verbose'], {}), {
      argv: ['--dag', 'x.json'],
      compact: false,
    })
    assert.equal(
      compactOutputMode(['--dag', 'x.json'], { KOVO_DISPATCH_VERBOSE: '1' }).compact,
      false,
    )
    for (const a of ['--help', '--dry-run', '--append=run-1'])
      assert.equal(compactOutputMode([a], {}).compact, false)
  })

  it('keeps markers and summary rows (clipped), drops prose, indented tails, headers, POOL_REPROBE, GATE_FILE_MS', () => {
    assert.equal(
      terminalLine('[kovo-dispatch] DONE exit=0 jobs=1'),
      '[kovo-dispatch] DONE exit=0 jobs=1',
    )
    assert.equal(terminalLine('PRE_ENQUEUE_CHECK s ok=1'), 'PRE_ENQUEUE_CHECK s ok=1')
    assert.equal(
      terminalLine('s | implement | opus | local | 0 | clean | /l'),
      's | implement | opus | local | 0 | clean | /l',
    )
    for (const l of [
      '[run-batch] POOL_REPROBE job=a probes=2',
      'GATE_FILE_MS {"a":1}',
      'STREAM | MODE | MODEL',
      '    at x',
      'Usage: kovo',
      '',
    ])
      assert.equal(terminalLine(l), null, l)
    const long = terminalLine(`[kovo-dispatch] MERGE_START cmd=${'a'.repeat(1000)}`)!
    assert.ok(bytes(long) <= 256 && long.endsWith('…'))
  })

  it('an unopenable log keeps full pass-through and says so', () => {
    const written: string[] = []
    const stream = { write: (c: string | Uint8Array) => (written.push(String(c)), true) }
    const proc = { stdout: { ...stream }, stderr: { ...stream } }
    const c = installCompactDispatchOutput(['--dag', 'x'], {
      env: {},
      proc,
      openLog: () => ({ path: null, write() {}, close() {} }),
    })
    c.arm()
    proc.stderr.write('prose line\n')
    c.finish()
    assert.match(written.join(''), /COMPACT_OUTPUT_OFF reason=log-open-failed[\s\S]*prose line/)
  })
})

describe('kovo-dispatch CLI (real process): 12-node cmd DAG', () => {
  function fixture() {
    const root = tmp()
    const repo = join(root, 'repo')
    mkdirSync(repo)
    const git = (...a: string[]) =>
      execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a])
    git('init', '-q', '-b', 'main')
    writeFileSync(join(repo, 'README.md'), 'x\n')
    symlinkSync(join(REPO_ROOT, 'scripts'), join(repo, 'scripts'))
    git('add', '-A')
    git('commit', '-q', '-m', 'init')
    const chatty = `for i in $(seq 1 40); do echo "worker prose $i: ${'lorem ipsum dolor sit amet '.repeat(3)}"; done`
    const nodes = Array.from({ length: 12 }, (_, i) => ({
      id: `c${String(i).padStart(2, '0')}`,
      cmd: chatty,
      title: `Chatty step ${i}`,
      why: 'exercise the 2 KB output cap',
    }))
    const dagFile = join(root, 'dag.json')
    writeFileSync(dagFile, JSON.stringify(nodes))
    const state = join(root, 'state')
    const env: Record<string, string | undefined> = {
      ...process.env,
      KOVO_STATE_DIR: state,
      KOVO_POOL_OFF: '1',
      CI: '',
      KOVO_WORKER_REGISTRY: '0',
      KOVO_DISPATCH_LOG_DIR: join(state, 'logs'),
      KOVO_NO_REMOTE_SYNC: '1',
    }
    delete env.KOVO_DISPATCH_VERBOSE
    return { repo, dagFile, env }
  }
  const run = (args: string[], cwd: string, env: Record<string, string | undefined>) => {
    const r = spawnSync(process.execPath, [SCRIPT, ...args], {
      cwd,
      env,
      encoding: 'utf8',
      timeout: 20_000,
    })
    return { code: r.status, out: r.stdout, err: r.stderr, all: `${r.stdout}${r.stderr}` }
  }

  it(
    'default: <= 2048 bytes on stdout + stderr, DAG_DONE + log path kept; the log holds every prose line',
    { timeout: 30_000 },
    () => {
      const { repo, dagFile, env } = fixture()
      const r = run(['--dag', dagFile], repo, env)
      assert.equal(r.code, 0, r.all)
      assert.ok(bytes(r.all) <= DISPATCH_OUTPUT_CAP_BYTES, `${bytes(r.all)} bytes:\n${r.all}`)
      assert.match(r.out, /^\[kovo-dispatch\] DAG_DONE exit=0 jobs=12 ok=12 failed=0 skipped=0$/m)
      assert.match(
        r.all,
        /^\[kovo-dispatch\] DAG_RUN run_id=\S+ append_window=\d+s append_until=\S+$/m,
      )
      const logPath = /^\[kovo-dispatch\] LOG path=(\S+)$/m.exec(r.out)?.[1]
      assert.ok(logPath && existsSync(logPath), r.out)
      assert.ok(logPath.startsWith(join(env.KOVO_DISPATCH_LOG_DIR!, 'kovo-dispatch-')), logPath)
      const log = readFileSync(logPath, 'utf8')
      assert.equal((log.match(/^worker prose 40: /gm) ?? []).length, 12)
      assert.match(log, /^ID \| KIND \| STATUS/m)
      assert.doesNotMatch(r.all, /worker prose/)
    },
  )

  it(
    '--verbose keeps the full pass-through transcript (> 2 KB, no LOG footer)',
    { timeout: 30_000 },
    () => {
      const { repo, dagFile, env } = fixture()
      const r = run(['--dag', dagFile, '--verbose'], repo, env)
      assert.equal(r.code, 0, r.all)
      assert.ok(bytes(r.all) > DISPATCH_OUTPUT_CAP_BYTES)
      assert.equal((r.err.match(/^worker prose 40: /gm) ?? []).length, 12)
      assert.doesNotMatch(r.all, /LOG path=/)
    },
  )
})
