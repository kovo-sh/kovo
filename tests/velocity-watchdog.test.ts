/**
 * velocity-watchdog: Layer 1 $0 scanner signals, Layer 2 triage tier selection (sol -> opus fallback), and the
 * Layer 3 wall-time incident log. Hermetic and $0 LLM: synthetic registry / lock / log fixtures and a
 * `--triage-cmd` stub stand in for the cluster and the Codex / Claude sessions.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts/velocity-watchdog.mjs')
const wd = (await import(pathToFileURL(SCRIPT).href)) as Rec

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

const NOW = Date.parse('2026-12-08T12:00:00Z')
const LIVE_PID = 424242
const alive = (pid: number) => pid === LIVE_PID

interface Cluster {
  root: string
  stateDir: string
  gitDir: string
  logDir: string
  workerLogDir: string
}

function cluster(): Cluster {
  const root = mkdtempSync(join(tmpdir(), 'velocity-watchdog-'))
  roots.push(root)
  const c = {
    root,
    stateDir: join(root, 'state'),
    gitDir: join(root, 'git'),
    logDir: join(root, 'logs'),
    workerLogDir: join(root, 'state', 'worker-logs'),
  }
  for (const d of [c.stateDir, c.gitDir, c.logDir, c.workerLogDir])
    mkdirSync(d, { recursive: true })
  return c
}

function writeLog(path: string, lines: string[], mtimeMs = NOW - 60_000) {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, `${lines.join('\n')}\n`)
  utimesSync(path, mtimeMs / 1000, mtimeMs / 1000)
}

function writeRegistry(c: Cluster, workers: Rec[]) {
  const rows: Rec = {}
  for (const w of workers)
    rows[w.stream] = { status: 'running', startedAt: new Date(NOW - 1_200_000).toISOString(), ...w }
  writeFileSync(
    join(c.stateDir, 'worker-registry.json'),
    JSON.stringify({ version: 1, workers: rows }),
  )
}

function holdLock(c: Cluster, owner: Rec) {
  const lock = join(c.gitDir, 'kovo-dispatch-merge.lock')
  mkdirSync(lock, { recursive: true })
  writeFileSync(join(lock, 'owner.json'), JSON.stringify(owner))
  return lock
}

const assistant = (id: string, blocks: Rec[]) =>
  JSON.stringify({
    type: 'assistant',
    message: { id, content: blocks.map(b => ({ type: 'tool_use', ...b })) },
  })
const edit = (file: string) => ({ name: 'Edit', input: { file_path: file } })
const bash = (command: string) => ({ name: 'Bash', input: { command } })
const tick = (cell: string, kv: string) => `[cell-tick] ${cell} ${kv} topRej=none:0 spend=$0.10`

const scan = (c: Cluster, extra: Rec = {}) =>
  wd.scanClusterVelocity({
    stateDir: c.stateDir,
    gitDir: c.gitDir,
    logDirs: [c.logDir],
    workerLogDir: c.workerLogDir,
    now: NOW,
    isAlive: alive,
    host: hostname(),
    ...extra,
  })

function runCli(c: Cluster, args: string[]) {
  const r = spawnSync(
    process.execPath,
    [
      SCRIPT,
      '--scan-once',
      '--state-dir',
      c.stateDir,
      '--git-dir',
      c.gitDir,
      '--log-dir',
      c.logDir,
      '--worker-log-dir',
      c.workerLogDir,
      ...args,
    ],
    {
      encoding: 'utf8',
      env: { ...process.env, KOVO_TMPDIR: join(c.root, 'tmp'), KOVO_STATE_DIR: c.stateDir },
    },
  )
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}

function healthyCluster(): Cluster {
  const c = cluster()
  // The CLI's real pidAlive sees the test runner's pid as live.
  writeRegistry(c, [
    {
      stream: 'feat-a',
      mode: 'implement',
      model: 'claude-opus-5-5',
      pid: process.pid,
      worktree: '/wt/a',
    },
  ])
  writeLog(
    join(c.workerLogDir, `feat-a-20261208T110000Z-${process.pid}-ab12.log`),
    [
      assistant('m1', [edit('/wt/a/scripts/x.mjs')]),
      assistant('m2', [bash('node --test tests/x.test.ts')]),
      assistant('m3', [bash('git add -A && git commit -m wip')]),
    ],
    Date.now(),
  )
  writeLog(
    join(c.logDir, 'run-babysitter-r1', 'run.log'),
    [tick('eng@app', 't=90s turns=8 prove=2 conf=1 fp=0 rej=1 exit127=0')],
    Date.now(),
  )
  writeLog(
    join(c.logDir, 'kovo-dispatch-a.log'),
    ['[kovo-dispatch] MERGE_BATCH_START branches=2', '[kovo-dispatch] MERGE_BATCH_DONE'],
    Date.now(),
  )
  return c
}

describe('velocity-watchdog Layer 1 scanner', () => {
  it('healthy cluster -> ALL_HEALTHY, exit 0, silent, zero triage calls', () => {
    const c = healthyCluster()
    const marker = join(c.root, 'triage-called')
    const r = runCli(c, ['--triage', '--triage-cmd', `touch ${marker}`])
    assert.equal(r.code, 0, r.stderr)
    assert.equal(r.stdout, '')
    assert.equal(existsSync(marker), false)
    const j = runCli(c, ['--json'])
    assert.equal(j.code, 0, j.stderr)
    const out = JSON.parse(j.stdout)
    assert.equal(out.verdict, 'ALL_HEALTHY')
    assert.deepEqual(out.signals, [])
    assert.equal(out.inputs.runningWorkers, 1)
    assert.equal(out.triage, null)
    for (const retired of ['--recent-sec', '--thrash-edits', '--stall-sec', '--reject-cliff']) {
      const bad = runCli(c, [retired, '5'])
      assert.equal(bad.code, 2, retired)
      assert.match(bad.stderr, /unknown argument/)
    }
  })

  it('merge_lock_starvation: MERGE_WAIT behind a dead, AUTO_REPAIR, or idle holder', () => {
    const c = cluster()
    const lock = holdLock(c, {
      pid: 999_999,
      host: hostname(),
      at: new Date(NOW - 120_000).toISOString(),
    })
    writeLog(join(c.logDir, 'kovo-dispatch-wait.log'), [
      '[kovo-dispatch] DONE x',
      `[kovo-dispatch] MERGE_WAIT batch=3 lock=${lock}`,
    ])
    const dead = scan(c).signals.find((s: Rec) => s.signal === 'merge_lock_starvation')
    assert.equal(dead?.code, 'holder_dead')
    assert.equal(dead.detail.waiters, 1)
    assert.equal(dead.elapsedSec, 120)

    holdLock(c, { pid: LIVE_PID, host: hostname(), at: new Date(NOW - 120_000).toISOString() })
    writeLog(join(c.logDir, 'kovo-dispatch-holder.log'), [
      '[kovo-dispatch] MERGE_BATCH_DONE',
      '[kovo-dispatch] AUTO_REPAIR job=s attempt=1/2 reason=x',
    ])
    assert.equal(scan(c).signals[0]?.code, 'holder_auto_repair')

    writeLog(join(c.logDir, 'kovo-dispatch-holder.log'), [
      '[kovo-dispatch] AUTO_REPAIR_STOP job=s reason=x',
    ])
    assert.deepEqual(scan(c).signals, [], 'young lock with a live holder is not starvation yet')
    holdLock(c, { pid: LIVE_PID, host: hostname(), at: new Date(NOW - 3_600_000).toISOString() })
    assert.equal(scan(c).signals[0]?.code, 'holder_idle')

    writeLog(join(c.logDir, 'kovo-dispatch-holder.log'), [
      '[kovo-dispatch] MERGE_BATCH_START branches=2',
    ])
    assert.deepEqual(scan(c).signals, [], 'an active merge batch is healthy progress')
  })

  it('worker_thrash: same-file edit loop, whole-repo npm test, git worktree add', () => {
    const c = cluster()
    writeRegistry(c, [
      {
        stream: 'thrash',
        mode: 'implement',
        model: 'claude-opus-5-5',
        pid: LIVE_PID,
        worktree: '/wt/t',
      },
    ])
    const lines = Array.from({ length: 13 }, (_, i) =>
      assistant(`m${i}`, [edit('/wt/t/src/server/big.ts')]),
    )
    lines.push(
      assistant('m90', [bash('cd /wt/t && npm test')]),
      assistant('m91', [bash('git worktree add ../x')]),
      '{torn',
    )
    writeLog(join(c.workerLogDir, `thrash-20261208T110000Z-${LIVE_PID}-zz99.log`), lines)
    const [s] = scan(c).signals
    assert.equal(s.signal, 'worker_thrash')
    assert.equal(s.job, 'thrash')
    assert.deepEqual(s.detail.reasons, ['same_file_edits', 'whole_repo_test', 'worktree_add'])
    assert.equal(s.detail.maxSameFileEdits, 13)
    assert.equal(s.detail.hotFile, 'src/server/big.ts')
    assert.equal(s.detail.malformedLines, 1)
    assert.equal(s.turns, 15)
    assert.ok(!JSON.stringify(s).includes('npm test'), 'commands are never echoed')

    const t = wd.summarizeWorkerTelemetry(
      [
        assistant('a', [bash('bash scripts/worker-gate.sh --preflight')]),
        assistant('b', [bash('bash scripts/worker-gate.sh')]),
      ].join('\n'),
    )
    assert.equal(t.wholeRepoTests, 1, 'only the full gate (not --preflight) counts')
    const quoted = wd.summarizeWorkerTelemetry(
      assistant('q', [
        bash(`grep -n 'git worktree add' x; python3 - <<'EOF'\nnote = "npm test; git commit"\nEOF`),
      ]),
    )
    assert.deepEqual(
      [quoted.worktreeAdds, quoted.commits, quoted.wholeRepoTests],
      [0, 0, 0],
      'mentions are not runs',
    )
  })

  it('benchmark_zero_progress: exit127, zero-prove stall, reject cliff, twin fp; done cells retire', () => {
    const c = cluster()
    writeLog(join(c.logDir, 'run-babysitter-bench', 'run.log'), [
      tick('e@sandbox', 't=60s turns=4 prove=0 conf=0 fp=0 rej=0 exit127=3'),
      tick('e@stall', 't=200s turns=25 prove=0 conf=0 fp=0 rej=0 exit127=0'),
      tick('e@cliff', 't=100s turns=10 prove=16 conf=0 fp=0 rej=15 exit127=0'),
      tick('e@twin', 't=50s turns=3 prove=1 conf=1 fp=1 rej=0 exit127=0'),
      tick('e@ok', 't=200s turns=25 prove=3 conf=2 fp=0 rej=1 exit127=0'),
      tick('e@done', 't=400s turns=40 prove=0 conf=0 fp=0 rej=0 exit127=0'),
      '[cell-done] e@done status=ok',
    ])
    const codes = Object.fromEntries(scan(c).signals.map((s: Rec) => [s.job, s.code]))
    assert.deepEqual(codes, {
      'e@sandbox': 'sandbox_exit127',
      'e@stall': 'zero_prove_stall',
      'e@cliff': 'dominant_reject_cliff',
      'e@twin': 'tick_fp=1',
    })
    const stale = cluster()
    writeLog(
      join(stale.logDir, 'arena-old.log'),
      [tick('e@x', 't=60s turns=4 prove=0 conf=0 fp=1 rej=0 exit127=9')],
      NOW - 7_200_000,
    )
    assert.deepEqual(scan(stale).signals, [], 'logs outside the recency window are not live')
  })

  it('wrong_tier_delegation: live-ops commands outside --mode ops / sol', () => {
    const c = cluster()
    writeRegistry(c, [
      { stream: 'diag', mode: 'research', model: 'claude-opus-5-5', pid: LIVE_PID },
      { stream: 'ops-ok', mode: 'ops', model: 'claude-opus-5-5', pid: LIVE_PID, taskKind: 'ops' },
      { stream: 'sol-ok', mode: 'research', model: 'sol', pid: LIVE_PID, taskKind: 'diagnostic' },
    ])
    writeLog(join(c.workerLogDir, `diag-20261208T110000Z-${LIVE_PID}-aa00.log`), [
      assistant('m1', [bash('sqlite3 data/kovo.sqlite ".tables"')]),
    ])
    const s = scan(c).signals.filter((x: Rec) => x.signal === 'wrong_tier_delegation')
    assert.deepEqual(
      s.map((x: Rec) => x.job),
      ['diag'],
    )
    assert.equal(s[0].detail.opsCommands, 1)
  })

  it('malformed registry with no signal fails closed (SCAN_ERROR, exit 1)', () => {
    const c = cluster()
    writeFileSync(join(c.stateDir, 'worker-registry.json'), '{not json')
    const r = runCli(c, [])
    assert.equal(r.code, 1)
    assert.match(r.stderr, /SCAN_ERROR registry .*malformed JSON/)
  })
})

describe('velocity-watchdog Layer 2 triage tier', () => {
  function codexDir(usedPercent: number) {
    const root = mkdtempSync(join(tmpdir(), 'velocity-codex-'))
    roots.push(root)
    const day = join(root, '2026', '12', '08')
    mkdirSync(day, { recursive: true })
    writeFileSync(
      join(day, 'rollout-2026-12-08T09-00-00-old.jsonl'),
      '{"payload":{"rate_limits":{"primary":{"used_percent":1}}}}\n',
    )
    const rl = {
      type: 'event_msg',
      payload: { type: 'token_count', rate_limits: { primary: { used_percent: usedPercent } } },
    }
    writeFileSync(
      join(day, 'rollout-2026-12-08T11-00-00-new.jsonl'),
      `${JSON.stringify(rl)}\n{"type":"turn"}\n`,
    )
    mkdirSync(join(root, '2026', '11', '30'), { recursive: true })
    return root
  }

  it('selectTriageModel: sol while Codex has headroom, opus when exhausted or unavailable', () => {
    const ok = wd.selectTriageModel({ codexSessionDir: codexDir(40), codexProbe: () => true })
    assert.deepEqual(
      [ok.model, ok.modelId, ok.fallbackReason, ok.usedPercent],
      ['sol', 'gpt-6.2-sol', null, 40],
    )
    const spent = wd.selectTriageModel({ codexSessionDir: codexDir(97), codexProbe: () => true })
    assert.equal(spent.model, 'opus')
    assert.match(spent.fallbackReason, /^codex_quota_exhausted/)
    const missing = wd.selectTriageModel({ codexSessionDir: codexDir(10), codexProbe: () => false })
    assert.deepEqual([missing.model, missing.fallbackReason], ['opus', 'codex_unavailable'])
  })

  const signalScan = {
    scannedAt: new Date(NOW).toISOString(),
    inputs: {},
    signals: [{ signal: 'worker_thrash', job: 'w', code: 'x', detail: {} }],
  }
  const stub = (body: string) => `case "$KOVO_WATCHDOG_MODEL" in ${body} esac`

  it('sol quota failure falls back to opus automatically', () => {
    const root = mkdtempSync(join(tmpdir(), 'velocity-triage-'))
    roots.push(root)
    const cmd = stub(
      `sol) echo "error: rate limit reached for gpt-6.2-sol" >&2; exit 1;; ` +
        `opus) echo '{"verdict":"SPLIT_WORKER","rootCause":"one god file","recommendedAction":"split lease"}' > "$KOVO_WATCHDOG_OUT";;`,
    )
    const t = wd.runTriage(signalScan, {
      selection: { model: 'sol', fallbackReason: null },
      triageCmd: cmd,
      scratchDir: root,
      now: NOW,
    })
    assert.deepEqual(
      [t.verdict, t.modelUsed, t.fallbackReason, t.recommendedAction],
      ['SPLIT_WORKER', 'opus', 'codex_quota_error', 'split lease'],
    )
    const sol = wd.runTriage(signalScan, {
      selection: { model: 'sol', fallbackReason: null },
      triageCmd: stub(
        `sol) printf 'notes\\n\`\`\`json\\n%s\\n\`\`\`\\n' "$LOCK_BUG_JSON" > "$KOVO_WATCHDOG_OUT";;`,
      ),
      env: {
        ...process.env,
        LOCK_BUG_JSON: '{"verdict":"LOCK_BUG","rootCause":"r","recommendedAction":"a"}',
      },
      scratchDir: root,
      now: NOW,
    })
    assert.deepEqual([sol.verdict, sol.modelUsed, sol.fallbackReason], ['LOCK_BUG', 'sol', null])
    const brief = readFileSync(
      join(root, `velocity-watchdog-20261208120000-${process.pid}`, 'brief.md'),
      'utf8',
    )
    assert.match(brief, /"signal": "worker_thrash"/)
  })
})

describe('velocity-watchdog Layer 3 incident log', () => {
  it('recordWalltimeIncident appends compact, redacted JSONL', () => {
    const root = mkdtempSync(join(tmpdir(), 'velocity-incidents-'))
    roots.push(root)
    const path = join(root, 'nested', 'walltime-incidents.jsonl')
    wd.recordWalltimeIncident(path, {
      job: 'a',
      signal: 'worker_thrash',
      elapsedSec: 10,
      turns: 3,
      verdict: 'ABORT_AND_FIX',
      modelUsed: 'sol',
      rootCause: 'loop',
      recommendedAction: 'kill',
    })
    wd.recordWalltimeIncident(
      path,
      {
        job: 'b',
        signal: 'merge_lock_starvation',
        verdict: 'LOCK_BUG',
        modelUsed: 'opus',
        rootCause: 'leaked api_token=abc123',
        extra: 'dropped',
      },
      { now: NOW },
    )
    const recs = readFileSync(path, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l))
    assert.equal(recs.length, 2)
    assert.deepEqual(Object.keys(recs[1]), [
      'ts',
      'job',
      'signal',
      'elapsedSec',
      'turns',
      'verdict',
      'modelUsed',
      'rootCause',
      'recommendedAction',
    ])
    assert.equal(recs[1].ts, new Date(NOW).toISOString())
    assert.equal(recs[1].rootCause, 'leaked api_token=<redacted>')
    assert.equal(recs[0].turns, 3)
  })

  it('CLI --triage on a signal logs one incident per signal and exits 3', () => {
    const c = cluster()
    writeLog(
      join(c.logDir, 'run-babysitter-z', 'run.log'),
      [tick('e@stall', 't=999s turns=50 prove=0 conf=0 fp=0 rej=0 exit127=0')],
      Date.now(),
    )
    const codex = join(c.root, 'codex', '2026', '12', '08')
    mkdirSync(codex, { recursive: true })
    writeFileSync(
      join(codex, 'rollout-a.jsonl'),
      '{"rate_limits":{"primary":{"used_percent":99}}}\n',
    )
    const cmd = `echo '{"verdict":"ABORT_AND_FIX","rootCause":"r","recommendedAction":"abort cell"}' > "$KOVO_WATCHDOG_OUT"`
    const incidents = join(c.root, 'incidents.jsonl')
    const r = runCli(c, [
      '--triage',
      '--triage-cmd',
      cmd,
      '--incidents',
      incidents,
      '--codex-session-dir',
      join(c.root, 'codex'),
    ])
    assert.equal(r.code, 3, r.stderr)
    assert.match(r.stdout, /SIGNAL benchmark_zero_progress job=e@stall code=zero_prove_stall/)
    assert.match(
      r.stdout,
      /TRIAGE verdict=ABORT_AND_FIX model=opus fallback=codex_quota_exhausted:99%/,
    )
    const [rec] = readFileSync(incidents, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l))
    assert.deepEqual(
      [rec.job, rec.signal, rec.elapsedSec, rec.turns, rec.modelUsed],
      ['e@stall', 'benchmark_zero_progress', 999, 50, 'opus'],
    )
  })
})
