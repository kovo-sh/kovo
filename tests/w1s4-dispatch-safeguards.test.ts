// W1-S4 dispatch safeguards: cgroup-aware worker heap, one OOM -> heavy escalation, pre-deadline WIP checkpoint,
// advisory wide-lease warning. Pure units + real-process runs of dispatch-worker / kovo-dispatch (fake PATH bins).
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir, totalmem } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import * as sg from '../scripts/lib/dispatch-safeguards.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DISPATCH_WORKER = join(REPO_ROOT, 'scripts', 'dispatch-worker.mjs')
const KOVO_DISPATCH = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const G = 1024 ** 3
const EXPECTED = 'claude-opus-5-5'
const HEAVY = { memMax: '32G', bytes: 32 * G }
type GitRun = (cwd: string, args: string[]) => { code: number; stdout: string }
const rescue = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'kovo-dispatch-timeout-rescue.mjs')).href
)) as {
  checkpointWorktree(
    wt: string,
    o: { subject: string; git: GitRun; excludes: string[] },
  ): sg.CheckpointResult
  WORKTREE_CHECKPOINT_EXCLUDES: string[]
}
const runGit: GitRun = (cwd, args) => {
  const r = spawnSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  })
  return { code: r.status ?? 1, stdout: (r.stdout ?? '').trim() }
}
/** The production checkpoint binding (shared primitive + excludes), as dispatch-worker injects it. */
const checkpoint: sg.CheckpointFn = (wt, subject) =>
  rescue.checkpointWorktree(wt, {
    subject,
    git: runGit,
    excludes: rescue.WORKTREE_CHECKPOINT_EXCLUDES,
  })

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
function tmp(prefix: string): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  roots.push(d)
  return d
}
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  }).trim()
function gitRepo(): string {
  const d = tmp('kovo-w1s4-wt-')
  git(d, 'init', '-q', '-b', 'agents/w1s4-probe')
  writeFileSync(join(d, 'README.md'), 'x\n')
  git(d, 'add', '-A')
  git(d, 'commit', '-q', '-m', 'init')
  return d
}
const capped = (memMaxBytes: number, sliceMaxBytes: number) => ({
  enabled: true,
  config: { memMaxBytes, sliceMaxBytes },
})

describe('worker heap sizing (cgroup-memcap)', () => {
  it('clampNodeOptionsHeap lowers / appends the heap flag and keeps every other option', () => {
    assert.equal(sg.clampNodeOptionsHeap(undefined, 4915), '--max-old-space-size=4915')
    assert.equal(
      sg.clampNodeOptionsHeap('--max-old-space-size=8192', 4915),
      '--max-old-space-size=4915',
    )
    assert.equal(
      sg.clampNodeOptionsHeap(
        '--enable-source-maps --max-old-space-size 8192 --trace-warnings',
        2048,
      ),
      '--enable-source-maps --max-old-space-size=2048 --trace-warnings',
    )
    assert.equal(
      sg.clampNodeOptionsHeap('--max-old-space-size=1024', 4915),
      '--max-old-space-size=1024',
    )
    assert.equal(
      sg.clampNodeOptionsHeap('--enable-source-maps', 3000),
      '--enable-source-maps --max-old-space-size=3000',
    )
  })

  it('capped run: min(scope, slice) bounds the heap even on a big host', () => {
    const noRead = () => assert.fail('a capped run never reads the dispatcher cgroup')
    const h = sg.resolveWorkerHeap({
      memCap: capped(12 * G, 48 * G),
      env: { NODE_OPTIONS: '--max-old-space-size=8192' },
      hostTotalBytes: 60 * G,
      readCgroupLimit: noRead,
    })
    assert.deepEqual(h, {
      heapMb: 4915,
      limitBytes: 12 * G,
      source: 'scope',
      env: { NODE_OPTIONS: '--max-old-space-size=4915' },
    })
    const sliceTight = sg.resolveWorkerHeap({
      memCap: capped(32 * G, 8 * G),
      env: {},
      hostTotalBytes: 92 * G,
    })
    assert.equal(sliceTight.limitBytes, 8 * G)
    assert.equal(sliceTight.heapMb, 3276)
  })

  it('uncapped run: the dispatcher cgroup limit (or host RAM) bounds the heap; clamps stay [2048, 8192]', () => {
    const cg = (cgroupMaxBytes: number | null, source: 'cgroup' | 'cgroup:unlimited') => () => ({
      cgroupMaxBytes,
      source,
      detail: null,
    })
    const off = { enabled: false, config: { memMaxBytes: 12 * G, sliceMaxBytes: 48 * G } }
    const small = sg.resolveWorkerHeap({
      memCap: off,
      env: {},
      hostTotalBytes: 60 * G,
      readCgroupLimit: cg(4 * G, 'cgroup'),
    })
    assert.deepEqual([small.heapMb, small.limitBytes, small.source], [2048, 4 * G, 'cgroup'])
    const big = sg.resolveWorkerHeap({
      memCap: off,
      env: {},
      hostTotalBytes: 92 * G,
      readCgroupLimit: cg(null, 'cgroup:unlimited'),
    })
    assert.deepEqual([big.heapMb, big.source], [8192, 'cgroup:unlimited'])
  })
})

describe('OOM-137 escalation plan', () => {
  const host = 60 * G
  it('not an OOM: no line, no retry', () => {
    assert.deepEqual(
      sg.planOomEscalation({
        res: { oom: false },
        escalated: false,
        aborted: false,
        hostTotalBytes: host,
        heavy: HEAVY,
      }),
      {
        retry: false,
        line: null,
      },
    )
  })
  it('first standard-tier kill on a host that holds 32G: retry once on heavy with a split warning', () => {
    const p = sg.planOomEscalation({
      res: { oom: true, memTier: 'standard', memMax: '12G' },
      escalated: false,
      aborted: false,
      hostTotalBytes: host,
      heavy: HEAVY,
    })
    assert.equal(p.retry, true)
    assert.match(
      p.line ?? '',
      /^\[dispatch-worker\] OOM_ESCALATE from=12G to=heavy\(32G\) once; split this task/,
    )
  })
  it('heavy / already escalated / aborted / small host: split warning only', () => {
    const base = { escalated: false, aborted: false, hostTotalBytes: host, heavy: HEAVY }
    const cases: Array<[Record<string, unknown>, string]> = [
      [{ ...base, res: { oom: true, memTier: 'heavy', memMax: '32G' } }, 'already-heavy'],
      [
        { ...base, escalated: true, res: { oom: true, memTier: 'heavy', memMax: '32G' } },
        'already-heavy',
      ],
      [
        { ...base, aborted: true, res: { oom: true, memTier: 'standard', memMax: '12G' } },
        'dispatcher-aborted',
      ],
      [
        { ...base, hostTotalBytes: 16 * G, res: { oom: true, memTier: 'standard', memMax: '12G' } },
        'host-ram<32G',
      ],
    ]
    for (const [input, why] of cases) {
      const p = sg.planOomEscalation(input as never)
      assert.equal(p.retry, false, why)
      assert.match(
        p.line ?? '',
        new RegExp(`OOM_SPLIT_WARNING mem_max=\\S+ no_retry=${why.replace(/[<()]/g, '\\$&')};`),
      )
    }
  })
})

describe('pre-deadline WIP checkpoint', () => {
  it('deadlineEnvShellLine exports an absolute epoch computed by the job shell', () => {
    const line = sg.deadlineEnvShellLine(600)
    const out = execFileSync('bash', ['-c', `${line}\nprintf %s "$${sg.DEADLINE_ENV}"`], {
      encoding: 'utf8',
    })
    const now = Math.floor(Date.now() / 1000)
    assert.ok(Math.abs(Number(out) - (now + 600)) <= 2, out)
    assert.throws(() => sg.deadlineEnvShellLine(0), TypeError)
    assert.throws(() => sg.deadlineEnvShellLine(1.5 as never), TypeError)
  })

  it('fires lead-ms before the deadline and commits dirty implement WIP; stop() disposes the timer', () => {
    const wt = gitRepo()
    writeFileSync(join(wt, 'wip.ts'), 'export const wip = 1\n')
    const lines: string[] = []
    let scheduled: { fn: () => void; ms: number } | null = null
    let cleared = 0
    const timers = {
      setTimeout: (fn: () => void, ms: number) => ((scheduled = { fn, ms }), { unref() {} }),
      clearTimeout: () => void cleared++,
    }
    const nowMs = 1_800_000_000_000
    const h = sg.startDeadlineCheckpoint({
      env: { [sg.DEADLINE_ENV]: String(nowMs / 1000 + 600) },
      mode: 'implement',
      worktree: wt,
      stream: 'w1s4-probe',
      say: (l: string) => lines.push(l),
      checkpoint,
      now: () => nowMs,
      timers,
    })
    assert.equal(h.armed, true)
    assert.equal(scheduled!.ms, 600_000 - sg.DEADLINE_CHECKPOINT_LEAD_MS)
    scheduled!.fn()
    assert.equal(git(wt, 'log', '-1', '--format=%s'), 'wip(w1s4-probe): deadline-checkpoint')
    assert.equal(git(wt, 'status', '--porcelain'), '')
    assert.deepEqual(lines, ['[dispatch-worker] DEADLINE_CHECKPOINT remaining=600s committed=1'])
    h.stop()
    assert.equal(cleared, 1)
  })

  it('inert without a deadline / for read-only modes; a malformed deadline is reported, never guessed', () => {
    const lines: string[] = []
    const say = (l: string) => lines.push(l)
    const base = {
      worktree: '/nonexistent',
      stream: 's',
      say,
      checkpoint: () => assert.fail('never fires'),
    }
    assert.equal(sg.startDeadlineCheckpoint({ ...base, env: {}, mode: 'implement' }).armed, false)
    assert.equal(
      sg.startDeadlineCheckpoint({
        ...base,
        env: { [sg.DEADLINE_ENV]: '1800000000' },
        mode: 'review',
      }).armed,
      false,
    )
    assert.deepEqual(lines, [])
    assert.equal(
      sg.startDeadlineCheckpoint({ ...base, env: { [sg.DEADLINE_ENV]: 'soon' }, mode: 'implement' })
        .armed,
      false,
    )
    assert.match(
      lines[0],
      /^\[dispatch-worker\] DEADLINE_CHECKPOINT_DISABLED reason=invalid-KOVO_DISPATCH_DEADLINE_EPOCH_SEC/,
    )
  })
})

describe('wide-lease preflight warning (advisory)', () => {
  const brief = (n: number) =>
    Array.from({ length: n }, (_, i) => `- edit \`scripts/lib/mod-${i}.mjs\``).join('\n')
  it('> threshold cited files on a non-audit implement brief -> warning; at threshold / audit / read-only -> null', () => {
    const w = sg.wideLeaseWarning({ mode: 'implement', audit: false, prompt: brief(9) })
    assert.deepEqual([w?.files, w?.threshold], [9, sg.WIDE_LEASE_FILE_WARN])
    assert.equal(sg.wideLeaseWarning({ mode: 'implement', audit: false, prompt: brief(8) }), null)
    assert.equal(sg.wideLeaseWarning({ mode: 'implement', audit: true, prompt: brief(20) }), null)
    assert.equal(sg.wideLeaseWarning({ mode: 'review', audit: false, prompt: brief(20) }), null)
    assert.match(
      sg.formatWideLeaseWarning('s1', w!),
      /^\[kovo-dispatch\] WIDE_LEASE_WARNING job=s1 files=9 threshold=8 .*advisory/,
    )
  })
})

// ---------- real processes ----------

/** Fake claude (+ optional fake systemd-run / systemctl) on PATH; records NODE_OPTIONS + scope MemoryMax. */
function fakeBins({ oomFirstScope = false } = {}) {
  const dir = tmp('kovo-w1s4-bin-')
  const rec = join(dir, 'calls.jsonl')
  const head = `#!/usr/bin/env node
const fs = require('node:fs'); const cp = require('node:child_process'); const path = require('node:path')
const argv = process.argv.slice(2)
const log = (o) => fs.appendFileSync(${JSON.stringify(rec)}, JSON.stringify(o) + '\\n')
`
  writeFileSync(
    join(dir, 'mock-claude'),
    `${head}log({ who: 'claude', nodeOptions: process.env.NODE_OPTIONS ?? null })
process.stdin.resume(); process.stdin.on('end', () => setTimeout(() => {
  for (const f of [
    { type: 'system', subtype: 'init', model: '${EXPECTED}' },
    { type: 'assistant', message: { model: '${EXPECTED}', content: [] } },
    { type: 'result', subtype: 'success', is_error: false, safety_stops: 0, result: 'ok', usage: { fallback_credit: null }, modelUsage: { '${EXPECTED}': {} } },
  ]) process.stdout.write(JSON.stringify(f) + '\\n')
}, Number(process.env.FAKE_CLAUDE_DELAY_MS || 0)))
`,
  )
  writeFileSync(
    join(dir, 'systemd-run'),
    `${head}if (argv[0] === '--version') { console.log('systemd 262 (fake)'); process.exit(0) }
const unit = (argv.find((a) => a.startsWith('--unit=')) || '').slice(7)
log({ who: 'scope', memoryMax: argv.find((a) => a.startsWith('MemoryMax=')) })
const first = path.join(${JSON.stringify(dir)}, 'oomed')
if (${oomFirstScope} && !fs.existsSync(first)) {
  fs.writeFileSync(first, unit)
  fs.writeFileSync(path.join(${JSON.stringify(dir)}, unit + '.oom'), '1')
  process.kill(process.pid, 'SIGKILL')
}
const sep = argv.indexOf('--')
const r = cp.spawnSync(argv[sep + 1], argv.slice(sep + 2), { stdio: 'inherit' })
process.exit(r.status == null ? 1 : r.status)
`,
  )
  writeFileSync(
    join(dir, 'systemctl'),
    `${head}if (argv[1] === 'show' && argv[2] === 'kovo-workers.slice') console.log('MemoryMax=' + ${48 * G})
else if (argv[1] === 'show' && argv.includes('ControlGroup')) console.log('ControlGroup=')
else if (argv[1] === 'show') {
  const oom = path.join(${JSON.stringify(dir)}, argv[2].replace(/\\.scope$/, '') + '.oom')
  console.log(fs.existsSync(oom) ? 'ActiveState=failed\\nResult=oom-kill\\nMemoryPeak=' + ${12 * G} : 'ActiveState=inactive\\nResult=success')
}
`,
  )
  for (const f of ['mock-claude', 'systemd-run', 'systemctl']) chmodSync(join(dir, f), 0o755)
  const calls = () =>
    existsSync(rec)
      ? readFileSync(rec, 'utf8')
          .trim()
          .split('\n')
          .filter(Boolean)
          .map(l => JSON.parse(l))
      : []
  return { dir, calls }
}

function runWorker(bin: string, args: string[], extra: Record<string, string>) {
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env)) {
    if (
      v !== undefined &&
      !k.startsWith('KOVO_') &&
      !k.startsWith('CLAUDE_CODE_') &&
      k !== 'NODE_OPTIONS'
    )
      env[k] = v
  }
  Object.assign(env, {
    PATH: `${bin}:${process.env.PATH}`,
    NODE_TEST_CONTEXT: 'child-v8',
    KOVO_DISPATCH_CLAUDE_BIN: join(bin, 'mock-claude'),
    KOVO_DISPATCH_LOG_DIR: join(bin, 'logs'),
    KOVO_WORKER_REGISTRY: '0',
    ...extra,
  })
  return spawnSync(process.execPath, [DISPATCH_WORKER, ...args], {
    env,
    encoding: 'utf8',
    timeout: 20_000,
  })
}

describe('dispatch-worker CLI (real process)', () => {
  it('uncapped worker: NODE_OPTIONS heap clamped to the cgroup budget; deadline checkpoint commits WIP mid-run', () => {
    const f = fakeBins()
    const wt = gitRepo()
    writeFileSync(join(wt, 'wip.ts'), 'export const wip = 1\n')
    const r = runWorker(f.dir, ['--worktree', wt, '--prompt', 'x', '--no-preamble'], {
      KOVO_CGROUP_MEMORY_MAX_BYTES: String(6 * G),
      NODE_OPTIONS: '--max-old-space-size=8192',
      [sg.DEADLINE_ENV]: String(Math.floor(Date.now() / 1000) + 30), // inside the 90s lead: fires at once
      FAKE_CLAUDE_DELAY_MS: '600',
    })
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stderr, /mem_cap=off heap_mb=2457 /)
    assert.deepEqual(
      f
        .calls()
        .filter(c => c.who === 'claude')
        .map(c => c.nodeOptions),
      ['--max-old-space-size=2457'],
    )
    assert.match(r.stderr, /\[dispatch-worker\] DEADLINE_CHECKPOINT remaining=\d+s committed=1/)
    assert.equal(git(wt, 'log', '-1', '--format=%s'), 'wip(w1s4-probe): deadline-checkpoint')
  })

  it('OOM-137 on the standard tier: WIP checkpoint, ONE heavy (32G) retry, split warning', () => {
    const f = fakeBins({ oomFirstScope: true })
    const wt = gitRepo()
    writeFileSync(join(wt, 'wip.ts'), 'export const wip = 1\n')
    const r = runWorker(f.dir, ['--worktree', wt, '--prompt', 'x', '--no-preamble'], {
      KOVO_WORKER_MEM_CAP: '1',
    })
    const scopes = f
      .calls()
      .filter(c => c.who === 'scope')
      .map(c => c.memoryMax)
    if (totalmem() >= 32 * G) {
      assert.equal(r.status, 0, r.stderr)
      assert.match(r.stderr, /OOM_ESCALATE from=12G to=heavy\(32G\) once; split this task/)
      assert.match(r.stderr, /OOM_CHECKPOINT committed=1/)
      assert.deepEqual(scopes, [`MemoryMax=${12 * G}`, `MemoryMax=${32 * G}`])
      assert.equal(
        git(wt, 'log', '-1', '--format=%s'),
        'wip(w1s4-probe): oom-checkpoint before heavy retry',
      )
      assert.equal(
        f.calls().filter(c => c.who === 'claude').length,
        1,
        'only the heavy retry reached claude',
      )
    } else {
      assert.equal(r.status, 137, r.stderr)
      assert.match(r.stderr, /OOM_SPLIT_WARNING mem_max=12G no_retry=host-ram<32G/)
      assert.deepEqual(scopes, [`MemoryMax=${12 * G}`])
    }
  })

  it('--dry-run plan reports the worker heap budget', () => {
    const f = fakeBins()
    const r = runWorker(
      f.dir,
      ['--dry-run', '--worktree', gitRepo(), '--prompt', 'x', '--no-preamble'],
      {
        KOVO_CGROUP_MEMORY_MAX_BYTES: String(4 * G),
      },
    )
    assert.equal(r.status, 0, r.stderr)
    assert.deepEqual(JSON.parse(r.stdout).workerHeap, {
      heapMb: 2048,
      limitBytes: 4 * G,
      source: 'env',
    })
  })
})

describe('kovo-dispatch CLI (real process)', () => {
  it('--dry-run: wide brief warns (advisory, exit 0); --timeout-sec exports the job deadline', () => {
    const root = tmp('kovo-w1s4-repo-')
    const repo = join(root, 'repo')
    mkdirSync(join(repo, 'scripts'), { recursive: true })
    git(repo, 'init', '-q', '-b', 'main')
    writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', 'init')
    const brief = join(root, 'brief.md')
    writeFileSync(
      brief,
      Array.from({ length: 10 }, (_, i) => `- edit \`scripts/lib/m${i}.mjs\``).join('\n'),
    )
    const args = [
      '--stream',
      'wide-one',
      '--prompt-file',
      brief,
      '--pool',
      'local',
      '--timeout-sec',
      '600',
      '--dry-run',
      '--json',
    ]
    const r = spawnSync(process.execPath, [KOVO_DISPATCH, ...args], {
      cwd: repo,
      encoding: 'utf8',
      env: { ...process.env, KOVO_POOL_OFF: '', CI: '' },
      timeout: 20_000,
    })
    assert.equal(r.status, 0, r.stderr)
    assert.match(
      r.stderr,
      /\[kovo-dispatch\] WIDE_LEASE_WARNING job=wide-one files=10 threshold=8 /,
    )
    const job = JSON.parse(r.stdout).jobs[0]
    assert.equal(job.wideLease.files, 10)
    assert.ok(job.runBatchJob.cmd.includes(sg.deadlineEnvShellLine(600)), job.runBatchJob.cmd)
  })
})
