/**
 * A codex session runs under the same memory cap as every other worker, and a kernel review that memory ended before it
 * judged anything is run again once instead of failing the job. Real codex / agy dispatch code over fake CLIs;
 * `systemd-run` / `systemctl` are PATH shims, so no scope is created on this host.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { CODEX_NICE_LEVEL, runCodexWorker } from '../scripts/lib/dispatch-codex.mjs'
import {
  type KernelReviewer,
  sessionMemoryKill,
} from '../scripts/lib/kernel-review-spillover-fallback.mts'
import { runReviewPass } from '../scripts/lib/kovo-dispatch-kernel-review-pass.mts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

const ROOT = resolve(import.meta.dirname, '..')
const LINUX = { skip: process.platform === 'linux' ? false : 'systemd scopes exist on Linux only' }
const GIB = 1024 ** 3
const OPUS = 'claude-opus-5-6'
const KILLED = 'kill -KILL $$'

/**
 * A host with (or without) a user manager; `result` is what systemd says of every finished scope, except the outer one
 * around a review's launcher (`post-job`): a kill in the session's own scope inside it is not a kill of that one.
 */
function host(t: TestContext, { scopes = true, result = 'success' } = {}) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'codex-mem-cap-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const [bin, log] = [join(dir, 'bin'), join(dir, 'log')]
  mkdirSync(bin)
  writeFileSync(log, '')
  const script = (path: string, body: string) => {
    writeFileSync(path, `#!/bin/bash\n${body}\n`)
    chmodSync(path, 0o755)
    return path
  }
  script(
    join(bin, 'systemd-run'),
    `[ "$1" = --version ] && exit 0
echo "$(printf '%s ' "$@" | head -c 700 | tr '\\n' ' ')" >> '${log}'
while [ "$1" != -- ]; do case "$1" in --setenv=*) export "\${1#--setenv=}";; esac; shift; done
shift; exec "$@"`,
  )
  const show = `result=${result}; case "$*" in *-post-job-*) result=success;; esac
echo MemoryMax=infinity; echo "Result=$result"; echo ActiveState=failed`
  script(join(bin, 'systemctl'), scopes ? show : 'exit 1')
  const env: Record<string, string> = {
    ...hermeticHostEnv(dir),
    PATH: `${bin}:${process.env.PATH ?? ''}`,
    KOVO_WORKER_MEM_CAP: '1',
    KOVO_WORKER_MEM_MAX: '8G',
    KOVO_POOL_OFF: '1',
    KOVO_ALLOW_LOCAL_HEAVY: '1',
  }
  delete env.NODE_OPTIONS
  /** The scopes that ran a command (not the `true` probes). */
  const ran = () =>
    readFileSync(log, 'utf8')
      .split('\n')
      .filter(l => l && !l.includes('-- true'))
  return { dir, env, script, ran }
}

function codexOn(h: ReturnType<typeof host>, body: string, nodeOptions?: string) {
  const codex = h.script(join(h.dir, 'codex'), body)
  const logPath = join(h.dir, 'codex.log')
  const env = {
    ...h.env,
    KOVO_DISPATCH_CODEX_BIN: codex,
    ...(nodeOptions && { NODE_OPTIONS: nodeOptions }),
  }
  const signal = new AbortController().signal
  const job = { mode: 'research', model: 'sol', stream: 's', worktree: h.dir, logPath }
  return runCodexWorker({ ...job, prompt: 'keep ${HOME}', env, signal } as Parameters<
    typeof runCodexWorker
  >[0])
}
const said = (h: ReturnType<typeof host>) => readFileSync(join(h.dir, 'said'), 'utf8').split('\n')
const SAY = `d="$(dirname "$0")"; { echo "$NODE_OPTIONS"; nice; cat; } > "$d/said"
echo '{"type":"item.completed","item":{"type":"agent_message","text":"ok"}}'`

test(
  'a codex session runs niced in a capped scope, with a heap cap beside its own flags',
  LINUX,
  async t => {
    const h = host(t)
    const res = await codexOn(h, SAY, '--no-warnings')
    assert.equal(res.exitCode, 0, readFileSync(join(h.dir, 'codex.log'), 'utf8'))
    const [scope = '', ...more] = h.ran()
    assert.deepEqual(more, [])
    for (const arg of [`MemoryMax=${8 * GIB} `, 'MemorySwapMax=0 ', `nice -n ${CODEX_NICE_LEVEL} `])
      assert.ok(scope.includes(arg), `${arg} in ${scope}`)
    const [options = '', nice, ...prompt] = said(h)
    assert.match(options, /^--no-warnings --max-old-space-size=\d+$/)
    assert.ok(Number(/size=(\d+)/.exec(options)?.[1]) * 1024 ** 2 < 8 * GIB, options)
    assert.ok(Number(nice) >= CODEX_NICE_LEVEL, `nice ${nice}`)
    assert.match(prompt.join('\n'), /keep \$\{HOME\}/)
    await codexOn(h, SAY, '--max-old-space-size=300 --no-warnings')
    assert.equal(said(h)[0], '--max-old-space-size=300 --no-warnings')
  },
)

test('without a user scope codex still runs niced, with the heap cap only', LINUX, async t => {
  const h = host(t, { scopes: false })
  const res = await codexOn(h, SAY)
  assert.equal(res.exitCode, 0)
  assert.deepEqual(h.ran(), [])
  assert.match(said(h)[0] ?? '', /^--max-old-space-size=\d+$/)
  assert.ok(Number(said(h)[1]) >= CODEX_NICE_LEVEL)
})

test('a codex session the cap killed ends with exit 137 and says why', LINUX, async t => {
  const res = await codexOn(host(t, { result: 'oom-kill' }), KILLED)
  assert.deepEqual(
    [res.exitCode, res.reason, res.oom],
    [137, 'codex-oom:MemoryMax=8G:result:oom-kill', true],
  )
})

type Reply = { status: number | null; stdout?: string; signal?: string }

/** One review pass on a host whose agy runs `agy`; `opus` answers each Opus session in order. */
function review(
  t: TestContext,
  agy: string,
  opus: readonly Reply[],
  kind: 'neon' | 'opus' = 'neon',
) {
  const h = host(t, { result: 'oom-kill' })
  h.env.KOVO_DISPATCH_AGY_BIN = h.script(join(h.dir, 'agy'), agy)
  const up = { online: true, agyVersion: '1', signedIn: true, geminiRemainingPct: 50 }
  const node = { ...up, node: 'local', updatedAt: '2026-01-01T00:00:00Z' }
  writeFileSync(join(h.dir, 'state/agy-nodes.json'), JSON.stringify({ nodes: [node] }))
  const repo = join(h.dir, 'repo')
  mkdirSync(repo)
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-C', repo, ...args], { env: h.env, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  git('commit', '-q', '--allow-empty', '-m', 'base')
  git('checkout', '-q', '-b', 'agents/feat')
  git('commit', '-q', '--allow-empty', '-m', 'feat')
  const head = git('rev-parse', 'HEAD')
  const ran: string[] = []
  const lines: string[] = []
  const spawn = ((cmd: string, args: string[], opts: object) => {
    // The launcher runs inside a `systemd-run` scope of its own.
    const launches = (script: string) => args.some(a => a.endsWith(script))
    if (launches('dispatch-agy.mts')) {
      ran.push('neon')
      // Its lease is the caller's: this host's real load never delays the test.
      const env = { ...h.env, KOVO_POOL_NODE: 'local' }
      return spawnSync(cmd, args, { ...opts, env, cwd: ROOT })
    }
    if (!launches('dispatch-worker.mjs')) return spawnSync(cmd, args, opts)
    const reply = opus[ran.filter(r => r === 'opus').length]
    assert.ok(reply, 'an unplanned Opus session started')
    ran.push('opus')
    return { stdout: '', stderr: '', signal: null, ...reply }
  }) as unknown as typeof spawnSync
  const model = kind === 'opus' ? OPUS : 'gemini-4-neon-high'
  const reviewer: KernelReviewer = { kind, model, reason: 'test', sumPct: null, node: null }
  const deps = {
    ...{ repoRoot: repo, env: h.env, spawnSync: spawn, reviewer, attestedHead: head },
    say: (line: string) => void lines.push(line),
    opts: { cwd: repo, env: h.env, encoding: 'utf8', maxBuffer: 64 << 20 } as const,
    ...{ reviewedSession: null, memoPass: { pass: 'full' } as const, settleChecks: () => null },
  }
  const job = { stream: 'feat', branch: 'agents/feat', localWorktree: repo }
  // `head`: the fresh re-review of a revision, which owes a review commit.
  const run = () =>
    runReviewPass(
      job,
      m => `brief for ${m}`,
      deps,
      () => null,
      [],
      head,
      { pass: 'full' },
    )
  return { failure: run(), ran, deps, log: lines.join('\n') }
}
const OPUS_REJECTS = { status: 0, stdout: 'KERNEL_REVIEW_REJECT\na clean twin confirms' }

test(
  'a Neon review that memory ended without a verdict goes to Opus, whose rejection stands',
  LINUX,
  t => {
    // Killed itself, or it finished after the cap killed one of its children.
    for (const agy of [KILLED, `echo '{"result":"my repro script was killed"}'`, 'exit 0']) {
      const r = review(t, agy, [OPUS_REJECTS])
      assert.deepEqual(r.ran, ['neon', 'opus'], r.log)
      assert.match(
        r.log,
        /KERNEL_REVIEW_SPILLOVER_FALLBACK .*reason=session_oom detail="oom:MemoryMax=8G:result:oom-kill;/,
      )
      assert.equal(r.deps.reviewer.model, OPUS)
      assert.match(r.failure?.detail ?? '', /^reviewer rejected/)
    }
  },
)

test('a rejection of a session that lost a child to the cap is never reviewed away', LINUX, t => {
  const line = `KERNEL_REVIEW_VERDICT ${JSON.stringify({ verdict: 'reject', bypassCaseId: 'c', summary: 'no' })}`
  for (const text of ['KERNEL_REVIEW_REJECT\na clean twin confirms', line]) {
    const r = review(t, `cat <<'J'\n${JSON.stringify({ result: text })}\nJ`, [])
    assert.deepEqual(r.ran, ['neon'], r.log)
    assert.match(r.failure?.detail ?? '', /^reviewer rejected/)
  }
})

test('memory reruns a review once per chain, then it fails closed as no rejection', LINUX, t => {
  const oom = { status: 137 }
  const cases = [
    { kind: 'neon', opus: [oom], ran: ['neon', 'opus'] },
    { kind: 'opus', opus: [oom, oom], ran: ['opus', 'opus'] },
    { kind: 'opus', opus: [{ status: null, signal: 'SIGKILL' }, oom], ran: ['opus', 'opus'] },
  ] as const
  for (const { kind, opus, ran } of cases) {
    const r = review(t, KILLED, opus, kind)
    assert.deepEqual(r.ran, ran, r.log)
    assert.match(r.failure?.detail ?? '', /^reviewer exit=137/)
    assert.equal(r.failure?.rejection, null)
    assert.equal(r.deps.reviewedSession, null)
    if (kind === 'opus') assert.match(r.log, /KERNEL_REVIEW_OOM_RERUN .*reason=session_oom /)
  }
  // Any other failed Opus session still fails at once.
  assert.deepEqual(review(t, KILLED, [{ status: 1 }], 'opus').ran, ['opus'])
})

test('only memory evidence counts as a memory kill', () => {
  assert.equal(sessionMemoryKill({ status: 0 }), null)
  assert.equal(sessionMemoryKill({ status: 1, stderr: 'reason=agy-oom:x' }), null)
  assert.equal(sessionMemoryKill({ status: null, signal: 'SIGTERM' }), null)
  assert.equal(sessionMemoryKill({ status: 137 }), 'exit-137')
})
