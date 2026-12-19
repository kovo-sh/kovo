/**
 * QA 12c462955 / P0 pmr-2bdbb823baa7 class: `pool-scheduler.mjs remote-exec` exits with the remote job's OWN status
 * only when the job ran to completion and that status was read back; every transport / no-verdict path before the job
 * produced commits (bundle ship, fatal throw, a missing resultSha, an ssh 75 / null code) exits INFRA_FAULT_EXIT (75);
 * a hand-back fault after it (out.bundle, pull-back) exits 76, never retried (pool-scheduler-remote-result-kept). A
 * transport exit 1 reads as a conclusive verdict in every fence keyed on 1 (merge-train-generated-reset.mts
 * RATCHET_REFUSAL_EXIT -> growth_refused blames the branch).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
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
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { childVerdict, INFRA_FAULT_EXIT, shellExit } from '../scripts/lib/merge-infra-verdict.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCHED = join(ROOT, 'scripts', 'pool-scheduler.mjs')
const read = (rel: string) => readFileSync(join(ROOT, rel), 'utf8')
const rescueLib = (await import(
  pathToFileURL(join(ROOT, 'scripts/lib/kovo-dispatch-timeout-rescue.mjs')).href
)) as {
  remoteJobExitCode: (code: number | null, signal: string | null, unreachable: number) => number
}
const { remoteJobExitCode } = rescueLib

/** The `{ ... }` object literal enclosing `at` (brace-balanced; the scanned sources keep braces out of strings here). */
function enclosingObject(src: string, at: number): string {
  let depth = 0
  let start = at
  for (; start >= 0; start--) {
    if (src[start] === '}') depth++
    else if (src[start] === '{' && depth-- === 0) break
  }
  depth = 0
  let end = start
  for (; end < src.length; end++) {
    if (src[end] === '{') depth++
    else if (src[end] === '}' && --depth === 0) break
  }
  return src.slice(start, end + 1)
}

/** A literal exit / status 1 (or a `?? 1` / `? x : 1` default) in an object: a transport path claiming a job verdict. */
const LITERAL_ONE = /\b(?:exitCode|status)\s*:\s*(?:[^,}]*(?:\?\?|\?[^,}]*:)\s*)?1\b(?!\d)/

/** Reasons that carry the job's own read-back status (the remote run completed and exited). */
const VERDICT_REASONS = new Set(['job_failed', 'gate_failed', 'pass'])

describe('remote-exec transport exits are INFRA_FAULT_EXIT (static)', () => {
  it('no runRemoteJob return path with a transport reason exits 1', () => {
    const src = read('scripts/pool-scheduler.mjs')
    const start = src.indexOf('export async function runRemoteJob(')
    assert.ok(start > 0, 'runRemoteJob found')
    const end = src.indexOf('\n// CLI', start)
    const body = src.slice(start, end > start ? end : undefined)
    const reasons: string[] = []
    for (const m of body.matchAll(/reason:\s*(?:'([a-z_]+)'|([A-Za-z_.?]+))/g)) {
      const reason = m[1] ?? `<${m[2]}>`
      if (VERDICT_REASONS.has(reason)) continue
      reasons.push(reason)
      const obj = enclosingObject(body, m.index!)
      assert.doesNotMatch(obj, LITERAL_ONE, `reason ${reason} exits 1: ${obj}`)
    }
    for (const r of ['pull_bundle_failed', 'out_bundle_failed', 'launch_failed', '<shipped.error>'])
      assert.ok(reasons.includes(r), `scanned ${r} (saw ${reasons.join(',')})`)
    assert.match(body, /remoteJobExitCode\([^)]*,\s*REMOTE_UNREACHABLE_EXIT_CODE\)/)
    assert.doesNotMatch(
      body,
      /remoteJobExitCode\([^,)]*,[^,)]*\)/,
      'every remoteJobExitCode call names the 75',
    )
  })

  it('a fatal throw exits INFRA_FAULT_EXIT, and the offload never mints status 1 for a missing resultSha', () => {
    const sched = read('scripts/pool-scheduler.mjs')
    const entry = sched.indexOf('main(process.argv.slice(2))')
    assert.ok(entry > 0, 'the CLI entry guard calls main')
    const fatal = sched.slice(entry)
    assert.match(fatal.slice(0, 400), /process\.exitCode = INFRA_FAULT_EXIT/)
    const off = read('scripts/lib/post-job-remote-offload.mts')
    const sha = off.indexOf('remote-exec returned no resultSha')
    assert.ok(sha > 0)
    const obj = enclosingObject(off, sha)
    assert.doesNotMatch(obj, LITERAL_ONE, obj)
    assert.match(obj, /status: INFRA_FAULT_EXIT/)
  })

  it('remoteJobExitCode keeps a null / 75 code as 75 and passes the job status through', () => {
    assert.equal(remoteJobExitCode(null, null, INFRA_FAULT_EXIT), INFRA_FAULT_EXIT)
    assert.equal(remoteJobExitCode(INFRA_FAULT_EXIT, null, INFRA_FAULT_EXIT), INFRA_FAULT_EXIT)
    assert.equal(remoteJobExitCode(1, null, INFRA_FAULT_EXIT), 1)
    assert.equal(remoteJobExitCode(0, null, INFRA_FAULT_EXIT), 0)
    assert.equal(remoteJobExitCode(null, 'SIGTERM', INFRA_FAULT_EXIT), 143)
  })
})

// ---------------------------------------------------------------------------------------------------------------
// Behavioural: the real remote-exec process over ssh / scp PATH shims
// ---------------------------------------------------------------------------------------------------------------

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
function tmp(): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-rexec-exit-')))
  roots.push(d)
  return d
}
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  })

/** Local repo + its clone as the fake node's checkout; ssh runs locally; scp fails every out.bundle pull-back. */
function fixture() {
  const root = tmp()
  const local = join(root, 'local')
  mkdirSync(local)
  git(local, 'init', '-q', '-b', 'main')
  git(local, 'config', 'core.hooksPath', '/dev/null')
  writeFileSync(join(local, 'README.md'), 'x\n')
  git(local, 'add', '-A')
  git(local, 'commit', '-q', '-m', 'init')
  const remoteHome = join(root, 'remote-home')
  mkdirSync(remoteHome)
  execFileSync('git', ['clone', '-q', local, join(remoteHome, 'repo')])
  const bin = join(root, 'bin')
  mkdirSync(bin)
  const argLoop =
    'while [ $# -gt 0 ]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done'
  const remoteEnv = `HOME=${JSON.stringify(remoteHome)} KOVO_TMPDIR=${JSON.stringify(join(remoteHome, 'rtmp'))}`
  writeFileSync(
    join(bin, 'ssh'),
    `#!/usr/bin/env bash\n${argLoop}\nshift\n${remoteEnv} exec /bin/sh -c "$*"\n`,
  )
  writeFileSync(
    join(bin, 'scp'),
    `#!/usr/bin/env bash\n${argLoop}\n` +
      'case "$1" in *out.bundle) echo "scp: connection reset" >&2; exit 1 ;; esac\ncp "${1#*:}" "${2#*:}"\n',
  )
  chmodSync(join(bin, 'ssh'), 0o755)
  chmodSync(join(bin, 'scp'), 0o755)
  return { root, local, remoteHome, bin }
}

function remoteExec(f: ReturnType<typeof fixture>, cmd: string, extra: string[] = []) {
  const env = {
    ...process.env,
    KOVO_SSH_BIN: join(f.bin, 'ssh'),
    KOVO_SCP_BIN: join(f.bin, 'scp'),
    KOVO_COMPUTE_POOL: 'local,kovo-worker-1',
    KOVO_TMPDIR: join(f.root, 'local-tmp'),
  }
  const args = [
    '--host',
    'kovo-worker-1',
    '--repo',
    f.local,
    '--remote-repo',
    join(f.remoteHome, 'repo'),
  ]
  return spawnSync(
    process.execPath,
    [SCHED, 'remote-exec', ...args, '--job-name', 'regen', ...extra, '--json', '--cmd', cmd],
    { env, encoding: 'utf8', timeout: 20_000 },
  )
}

/** merge-train-generated-reset.mts' shrink-only fence over the process exit: only exit 1 is a refusal. */
const RATCHET_REFUSAL_EXIT = 1
const ratchetFence = (status: number) =>
  childVerdict(shellExit(status), 'row', code => (code === RATCHET_REFUSAL_EXIT ? 'refused' : null))
    .kind

describe('remote-exec transport exits are INFRA_FAULT_EXIT (real process)', () => {
  it('a pull-back fault after a passing job exits 76: the generated-reset fence reads no verdict, not growth_refused', () => {
    const f = fixture()
    const commit =
      'echo regen > out.json; git add out.json; git -c user.name=t -c user.email=t@t commit -qm regen'
    const r = remoteExec(f, commit)
    assert.match(r.stderr, /REMOTE_BUNDLE_KEPT/, r.stderr)
    assert.equal(r.status, 76, r.stdout + r.stderr)
    assert.equal(JSON.parse(r.stdout.trim().split('\n').at(-1)!).reason, 'pull_bundle_failed')
    assert.equal(ratchetFence(r.status!), 'inconclusive')
  })

  it("the job's own read-back exit 1 stays a conclusive verdict", () => {
    const f = fixture()
    const r = remoteExec(f, 'echo refusing growth >&2; exit 1')
    assert.equal(r.status, 1, r.stdout + r.stderr)
    assert.equal(ratchetFence(r.status!), 'conclusive')
  })

  it('a fatal throw (unresolvable base) exits 75', () => {
    const f = fixture()
    const r = remoteExec(f, 'true', ['--base-ref', 'no-such-ref'])
    assert.match(r.stderr, /fatal|cannot resolve/, r.stderr)
    assert.equal(r.status, INFRA_FAULT_EXIT, r.stdout + r.stderr)
  })
})
