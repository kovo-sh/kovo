/**
 * GATE-CAPACITY-3 (a): 8:1 gate CPUWeight inside `kovo.slice` (gates 800, workers 100, advisory 50, kovo-bench 50 ->
 * an 80% gate floor when all four saturate) and the idempotent user-level slice + rootless Podman setup
 * (scripts/lib/kovo-bench-slice.sh, run by scripts/pool-join.sh step 3 and `--setup-bench-slice`), spawned for real
 * against a temp HOME with a `systemctl` PATH shim. No root, no `Delegate=` changes.
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  BENCH_SLICE,
  GATES_SLICE,
  KOVO_CHILD_SLICE_WEIGHTS,
  KOVO_SLICE,
  parentSliceOf,
  saturatedCpuShare,
} from '../scripts/lib/worker-memcap-proportional.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const HELPER = join(REPO_ROOT, 'scripts/lib/kovo-bench-slice.sh')
const POOL_JOIN = join(REPO_ROOT, 'scripts/pool-join.sh')

describe('kovo.slice child weights', () => {
  test('exact 8:1 weights, all nested under kovo.slice, gate floor >= 80%', () => {
    const weights = Object.fromEntries(KOVO_CHILD_SLICE_WEIGHTS.map(w => [w.slice, w.CPUWeight]))
    assert.deepEqual(weights, {
      'kovo-gates.slice': 800,
      'kovo-workers.slice': 100,
      'kovo-advisory.slice': 50,
      'kovo-bench.slice': 50,
    })
    assert.equal(BENCH_SLICE, 'kovo-bench.slice')
    for (const { slice } of KOVO_CHILD_SLICE_WEIGHTS) assert.equal(parentSliceOf(slice), KOVO_SLICE)
    assert.equal(parentSliceOf(KOVO_SLICE), '-.slice')
    assert.ok(800 / (800 + 100 + 50 + 50) >= 0.8)
    assert.equal(saturatedCpuShare(GATES_SLICE), 0.8)
  })
})

function lab(t: { after: (fn: () => void) => void }) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-bench-slice-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const home = join(root, 'home')
  const bin = join(root, 'bin')
  mkdirSync(bin, { recursive: true })
  mkdirSync(home)
  const calls = join(root, 'systemctl.log')
  const failFlag = join(root, 'systemctl.fail')
  writeFileSync(
    join(bin, 'systemctl'),
    `#!/bin/sh\necho "$*" >>"${calls}"\nif [ -e "${failFlag}" ]; then echo "shim: reload failed" >&2; exit 1; fi\n`,
  )
  chmodSync(join(bin, 'systemctl'), 0o755)
  const env: NodeJS.ProcessEnv = {
    PATH: `${bin}:${process.env.PATH}`,
    HOME: home,
    XDG_RUNTIME_DIR: root,
  }
  const run = (argv: string[]) =>
    spawnSync('bash', argv, { cwd: REPO_ROOT, env, encoding: 'utf8', timeout: 15_000 })
  const read = (rel: string) => readFileSync(join(home, '.config', rel), 'utf8')
  const reloads = () => (existsSync(calls) ? readFileSync(calls, 'utf8').trim().split('\n') : [])
  const setSystemctlFails = (fails: boolean) =>
    fails ? writeFileSync(failFlag, '') : rmSync(failFlag, { force: true })
  return { home, run, read, reloads, setSystemctlFails }
}

describe('kovo-bench-slice.sh (real process, temp HOME)', () => {
  test('writes slice units, Podman Slice= drop-ins and containers.conf; a rerun is a no-op', t => {
    const l = lab(t)
    const cc = join(l.home, '.config/containers/containers.conf')
    mkdirSync(dirname(cc), { recursive: true })
    writeFileSync(
      cc,
      '[containers]\nlog_size_max = 7\n\n[engine]\ncgroup_manager = "cgroupfs"\nevents_logger = "file"\n',
    )

    const first = l.run([HELPER])
    assert.equal(first.status, 0, first.stderr)
    assert.match(first.stdout, /^bench_slice=kovo-bench\.slice$/m)
    assert.match(first.stdout, /^gate_floor=80%$/m)
    assert.match(first.stdout, /^containers_conf=updated$/m)
    assert.match(first.stdout, /^daemon_reload=ok$/m)
    assert.deepEqual(l.reloads(), ['--user daemon-reload'])

    assert.match(l.read('systemd/user/kovo-bench.slice'), /^\[Slice\]\nCPUWeight=50$/m)
    for (const [slice, w] of [
      ['kovo-gates', 800],
      ['kovo-workers', 100],
      ['kovo-advisory', 50],
    ] as const) {
      assert.match(
        l.read(`systemd/user/${slice}.slice.d/50-kovo-cpu-weight.conf`),
        new RegExp(`^CPUWeight=${w}$`, 'm'),
      )
    }
    assert.match(
      l.read('systemd/user/podman.service.d/50-kovo-bench-slice.conf'),
      /^\[Service\]\nSlice=kovo-bench\.slice$/m,
    )
    assert.match(
      l.read('systemd/user/podman.socket.d/50-kovo-bench-slice.conf'),
      /^\[Socket\]\nSlice=kovo-bench\.slice$/m,
    )
    assert.match(
      l.read('environment.d/50-kovo-bench-slice.conf'),
      /^KOVO_BENCH_SLICE=kovo-bench\.slice$/m,
    )
    assert.equal(
      l.read('containers/containers.conf'),
      '[containers]\nlog_size_max = 7\n\n[engine]\ncgroup_manager = "systemd"\nevents_logger = "file"\n',
    )

    const again = l.run([HELPER])
    assert.equal(again.status, 0, again.stderr)
    assert.match(again.stdout, /^changed=0$/m)
    assert.match(again.stdout, /^containers_conf=unchanged$/m)
    assert.match(again.stdout, /^daemon_reload=skipped$/m)
    assert.equal(l.reloads().length, 1)
  })

  test('pool-join.sh --setup-bench-slice runs it standalone; a missing containers.conf gets an [engine] table', t => {
    const l = lab(t)
    const r = l.run([POOL_JOIN, '--setup-bench-slice'])
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /^bench_slice=kovo-bench\.slice$/m)
    assert.equal(l.read('containers/containers.conf'), '[engine]\ncgroup_manager = "systemd"\n')
    const extra = l.run([POOL_JOIN, '--setup-bench-slice', 'node-a'])
    assert.equal(extra.status, 2)
    assert.match(extra.stderr, /--setup-bench-slice takes no other argument/)
  })

  test('pool-join.sh runs the helper in step 3 and adds no cpuset; the helper stays user-level', () => {
    const src = readFileSync(POOL_JOIN, 'utf8')
    assert.match(src, /^bash scripts\/lib\/kovo-bench-slice\.sh'$/m)
    assert.match(src, /emit "BENCH_SLICE node=/)
    assert.doesNotMatch(src, /cpuset/)
    const helper = readFileSync(HELPER, 'utf8')
    assert.doesNotMatch(helper, /Delegate=|cpuset|\bsudo\b|\/etc\//)
    assert.doesNotMatch(helper, /\bsystemctl +(?!--user)[a-z-]/)
  })

  test('an unwritable target dir exits non-zero, never reports updated, and leaves no .kovo-tmp', t => {
    if (process.getuid?.() === 0) return t.skip('root ignores directory write bits')
    const l = lab(t)
    const ccDir = join(l.home, '.config/containers')
    mkdirSync(ccDir, { recursive: true })
    writeFileSync(join(ccDir, 'containers.conf'), '[engine]\ncgroup_manager = "cgroupfs"\n')
    chmodSync(ccDir, 0o555)
    let r
    try {
      r = l.run([HELPER])
    } finally {
      chmodSync(ccDir, 0o755)
    }
    assert.notEqual(r.status, 0)
    assert.doesNotMatch(r.stdout, /containers_conf=updated/)
    assert.match(r.stderr, /write failed: .*containers\.conf/)
    assert.deepEqual(readdirSync(ccDir), ['containers.conf'])
    assert.equal(l.reloads().length, 0)
  })

  test('a failed daemon-reload is non-fatal (exit 0) and the next run retries it; a clean rerun then skips', t => {
    const l = lab(t)
    l.setSystemctlFails(true)
    const failed = l.run([HELPER])
    assert.equal(failed.status, 0, failed.stderr)
    assert.match(failed.stdout, /^daemon_reload=failed$/m)

    const stillFailing = l.run([HELPER])
    assert.equal(stillFailing.status, 0, stillFailing.stderr)
    assert.match(stillFailing.stdout, /^changed=0$|^daemon_reload=failed$/m)
    assert.doesNotMatch(stillFailing.stdout, /daemon_reload=skipped/)

    l.setSystemctlFails(false)
    const retried = l.run([HELPER])
    assert.equal(retried.status, 0, retried.stderr)
    assert.match(retried.stdout, /^daemon_reload=ok$/m)
    assert.match(retried.stdout, /^changed=0$/m)
    assert.equal(l.reloads().length, 3)

    const clean = l.run([HELPER])
    assert.equal(clean.status, 0, clean.stderr)
    assert.match(clean.stdout, /^daemon_reload=skipped$/m)
    assert.equal(l.reloads().length, 3)
  })
})
