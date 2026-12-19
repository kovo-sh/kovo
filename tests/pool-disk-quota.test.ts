/**
 * Rootless Podman: libpod-*.scope RSS is summed beside docker-*.scope (local + remote awk parity), and the
 * rootless / cgroup v2 delegation / userns / subuid runtime probe fails closed (synthetic host-root fixtures).
 *
 * Usage-quota source separation: Antigravity IDE (`agy-usage`) snapshots never gate first-party `claude` CLI
 * dispatch unless `KOVO_QUOTA_ENFORCE_AGY=1`; any other (or omitted) source keeps the 3-tier gate fail-closed.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import type { PodmanRunner } from '../scripts/lib/pool-podman-probe.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const dq = await import(pathToFileURL(join(REPO_ROOT, 'scripts/lib/pool-disk-quota.mjs')).href)

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))

const snapshot = (weekly: number, source?: string) => ({
  available: true,
  ...(source === undefined ? {} : { source }),
  updatedAt: '2026-12-06T23:00:00Z',
  groups: [
    {
      name: 'Claude & GPT Models',
      buckets: [
        { window: 'weekly', remainingPct: weekly, resetAt: '2999-01-01T00:00:00Z' },
        { window: 'five_hour', remainingPct: 100, resetAt: '2999-01-01T00:00:00Z' },
      ],
    },
  ],
})
const quotaFor = (doc: unknown, extraEnv: Record<string, string> = {}) => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-pool-disk-quota-'))
  roots.push(dir)
  writeFileSync(join(dir, 'usage-quota.json'), JSON.stringify(doc))
  return dq.readUsageQuota({
    env: { KOVO_STATE_DIR: dir, ...extraEnv },
    now: Date.parse('2026-12-07T00:00:00Z'),
  })
}

describe('usage-quota source separation', () => {
  it('agy-usage snapshots report the AGY % but never gate claude CLI dispatch by default', () => {
    const q = quotaFor(snapshot(9.36, 'agy-usage'))
    assert.equal(q.tier, 'full')
    assert.equal(q.source, 'agy-usage-non-cli')
    assert.equal(q.weeklyPct, 9.36)
    assert.equal(q.fiveHourPct, 100)
    assert.equal(q.updatedAt, '2026-12-06T23:00:00Z')
    assert.equal(
      dq.quotaAdmission({ jobKind: 'coding-worker', lane: 'standard', quota: q }).ok,
      true,
    )
  })

  it('KOVO_QUOTA_ENFORCE_AGY=1 enforces the 3-tier gate on agy-usage snapshots', () => {
    const q = quotaFor(snapshot(9.36, 'agy-usage'), { KOVO_QUOTA_ENFORCE_AGY: '1' })
    assert.equal(q.tier, 'r305_only')
    assert.equal(q.source, 'file')
    assert.equal(
      dq.quotaAdmission({ jobKind: 'coding-worker', lane: 'standard', quota: q }).ok,
      false,
    )
  })

  it('claude-cli or omitted sources stay fail-closed under the 3-tier gate', () => {
    for (const source of ['claude-cli', 'anthropic-cli', undefined]) {
      const q = quotaFor(snapshot(9.36, source))
      assert.equal(q.tier, 'r305_only', `source=${source}`)
      assert.equal(q.source, 'file', `source=${source}`)
    }
  })
})

describe('rootless Podman libpod cgroup accounting + fail-closed runtime probe', () => {
  const HEX = (c: string) => c.repeat(64)
  const GIB = 1024 ** 3
  const USER_SVC = '/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service'
  const LIBPOD = `${USER_SVC}/user.slice/libpod-${HEX('c')}.scope`
  const DOCKER = `/sys/fs/cgroup/system.slice/docker-${HEX('d')}.scope`
  const INFO = (rootless: boolean) =>
    JSON.stringify({ host: { cgroupVersion: 'v2', security: { rootless } } })

  /** Synthetic host root (cgroup v2 tree + /proc/sys + /etc/subuid); `over` replaces or (null) removes files. */
  const hostRoot = (over: Record<string, string | null> = {}) => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-pool-podman-'))
    roots.push(root)
    const files: Record<string, string | null> = {
      '/sys/fs/cgroup/cgroup.controllers': 'cpuset cpu io memory pids\n',
      [`${USER_SVC}/cgroup.subtree_control`]: 'cpu memory pids\n',
      [`${USER_SVC}/user.slice/libpod-conmon-${HEX('c')}.scope/memory.current`]: `${GIB}\n`,
      [`${LIBPOD}/memory.current`]: `${2 * GIB}\n`,
      [`${DOCKER}/memory.current`]: `${GIB}\n`,
      '/proc/sys/user/max_user_namespaces': '247312\n',
      '/proc/sys/kernel/unprivileged_userns_clone': '1\n',
      '/etc/subuid': 'kovo:100000:65536\nother:165536:65536\n',
      ...over,
    }
    for (const [path, body] of Object.entries(files)) {
      if (body === null) continue
      mkdirSync(join(root, dirname(path)), { recursive: true })
      writeFileSync(join(root, path), body)
    }
    return root
  }
  const podmanRunner =
    (info: string | null, ps = `${HEX('c').slice(0, 12)}\n`): PodmanRunner =>
    args =>
      args[0] === 'info'
        ? info === null
          ? { kind: 'unavailable', detail: 'cannot connect' }
          : { kind: 'output', stdout: info }
        : { kind: 'output', stdout: ps }
  const probe = (root: string, podman = podmanRunner(INFO(true))) =>
    dq.probeLocalDiskAndContainers({
      env: { HOME: '/h' },
      statfs: () => ({ bsize: 4096, bavail: 262144 * 100 }),
      readdir: (p: string) => readdirSync(join(root, p)),
      readFile: (p: string) => readFileSync(join(root, p), 'utf8'),
      podman,
      user: { uid: 1000, username: 'kovo' },
    })

  it('sums libpod-*.scope RSS beside docker-*.scope (conmon excluded) and passes rootless + delegated v2', () => {
    assert.deepEqual(probe(hostRoot()), {
      diskAvailGb: 100,
      activeContainers: 2,
      containerRssGb: 3,
      podmanRootless: true,
      cgroupV2Delegated: true,
      libpod_scopes_counted: 1,
      podmanContainers: 1,
      podmanRejected: [],
    })
  })

  it('fails closed when delegation, rootless, userns, subuid or podman info is missing', () => {
    const rejected = (s: { podmanRejected: string[] }) => s.podmanRejected.map(r => r.split(':')[0])
    const noCpu = probe(hostRoot({ [`${USER_SVC}/cgroup.subtree_control`]: 'memory pids\n' }))
    assert.equal(noCpu.cgroupV2Delegated, false)
    assert.equal(noCpu.podmanRootless, true)
    assert.deepEqual(rejected(noCpu), ['cgroup_v2_delegated'])
    assert.equal(noCpu.containerRssGb, 3, 'RSS stays counted when the runtime is rejected')
    const noDelegation = probe(hostRoot({ [`${USER_SVC}/cgroup.subtree_control`]: null }))
    assert.equal(noDelegation.cgroupV2Delegated, false)
    const v1 = probe(hostRoot({ '/sys/fs/cgroup/cgroup.controllers': null }))
    assert.deepEqual(rejected(v1), ['cgroup_v2_delegated'])
    const rootful = probe(hostRoot(), podmanRunner(INFO(false)))
    assert.equal(rootful.podmanRootless, false)
    assert.deepEqual(rejected(rootful), ['rootless'])
    const noInfo = probe(hostRoot(), podmanRunner(null))
    assert.equal(noInfo.podmanRootless, false, 'unreadable podman info is never rootless')
    assert.deepEqual(rejected(noInfo), ['podman_info'])
    assert.deepEqual(rejected(probe(hostRoot({ '/proc/sys/user/max_user_namespaces': '0\n' }))), [
      'userns',
    ])
    assert.deepEqual(
      rejected(probe(hostRoot({ '/proc/sys/kernel/unprivileged_userns_clone': '0\n' }))),
      ['userns'],
    )
    for (const subuid of [
      'kovo:100000:65536\nother:130000:65536\n',
      'other:100000:65536\n',
      'kovo:100000:abc\n',
      null,
    ])
      assert.deepEqual(
        rejected(probe(hostRoot({ '/etc/subuid': subuid }))),
        ['subuid_ranges'],
        String(subuid),
      )
  })

  it('reports no podman fields when the node has no podman binary, and splits libpod scopes as containers', () => {
    const root = hostRoot()
    assert.deepEqual(
      probe(root, () => ({ kind: 'absent' })),
      {
        diskAvailGb: 100,
        activeContainers: 2,
        containerRssGb: 3,
      },
    )
    const activity = dq.probeLocalContainerActivity({
      readdir: (p: string) => readdirSync(join(root, p)),
      readFile: (p: string) => readFileSync(join(root, p), 'utf8'),
      dockerPs: () => `${HEX('c')} warm-juiceapp\n`,
    })
    assert.deepEqual(activity, { standingWarmContainers: 1, activeEphemeralContainers: 1 })
  })

  it('remote sh probe counts libpod scopes with the same awk (parity)', () => {
    const root = hostRoot()
    assert.ok(dq.REMOTE_DISK_PROBE_SH[1].includes('/user@*.service/user.slice/libpod-*.scope'))
    const r = spawnSync(
      'awk',
      ['-v', 'up=1000', '-v', `pr=${join(root, 'proc')}`, '-v', 'wi=', dq.REMOTE_CONTAINER_AWK],
      {
        input: [LIBPOD, `${USER_SVC}/user.slice/libpod-conmon-${HEX('c')}.scope`, DOCKER]
          .map(p => join(root, p))
          .join('\n'),
        encoding: 'utf8',
      },
    )
    assert.equal(r.stdout.trim(), `2 ${3 * 1024 * 1024} 0`, 'count rssKb standing')
  })

  it('real pool-scheduler status --json surfaces the podman probe from a PATH shim', () => {
    const scratch = mkdtempSync(join(tmpdir(), 'kovo-pool-podman-cli-'))
    roots.push(scratch)
    const shim = join(scratch, 'bin')
    mkdirSync(shim)
    writeFileSync(
      join(shim, 'podman'),
      `#!/bin/sh
case "$1" in
  info)
    if [ "$PODMAN_SHIM_FAULT" = true ]; then
      echo '${INFO(true)}'
      kill -TERM "$$"
    fi
    echo '${INFO(false)}'
    ;;
  ps)
    printf 'aaa\\nbbb\\n'
    if [ "$PODMAN_SHIM_FAULT" = true ]; then
      echo 'cannot connect' >&2
      exit 125
    fi
    ;;
  *) exit 2 ;;
esac
`,
    )
    chmodSync(join(shim, 'podman'), 0o755)
    const env = Object.fromEntries(
      Object.entries(process.env).filter(([key]) => !/^_?KOVO_|^NODE_TEST_CONTEXT$/.test(key)),
    )
    Object.assign(env, {
      PATH: `${shim}:${process.env.PATH ?? ''}`,
      KOVO_STATE_DIR: scratch,
      KOVO_COMPUTE_POOL: 'local',
      KOVO_POOL_LEASES_PATH: join(scratch, 'pool-leases.json'),
    })
    const localStatus = (fault: boolean) => {
      const r = spawnSync(
        process.execPath,
        [join(REPO_ROOT, 'scripts', 'pool-scheduler.mjs'), 'status', '--json'],
        { env: { ...env, PODMAN_SHIM_FAULT: String(fault) }, encoding: 'utf8', timeout: 8_000 },
      )
      assert.equal(r.status, 0, r.stderr)
      return JSON.parse(r.stdout.trim().split('\n').pop() ?? '{}').nodes[0]
    }
    const node = localStatus(false)
    assert.equal(node.podmanRootless, false)
    assert.equal(node.podmanContainers, 2)
    assert.ok(
      node.podmanRejected.some((f: string) => f.startsWith('rootless: ')),
      node.podmanRejected,
    )
    assert.equal(typeof node.cgroupV2Delegated, 'boolean')
    assert.ok(Number.isInteger(node.libpod_scopes_counted) || node.libpod_scopes_counted === null)

    const faulted = localStatus(true)
    assert.equal(faulted.podmanRootless, false)
    assert.equal(faulted.podmanContainers, null)
    assert.ok(faulted.podmanRejected.includes('podman_info: podman info: killed by SIGTERM'))
    assert.ok(
      faulted.podmanRejected.includes(
        'podman_ps: podman ps: exited 125 without a verdict: cannot connect',
      ),
    )
  })
})
