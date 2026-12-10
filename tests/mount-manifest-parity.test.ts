/**
 * Rung-1 (<5 s, no Docker) parity for the ONE worker mount contract (`mount-manifest.ts`): the `MOUNTS` table, the
 * single `toMountArg` producer (plain bind / DooD host_bind / DooD volume-subpath, fail-closed outside the scratch
 * root), `normalizePermissions` (explicit modes under `umask 077`, throws on a failed chgrp), the umask-proof `/repos`
 * stager, DooD-safe lab sentinel binds, the daemon profile classifiers, and the real `docker-mount-contract-probe.mts`
 * CLI spawned against a PATH-shim `docker`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  buildLabFsSentinelMountArgs,
  mintLabFsSentinel,
  removeLabFsSentinel,
} from '../src/server/runtime/lab/oss-onboarder.ts'
import {
  classifyMountProbe,
  parseDaemonInfoProfile,
} from '../src/server/runtime/sandbox/daemon-profile.ts'
import {
  allocateMountDir,
  MOUNTS,
  normalizePermissions,
  toMountArg,
} from '../src/server/runtime/sandbox/mount-manifest.ts'
import { stageFilteredRepoMount } from '../src/server/runtime/sandbox/repo-mount-stage.ts'
import { resolveDoodMountArg } from '../src/server/runtime/sandbox/worker-backend.ts'
import {
  WORKER_SCRATCH_MOUNT_TARGET,
  WORKER_SHARED_MOUNT_TARGET,
} from '../src/server/runtime/sandbox/worker-backend-mounts.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PROBE = join(ROOT, 'scripts', 'lib', 'docker-mount-contract-probe.mts')
const uid = process.getuid?.() ?? -1
const sharedGroupHost = uid !== 0 && uid !== 10001

function tmp(prefix: string): string {
  return realpathSync(mkdtempSync(join(tmpdir(), prefix)))
}

function withUmask<T>(mask: number, fn: () => T): T {
  const prev = process.umask(mask)
  try {
    return fn()
  } finally {
    process.umask(prev)
  }
}

describe('MOUNTS table', () => {
  test('targets are unique, absolute, normalized, and back the exported mount constants', () => {
    const targets = Object.values(MOUNTS).map(m => m.target)
    assert.equal(new Set(targets).size, targets.length)
    for (const t of targets) assert.match(t, /^\/[a-z0-9/-]+$/)
    assert.equal(WORKER_SCRATCH_MOUNT_TARGET, MOUNTS.scratch.target)
    assert.equal(WORKER_SHARED_MOUNT_TARGET, MOUNTS.shared.target)
    assert.equal(MOUNTS.ipc.readonly, false)
    assert.equal(MOUNTS.scratch.readonly, false)
    for (const ro of [MOUNTS.repos, MOUNTS.rpc, MOUNTS.verifyRoot, MOUNTS.ptc, MOUNTS.shared]) {
      assert.equal(ro.readonly, true)
    }
  })
})

describe('toMountArg (single producer)', () => {
  test('plain bind: realpath source + manifest access; facade resolveDoodMountArg is the same string', () => {
    const dir = tmp('kovo-mm-bind-')
    try {
      assert.deepEqual(toMountArg(MOUNTS.repos, dir, {}), [
        '--mount',
        `type=bind,source=${dir},target=/repos,readonly`,
      ])
      assert.deepEqual(toMountArg(MOUNTS.ipc, dir, {}), [
        '--mount',
        `type=bind,source=${dir},target=/kovo-ipc`,
      ])
      assert.equal(
        resolveDoodMountArg(dir, '/kovo-rpc', { readonly: true, env: {} }),
        toMountArg(MOUNTS.rpc, dir, {})[1],
      )
      assert.throws(
        () => toMountArg({ target: '/a/../b', readonly: true }, dir, {}),
        /mount target/,
      )
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test('DooD: host_bind and volume-subpath translation; paths outside the scratch root fail closed', () => {
    const scratch = tmp('kovo-mm-dood-')
    const outside = tmp('kovo-mm-outside-')
    try {
      const sub = join(scratch, 'sess-1', 'ipc')
      mkdirSync(sub, { recursive: true })
      const volumeEnv = {
        KOVO_WORKER_SCRATCH_VOLUME: 'kovo_scratch',
        KOVO_CONTAINER_SCRATCH_DIR: scratch,
      }
      assert.deepEqual(toMountArg(MOUNTS.ipc, sub, volumeEnv), [
        '--mount',
        'type=volume,source=kovo_scratch,target=/kovo-ipc,volume-subpath=sess-1/ipc',
      ])
      const bindEnv = {
        KOVO_HOST_SCRATCH_DIR: '/srv/kovo-scratch',
        KOVO_CONTAINER_SCRATCH_DIR: scratch,
      }
      assert.deepEqual(toMountArg(MOUNTS.shared, sub, bindEnv), [
        '--mount',
        'type=bind,source=/srv/kovo-scratch/sess-1/ipc,target=/kovo-shared,readonly',
      ])
      assert.throws(
        () => toMountArg(MOUNTS.repos, outside, volumeEnv),
        /KOVO_CONTAINER_SCRATCH_DIR/,
      )
    } finally {
      rmSync(scratch, { recursive: true, force: true })
      rmSync(outside, { recursive: true, force: true })
    }
  })
})

describe('allocateMountDir + normalizePermissions', () => {
  test('DooD dirs are per-session subdirs of the scratch root', () => {
    const scratch = tmp('kovo-mm-alloc-')
    try {
      const env = {
        KOVO_WORKER_SCRATCH_VOLUME: 'kovo_scratch',
        KOVO_CONTAINER_SCRATCH_DIR: scratch,
      }
      const dir = allocateMountDir(env, { sessionId: 'sess-a', subdir: 'ptc', prefix: 'kovo-ptc-' })
      assert.equal(dir, join(scratch, 'sess-a', 'ptc'))
      const plain = allocateMountDir(
        {},
        { sessionId: 'unused', subdir: 'ptc', prefix: 'kovo-mm-ptc-' },
      )
      try {
        assert.equal(plain, realpathSync(plain))
        assert.ok(plain.includes('kovo-mm-ptc-'))
      } finally {
        rmSync(plain, { recursive: true, force: true })
      }
    } finally {
      rmSync(scratch, { recursive: true, force: true })
    }
  })

  test('explicit modes under umask 077 (shared-group host)', { skip: !sharedGroupHost }, () => {
    const dir = tmp('kovo-mm-perm-')
    try {
      withUmask(0o077, () => {
        const gid = process.getgid?.() ?? null
        const rw = join(dir, 'rw')
        const ro = join(dir, 'ro')
        const file = join(dir, 'f')
        mkdirSync(rw)
        mkdirSync(ro)
        writeFileSync(file, 'x')
        normalizePermissions(rw, 'rw-dir', gid)
        normalizePermissions(ro, 'ro-dir', gid)
        normalizePermissions(file, 'file', gid)
        assert.equal(statSync(rw).mode & 0o777, 0o770)
        assert.equal(statSync(ro).mode & 0o777, 0o750)
        assert.equal(statSync(file).mode & 0o777, 0o640)
      })
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test(
    'fails closed when the host cannot re-group to the shared GID',
    { skip: !sharedGroupHost },
    () => {
      const groups = process.getgroups?.() ?? []
      const foreign = [65534, 4242, 31337].find(g => !groups.includes(g))
      if (foreign === undefined) return
      const dir = tmp('kovo-mm-deny-')
      try {
        assert.throws(
          () => normalizePermissions(dir, 'rw-dir', foreign),
          /EPERM|operation not permitted/i,
        )
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )
})

describe('repo-mount-stage under umask 077', () => {
  test(
    'staged dirs/files carry explicit container-readable modes',
    { skip: uid === 10001 },
    async () => {
      const src = tmp('kovo-mm-src-')
      const parent = tmp('kovo-mm-stage-')
      const prev = process.umask(0o077)
      try {
        mkdirSync(join(src, 'lib'))
        writeFileSync(join(src, 'lib', 'a.ts'), 'export const a = 1\n')
        writeFileSync(join(src, 'empty.txt'), '')
        const stage = await stageFilteredRepoMount(src, join(parent, 'repos'), { env: {} })
        assert.equal(statSync(stage.mountDir).mode & 0o777, 0o755)
        assert.equal(statSync(join(stage.mountDir, 'lib')).mode & 0o777, 0o755)
        assert.equal(statSync(join(stage.mountDir, 'lib', 'a.ts')).mode & 0o777, 0o644)
        assert.equal(statSync(join(stage.mountDir, 'empty.txt')).mode & 0o777, 0o644)
      } finally {
        process.umask(prev)
        rmSync(src, { recursive: true, force: true })
        rmSync(parent, { recursive: true, force: true })
      }
    },
  )
})

describe('lab FS sentinel binds', () => {
  test('DooD: minted under the scratch root and mounted as volume subpaths', () => {
    const scratch = tmp('kovo-mm-lab-')
    const keys = [
      'KOVO_WORKER_SCRATCH_VOLUME',
      'KOVO_CONTAINER_SCRATCH_DIR',
      'KOVO_HOST_SCRATCH_DIR',
    ] as const
    const saved = keys.map(k => process.env[k])
    process.env.KOVO_WORKER_SCRATCH_VOLUME = 'kovo_scratch'
    process.env.KOVO_CONTAINER_SCRATCH_DIR = scratch
    delete process.env.KOVO_HOST_SCRATCH_DIR
    const spec = mintLabFsSentinel({ baseDir: tmpdir() })
    try {
      assert.ok(spec.hostDir.startsWith(`${scratch}/kovo-lab-sentinel-`))
      const args = buildLabFsSentinelMountArgs(spec)
      assert.equal(args.filter(a => a === '--mount').length, 2)
      assert.ok(
        args.every(a => a === '--mount' || a.startsWith('type=volume,source=kovo_scratch,')),
      )
      assert.ok(args.some(a => a.includes(`target=${spec.readPath},`) && a.endsWith(',readonly')))
    } finally {
      removeLabFsSentinel(spec)
      keys.forEach((k, i) => {
        if (saved[i] === undefined) delete process.env[k]
        else process.env[k] = saved[i]
      })
      rmSync(scratch, { recursive: true, force: true })
    }
  })
})

describe('daemon profile classifiers', () => {
  test('docker info -> server major + idmap attestation', () => {
    assert.equal(parseDaemonInfoProfile(null), null)
    assert.deepEqual(
      parseDaemonInfoProfile({
        ServerVersion: '25.0.3',
        SecurityOptions: ['name=seccomp,profile=builtin', 'name=userns'],
      }),
      { serverMajor: 25, idmapped: true },
    )
    assert.deepEqual(
      parseDaemonInfoProfile({ ServerVersion: '27.1.0', SecurityOptions: ['name=rootless'] }),
      {
        serverMajor: 27,
        idmapped: true,
      },
    )
    assert.deepEqual(parseDaemonInfoProfile({ SecurityOptions: 'bogus' }), {
      serverMajor: null,
      idmapped: false,
    })
  })

  test('nonce observation -> code', () => {
    const expected = { readNonce: 'r1', writeNonce: 'w1', idmapped: false }
    const ok = {
      read: { ok: true, content: 'r1' },
      write: { ok: true },
      written: { content: 'w1', uid: 10001 },
    } as const
    assert.equal(classifyMountProbe(ok, expected), null)
    assert.equal(
      classifyMountProbe({ ...ok, read: { ok: false, code: 'ENOENT' } }, expected),
      'MOUNT_FS_FOREIGN',
    )
    assert.equal(
      classifyMountProbe({ ...ok, read: { ok: true, content: 'other' } }, expected),
      'MOUNT_FS_FOREIGN',
    )
    assert.equal(classifyMountProbe({ ...ok, written: null }, expected), 'MOUNT_FS_FOREIGN')
    assert.equal(
      classifyMountProbe({ ...ok, write: { ok: false, code: 'EACCES' } }, expected),
      'MOUNT_EACCES',
    )
    assert.equal(
      classifyMountProbe(
        { ...ok, read: { ok: false, code: 'EACCES' } },
        { ...expected, idmapped: true },
      ),
      'MOUNT_IDMAP_REMAPPED',
    )
    assert.equal(
      classifyMountProbe({ ...ok, written: { content: 'w1', uid: 110001 } }, expected),
      'MOUNT_IDMAP_REMAPPED',
    )
  })
})

describe('docker-mount-contract-probe.mts (real process, PATH-shim docker)', () => {
  const SHIM = `#!/usr/bin/env node
const fs = require('node:fs')
const args = process.argv.slice(2)
const mode = process.env.SHIM_MODE
if (args[0] === 'inspect') {
  const ipc = { Type: 'volume', Name: 'kovo_scratch', Destination: '/kovo-ipc', RW: true }
  const repos = { Type: 'volume', Name: 'kovo_scratch', Destination: '/repos', RW: mode === 'rw-repos' }
  const sock = { Type: 'bind', Source: '/var/run/docker.sock', Destination: '/var/run/docker.sock', RW: false }
  const mounts = mode === 'sock' ? [ipc, sock] : [ipc, repos]
  process.stdout.write(JSON.stringify([{ Mounts: mounts }]))
} else if (args[0] === 'info') {
  process.stdout.write(JSON.stringify({ ServerVersion: '27.0.1', SecurityOptions: [] }))
} else if (args[0] === 'run') {
  const mount = args[args.indexOf('--mount') + 1]
  const source = /source=([^,]+)/.exec(mount)[1]
  if (mode === 'foreign') console.log('RE:ENOENT')
  else console.log('R:' + fs.readFileSync(source + '/nonce', 'utf8'))
  if (mode !== 'foreign') fs.writeFileSync(source + '/echo', args[args.length - 1])
  console.log(mode === 'foreign' ? 'WE:ENOENT' : 'W:ok')
} else process.exit(1)
`
  function runProbe(mode: string, probeArgs: string[]) {
    const shimDir = tmp('kovo-mm-shim-')
    try {
      writeFileSync(join(shimDir, 'docker'), SHIM)
      chmodSync(join(shimDir, 'docker'), 0o755)
      const env: NodeJS.ProcessEnv = {
        ...process.env,
        PATH: `${shimDir}:${process.env.PATH ?? ''}`,
        SHIM_MODE: mode,
      }
      for (const k of ['DOCKER_HOST', 'KOVO_WORKER_SCRATCH_VOLUME', 'KOVO_HOST_SCRATCH_DIR'])
        delete env[k]
      return spawnSync(process.execPath, [PROBE, ...probeArgs], {
        env,
        encoding: 'utf8',
        timeout: 4_000,
      })
    } finally {
      rmSync(shimDir, { recursive: true, force: true })
    }
  }

  test('--inspect accepts the manifest contract and rejects drift', () => {
    const args = ['--inspect', 'kovo-w', '--scratch-volume', 'kovo_scratch']
    const ok = runProbe('ok', args)
    assert.equal(ok.status, 0, ok.stderr)
    assert.equal(ok.stdout.trim(), 'MOUNT_CONTRACT_OK mounts=2')
    const rw = runProbe('rw-repos', args)
    assert.equal(rw.status, 1)
    assert.match(rw.stdout, /^MOUNT_CONTRACT_FAIL \/repos must be read-only$/m)
    const sock = runProbe('sock', args)
    assert.equal(sock.status, 1)
    assert.match(sock.stdout, /worker can see docker\.sock/)
  })

  test('--daemon-profile classifies the nonce read/write probe', () => {
    const foreign = runProbe('foreign', ['--daemon-profile', '--image', 'kovo-worker:test'])
    assert.equal(foreign.status, 1, foreign.stderr)
    assert.equal(
      foreign.stdout.trim(),
      'DAEMON_MOUNT_PROFILE status=mismatch code=MOUNT_FS_FOREIGN',
    )
    // The shim writes as the host uid: anything but 10001 is exactly what a remapped daemon looks like.
    const local = runProbe('ok', ['--daemon-profile', '--image', 'kovo-worker:test'])
    if (uid === 10001) assert.equal(local.stdout.trim(), 'DAEMON_MOUNT_PROFILE status=ok')
    else
      assert.equal(
        local.stdout.trim(),
        'DAEMON_MOUNT_PROFILE status=mismatch code=MOUNT_IDMAP_REMAPPED',
      )
  })
})
