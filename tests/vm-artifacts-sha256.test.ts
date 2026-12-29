/**
 * VM artifact SHA-256 custody (Rung 1, no network): the real installer unpacks small fake apks from an in-memory CDN
 * into a temp `~/.kovo`, and every place that reuses bytes already on disk must re-hash all of them:
 *   1. the installed guest image, 2. the unpacked QEMU, 3. a cached download, 4. a file altered between its download
 *   check and its use. Tampered bytes keep their size, so a size-only shortcut fails every case.
 * Also pins the CLI `manifestDigest`, the musl socat launcher, and `pool-join.sh --check` / `--unpack-snapshot-host`
 * plus the preflight's snapshot-host row as real processes.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import * as fsPromises from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { gzipSync } from 'node:zlib'

interface Pin {
  name: string
  version: string
  repo: string
  size: number
  sha256: string
}
interface Manifest {
  arch: 'x86_64' | 'aarch64'
  qemuVersion: string
  apks: readonly Pin[]
  executables: readonly { path: string; sha256: string }[]
  image: { file: string; size: number; sha256: string; sha512: string }
}
interface SnapshotManifest extends Manifest {
  launchers: readonly { name: string; binary: string }[]
}
interface Launcher {
  argv: string[]
  env: Record<string, string>
}
interface Ready {
  kind: 'ready'
  qemu: Launcher
  baseImage: string
}
interface Failed {
  kind: 'failed'
  reason: string
}
interface Ctx {
  fetch: (url: string) => Promise<Response>
  fs: typeof fsPromises
  log: (line: string) => void
}
interface Opts {
  kovoHome: string
  onProgress: () => void
}
type Readiness =
  | { kind: 'kvm_snapshot' }
  | { kind: 'cold_docker_only'; reason: string; gaps: { reason: string; detail: string }[] }
interface VmArtifactsModule {
  VM_MANIFESTS: Record<'x86_64' | 'aarch64', Manifest>
  SNAPSHOT_HOST_MANIFESTS: Record<'x86_64' | 'aarch64', SnapshotManifest>
  ensureVmArtifactsFor(ctx: Ctx, opts: Opts, manifest: Manifest): Promise<Ready | Failed>
  ensureSnapshotHostFor(
    ctx: Ctx,
    opts: Opts,
    manifest: SnapshotManifest,
  ): Promise<(Ready & { launchers: Record<string, string> }) | Failed>
  checkSnapshotHostFor(
    ctx: { fs: typeof fsPromises },
    opts: { kovoHome: string; kvmPath: string },
    manifest: SnapshotManifest,
  ): Promise<Readiness>
}
const vm = (await import(
  '../packages/cli/src/runtime/vm-artifacts.mjs' as string
)) as VmArtifactsModule

const REPO_ROOT = resolve(import.meta.dirname, '..')
const POOL_JOIN = join(REPO_ROOT, 'scripts/pool-join.sh')
const PREFLIGHT = join(REPO_ROOT, 'scripts/preflight-node-capabilities.ts')

const hash = (algorithm: 'sha256' | 'sha512', data: string | Buffer): string =>
  createHash(algorithm).update(data).digest('hex')

/** One gzip ustar segment holding `files` (the shape of an apk data segment). */
function fakeApk(files: Record<string, string>): Buffer {
  const blocks: Buffer[] = []
  for (const [path, text] of Object.entries(files)) {
    const body = Buffer.from(text)
    const header = Buffer.alloc(512)
    header.write(path, 0)
    header.write('0000755\0', 100)
    header.write(`${body.length.toString(8).padStart(11, '0')}\0`, 124)
    header.write('0', 156)
    blocks.push(header, body, Buffer.alloc((512 - (body.length % 512)) % 512))
  }
  return gzipSync(Buffer.concat(blocks))
}

const QEMU = 'usr/bin/qemu-system-x86_64'
/** The fake loader is a shell script, so the generated launcher can really be executed. */
const FILES = {
  qemu: { [QEMU]: 'fake qemu binary' },
  socat: {
    'lib/ld-musl-x86_64.so.1': '#!/bin/sh\nprintf "%s\\n" "$@"\n',
    'usr/bin/socat1': 'fake socat',
  },
}
const IMAGE = Buffer.from('fake guest image bytes')

function flipByte(path: string): void {
  const bytes = readFileSync(path)
  bytes[bytes.length - 1]! ^= 1
  const { mode } = statSync(path)
  writeFileSync(path, bytes)
  chmodSync(path, mode)
}

/** A temp `~/.kovo` with a fake CDN; `served` lists the files downloaded, `tamper` rewrites a file after a rename. */
function host(t: TestContext, arch: Manifest['arch'] = 'x86_64') {
  const dir = mkdtempSync(join(tmpdir(), "kovo-vm-artifacts-it's-"))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const cdn = new Map<string, Buffer>([['guest.qcow2', IMAGE]])
  /** {@link FILES} as `arch` names them. */
  const tree = Object.entries(FILES).map(([name, files]) => {
    const named = Object.entries(files).map(([p, text]) => [p.replace('x86_64', arch), text])
    return [name, Object.fromEntries(named) as Record<string, string>] as const
  })
  const apks = tree.map(([name, files]) => {
    const bytes = fakeApk(files)
    cdn.set(`${name}-1.apk`, bytes)
    return { name, version: '1', repo: 'main', size: bytes.length, sha256: hash('sha256', bytes) }
  })
  const executables = tree.flatMap(([, files]) =>
    Object.entries(files).map(([path, text]) => ({ path, sha256: hash('sha256', text) })),
  )
  const manifest: SnapshotManifest = {
    arch,
    qemuVersion: 'test',
    apks,
    executables,
    image: {
      file: 'guest.qcow2',
      size: IMAGE.length,
      sha256: hash('sha256', IMAGE),
      sha512: hash('sha512', IMAGE),
    },
    launchers: vm.SNAPSHOT_HOST_MANIFESTS[arch].launchers,
  }
  const served: string[] = []
  const urls: string[] = []
  const tamper = { renamedTo: '' }
  const ctx: Ctx = {
    fetch: url => {
      const file = url.split('/').at(-1)!
      served.push(file)
      urls.push(url)
      return Promise.resolve(new Response(new Uint8Array(cdn.get(file)!)))
    },
    fs: {
      ...fsPromises,
      rename: async (from, to) => {
        await fsPromises.rename(from, to)
        if (to === tamper.renamedTo) flipByte(String(to))
      },
    },
    log: () => {},
  }
  const kovoHome = join(dir, '.kovo')
  const opts = { kovoHome, onProgress: () => {} }
  const kvmPath = join(dir, 'kvm')
  writeFileSync(kvmPath, '')
  return {
    kovoHome,
    kvmPath,
    manifest,
    served,
    urls,
    tamper,
    cache: join(kovoHome, 'cache', 'vm'),
    image: join(kovoHome, 'vm', 'images', 'guest.qcow2'),
    qemuRoot: join(kovoHome, 'vm', 'qemu', 'test'),
    snapshotRoot: join(kovoHome, 'vm', 'snapshot-host', 'test'),
    ensure: () => vm.ensureVmArtifactsFor(ctx, opts, manifest),
    ensureSnapshot: () => vm.ensureSnapshotHostFor(ctx, opts, manifest),
    check: (kvm = kvmPath) =>
      vm.checkSnapshotHostFor({ fs: fsPromises }, { kovoHome, kvmPath: kvm }, manifest),
  }
}

describe('tampered cached bytes are rejected wherever they would be reused', () => {
  test('an intact install is reused without any download', async t => {
    const h = host(t)
    assert.equal((await h.ensure()).kind, 'ready')
    assert.deepEqual(h.served, ['qemu-1.apk', 'socat-1.apk', 'guest.qcow2'])
    h.served.length = 0
    assert.equal((await h.ensure()).kind, 'ready')
    assert.deepEqual(h.served, [])
  })

  test('site 1: a same-size tampered guest image is replaced', async t => {
    const h = host(t)
    await h.ensure()
    h.served.length = 0
    flipByte(h.image)
    assert.equal((await h.ensure()).kind, 'ready')
    assert.deepEqual(h.served, ['guest.qcow2'])
    assert.deepEqual(readFileSync(h.image), IMAGE)
  })

  test('site 2: a tampered unpacked QEMU binary is unpacked again despite its matching stamp', async t => {
    const h = host(t)
    await h.ensure()
    h.served.length = 0
    flipByte(join(h.qemuRoot, QEMU))
    const r = await h.ensure()
    assert.equal(r.kind, 'ready')
    assert.deepEqual(h.served, ['qemu-1.apk', 'socat-1.apk'])
    assert.equal(readFileSync(join(h.qemuRoot, QEMU), 'utf8'), FILES.qemu[QEMU])
  })

  test('site 2: a freshly unpacked QEMU binary that misses its own pin is never reported ready', async t => {
    const h = host(t)
    h.manifest.executables = [{ path: QEMU, sha256: '0'.repeat(64) }]
    const r = await h.ensure()
    assert.equal(r.kind, 'failed')
    assert.match((r as Failed).reason, /executable_sha256_mismatch .*qemu-system-x86_64/)
  })

  test('site 3: tampered cached downloads (apk and image) are fetched again, intact ones are not', async t => {
    const h = host(t)
    mkdirSync(h.cache, { recursive: true })
    writeFileSync(join(h.cache, 'socat-1.apk'), fakeApk(FILES.socat))
    writeFileSync(join(h.cache, 'qemu-1.apk'), fakeApk(FILES.qemu))
    writeFileSync(join(h.cache, 'guest.qcow2'), IMAGE)
    flipByte(join(h.cache, 'qemu-1.apk'))
    flipByte(join(h.cache, 'guest.qcow2'))
    assert.equal((await h.ensure()).kind, 'ready')
    assert.deepEqual(h.served, ['qemu-1.apk', 'guest.qcow2'])
    assert.deepEqual(readFileSync(h.image), IMAGE)
  })

  test('site 4: bytes altered between the download check and their use fail and are deleted', async t => {
    for (const pick of ['qemu-1.apk', 'guest.qcow2'] as const) {
      const h = host(t)
      const path = pick === 'guest.qcow2' ? h.image : join(h.cache, pick)
      h.tamper.renamedTo = path
      const r = await h.ensure()
      assert.equal(r.kind, 'failed', pick)
      assert.match((r as Failed).reason, /no longer matches its pinned SHA-256; Kovo deleted it/)
      assert.ok(!existsSync(path), `${pick} deleted`)
      if (pick === 'qemu-1.apk') assert.ok(!existsSync(h.qemuRoot), 'nothing was unpacked')
    }
  })
})

describe('snapshot-host manifest', () => {
  test('the CLI manifestDigest is unchanged, so installed CLIs keep their unpacked QEMU', async t => {
    const digest = (m: Manifest) => hash('sha256', JSON.stringify({ arch: m.arch, apks: m.apks }))
    assert.deepEqual(
      [digest(vm.VM_MANIFESTS.x86_64), digest(vm.VM_MANIFESTS.aarch64)],
      [
        '8d1713446ef343871e0022a623f237510f092b8a2c83132fd95987eb9c27ba9e',
        '7c3e7f5b26c9235f71135371db3139afc4faa7e75a27dee92e9e05e4e1e72042',
      ],
    )
    assert.deepEqual(
      [digest(vm.SNAPSHOT_HOST_MANIFESTS.x86_64), digest(vm.SNAPSHOT_HOST_MANIFESTS.aarch64)],
      [
        '2bf8f480a5a134e162c9258acfeb8af00c6354aa16d57481d28e847e1791dd13',
        'f88abe9e338b9c5f2065f8f331e83c13caecc9ff5da3a5a96219b14d47dc3229',
      ],
    )
    // The formula above is the one the installer stamps.
    const h = host(t)
    await h.ensure()
    const stamp = JSON.parse(readFileSync(join(h.qemuRoot, '.kovo-vm-artifacts.json'), 'utf8'))
    assert.deepEqual(stamp, { manifestDigest: digest(h.manifest) })
  })

  test('it pins QEMU 11.1.4, every executed binary, and socat with its shared-library closure', () => {
    for (const arch of ['x86_64', 'aarch64'] as const) {
      const m = vm.SNAPSHOT_HOST_MANIFESTS[arch]
      const names = m.apks.map(p => p.name)
      assert.equal(new Set(names).size, names.length, 'one pin per package')
      for (const name of ['socat', 'libcrypto3', 'libssl3', 'readline', 'libncursesw', 'musl'])
        assert.ok(names.includes(name), name)
      assert.equal(m.apks.find(p => p.name === `qemu-system-${arch}`)?.version, '11.1.4-r0')
      assert.deepEqual(
        m.executables.map(e => e.path),
        [
          `usr/bin/qemu-system-${arch}`,
          'usr/bin/qemu-img',
          `lib/ld-musl-${arch}.so.1`,
          'usr/bin/socat1',
        ],
      )
      assert.deepEqual(m.launchers, [{ name: 'socat', binary: 'usr/bin/socat1' }])
      assert.ok(!vm.VM_MANIFESTS[arch].apks.some(p => p.name === 'socat'))
    }
  })

  test('socat runs through a 0700 ld-musl launcher that passes its arguments through', async t => {
    const h = host(t)
    const r = await h.ensureSnapshot()
    assert.equal(r.kind, 'ready')
    const socat = (r as { launchers: Record<string, string> }).launchers.socat!
    assert.equal(statSync(socat).mode & 0o777, 0o700)
    const out = spawnSync(socat, ['-', 'EXEC:a b'], { encoding: 'utf8' })
    assert.equal(out.status, 0, out.stderr)
    assert.deepEqual(out.stdout.trimEnd().split('\n'), [
      '--library-path',
      `${h.snapshotRoot}/lib:${h.snapshotRoot}/usr/lib`,
      `${h.snapshotRoot}/usr/bin/socat1`,
      '-',
      'EXEC:a b',
    ])
    assert.ok(!existsSync(h.qemuRoot), 'the CLI root is untouched')
  })

  test('an aarch64 host gets, runs and checks the aarch64 bundle', async t => {
    const h = host(t, 'aarch64')
    const r = await h.ensureSnapshot()
    assert.ok(r.kind === 'ready')
    for (const url of h.urls.filter(u => u.endsWith('.apk'))) assert.match(url, /\/main\/aarch64\//)
    const loader = join(h.snapshotRoot, 'lib/ld-musl-aarch64.so.1')
    assert.equal(r.qemu.argv[0], loader)
    assert.equal(r.qemu.argv.at(-1), join(h.snapshotRoot, 'usr/bin/qemu-system-aarch64'))
    assert.ok(
      readFileSync(r.launchers.socat!, 'utf8').includes(`exec '${loader.replace("'", "'\\''")}'`),
    )
    assert.equal((await h.check()).kind, 'kvm_snapshot')
    flipByte(loader)
    const tampered = await h.check()
    assert.ok(tampered.kind === 'cold_docker_only')
    assert.deepEqual(
      tampered.gaps.map(({ reason, detail }) => [reason, detail]),
      [['executable_sha256_mismatch', loader]],
    )
  })

  test('the check is kvm_snapshot only when every artifact matches; each gap has its own reason', async t => {
    const h = host(t)
    const reasons = async (kvm?: string) => {
      const r = await h.check(kvm)
      return r.kind === 'kvm_snapshot' ? [] : r.gaps.map(g => g.reason)
    }
    assert.deepEqual(await reasons(), ['bundle_missing', 'guest_image_missing'])
    assert.ok(!existsSync(h.kovoHome), 'the check writes nothing')
    await h.ensureSnapshot()
    assert.deepEqual(await reasons(), [])
    assert.deepEqual(await reasons(join(dirname(h.kvmPath), 'absent')), ['kvm_absent'])
    if (process.getuid?.() !== 0) {
      chmodSync(h.kvmPath, 0o400)
      assert.deepEqual(await reasons(), ['kvm_denied'])
      chmodSync(h.kvmPath, 0o600)
    }
    chmodSync(join(h.snapshotRoot, 'bin', 'socat'), 0o755)
    flipByte(join(h.snapshotRoot, QEMU))
    rmSync(join(h.snapshotRoot, 'usr/bin/socat1'))
    flipByte(h.image)
    assert.deepEqual(await reasons(), [
      'executable_sha256_mismatch',
      'executable_missing',
      'launcher_invalid',
      'guest_image_sha256_mismatch',
    ])
    assert.equal((await h.ensureSnapshot()).kind, 'ready')
    assert.deepEqual(await reasons(), [], 'a re-unpack repairs all of them')
  })
})

describe('real processes against an empty node home', () => {
  function run(t: TestContext, cmd: string, args: string[], env: Record<string, string> = {}) {
    const home = mkdtempSync(join(tmpdir(), 'kovo-snapshot-node-'))
    t.after(() => rmSync(home, { recursive: true, force: true }))
    const r = spawnSync(cmd, args, {
      env: { ...process.env, HOME: home, ...env },
      encoding: 'utf8',
      timeout: 20_000,
    })
    return { ...r, home }
  }

  test('pool-join.sh --check reports cold_docker_only, exits 1 and writes nothing', t => {
    const r = run(t, 'bash', [POOL_JOIN, '--check'])
    assert.equal(r.status, 1, r.stderr)
    assert.match(r.stdout, /^pool-join: SNAPSHOT_HOST status=cold_docker_only reason=\w+$/m)
    assert.match(r.stdout, /^pool-join: {3}GAP bundle_missing \S+\/vm\/snapshot-host\//m)
    assert.match(r.stdout, /^pool-join: {3}GAP guest_image_missing /m)
    assert.match(r.stdout, /^pool-join: {3}GAP guest_image_not_provisioned /m)
    assert.deepEqual(readdirSync(r.home), [])
  })

  test('pool-join.sh --unpack-snapshot-host refuses a tampered download and unpacks nothing', t => {
    // The CDN is the outer edge: it serves bytes of the pinned size with the wrong content.
    const sizes = Object.values(vm.SNAPSHOT_HOST_MANIFESTS).flatMap(m =>
      m.apks.map(p => [`/${m.arch}/${p.name}-${p.version}.apk`, p.size]),
    )
    const edge =
      `const sizes = new Map(${JSON.stringify(sizes)});` +
      'globalThis.fetch = async url => { for (const [path, size] of sizes) ' +
      'if (url.endsWith(path)) return new Response(new Uint8Array(size)); ' +
      'throw new Error(`unexpected ${url}`) }'
    const r = run(t, 'bash', [POOL_JOIN, '--unpack-snapshot-host'], {
      NODE_OPTIONS: `--import=data:text/javascript,${encodeURIComponent(edge)}`,
    })
    assert.equal(r.status, 1, r.stderr)
    assert.match(
      r.stdout,
      /^pool-join: FAILED step=snapshot-host reason=.*did not match its pinned SHA-256/m,
    )
    assert.ok(!existsSync(join(r.home, '.kovo', 'vm')))
  })

  test('both modes refuse extra arguments', t => {
    for (const flag of ['--check', '--unpack-snapshot-host'])
      assert.equal(run(t, 'bash', [POOL_JOIN, flag, 'node-a']).status, 2)
  })

  test('the node preflight reports the same readiness without gating on it', t => {
    const r = run(t, process.execPath, [PREFLIGHT, '--json', '--no-docker', '--no-browser'])
    const report = JSON.parse(r.stdout) as {
      codes: string[]
      checks: Record<string, { status: string; mode?: string; gaps?: { reason: string }[] }>
    }
    const row = report.checks.snapshotHost!
    assert.equal(row.status, 'drift')
    assert.equal(row.mode, 'cold_docker_only')
    assert.ok(row.gaps!.some(g => g.reason === 'bundle_missing'))
    assert.ok(!report.codes.includes('SNAPSHOT_HOST_UNVERIFIED'))
  })
})
