/**
 * The guest image of each CPU (Rung 1; `docker` is a shim on `PATH` that keeps the build context and writes the build's
 * files): the x86_64 recipe id and paths every provisioned host already has, the aarch64 image with the kernel and initrd
 * that boot it, the aarch64 agent's generation id over the real host client, and what `snapshot-host.mts` picks per host.
 * With `KOVO_REQUIRE_KVM_TESTS=1`, the real engine builds the aarch64 recipe too, where it can run arm64 build steps.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  closeSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { connect } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { createInterface } from 'node:readline'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { assertSandboxRuleVmArgv } from '../src/server/runtime/lab/sandbox-rule-vm.ts'
import {
  readVmGuestGenerationId,
  sendVmGuestGeneration,
  vmGuestMac,
} from '../src/server/runtime/lab/vm/vm-guest-agent.ts'
import {
  provisionVmGuestImage,
  readVmGuestImage,
  vmGuestImageProblem,
} from '../src/server/runtime/lab/vm/vm-guest-image.ts'
import {
  buildCanonicalVmArgv,
  kvmGuestShape,
} from '../src/server/runtime/lab/vm/vm-machine-spec.ts'
import type { VmMachineShape } from '../src/server/runtime/lab/vm/vm-machine-spec.ts'
import { startForTest } from './helpers/spawn-async.ts'
import { REQUIRE_KVM, provisionedGuestImage } from './helpers/vm-host-artifacts.ts'

/** Recorded before aarch64 existed: another value makes every provisioned x86_64 host build its image again. */
const X86_64_RECIPE_ID = 'bdf643f866d307e44abc65411f93da2983f3bb43ea570811e960b83e4eeadbe6'
const SNAPSHOT_HOST = resolve(import.meta.dirname, '../scripts/lib/snapshot-host.mts')
const sha256 = (data: string): string => createHash('sha256').update(data).digest('hex')
const { signal } = new AbortController()

/** `docker build --quiet --output type=local,dest=<out> <context>` */
const DOCKER = `#!/bin/sh
set -e
for context; do :; done
out="\${4#type=local,dest=}"
rm -rf "$BUILDS/context"; cp -r "$context" "$BUILDS/context"
echo built >> "$BUILDS/log"
mkdir -p "$out"
for file in $BUILT; do printf 'built %s' "$file" > "$out/$file"; done
`

/** An empty node home whose `docker` leaves `built`. */
function node(t: TestContext, built = 'guest.qcow2 vmlinuz initrd') {
  const home = mkdtempSync(join(tmpdir(), 'vm-guest-image-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const builds = join(home, 'builds')
  mkdirSync(join(home, 'bin'))
  mkdirSync(builds)
  writeFileSync(join(home, 'bin', 'docker'), DOCKER, { mode: 0o755 })
  const PATH = `${join(home, 'bin')}:${process.env.PATH}`
  const env = { ...process.env, HOME: home, PATH, BUILDS: builds, BUILT: built }
  const kovoHome = join(home, '.kovo')
  return {
    ...{ home, env, kovoHome, context: join(builds, 'context') },
    images: join(kovoHome, 'vm', 'images'),
    provision: (arch?: 'x86_64' | 'aarch64') =>
      provisionVmGuestImage({ kovoHome, env, signal, ...(arch === undefined ? {} : { arch }) }),
    buildCount: () => readFileSync(join(builds, 'log'), 'utf8').trimEnd().split('\n').length,
  }
}

describe('x86_64 guest image', () => {
  test('its recipe id, paths, seal and default are what provisioned hosts have', async t => {
    const h = node(t, 'guest.qcow2')
    const missing = await readVmGuestImage(h.kovoHome)
    assert.ok(missing.kind === 'not_provisioned')
    assert.ok(missing.detail.startsWith(join(h.images, `guest-${X86_64_RECIPE_ID}.json: `)))

    const image = await h.provision()
    const base = join(h.images, `guest-${X86_64_RECIPE_ID}`)
    assert.equal(image.path, `${base}.qcow2`)
    assert.deepEqual(image.boot, { kind: 'boot_sector' })
    assert.deepEqual(readdirSync(h.images).toSorted(), [
      `guest-${X86_64_RECIPE_ID}.json`,
      `guest-${X86_64_RECIPE_ID}.qcow2`,
    ])
    assert.deepEqual(JSON.parse(readFileSync(`${base}.json`, 'utf8')), {
      sha256: sha256('built guest.qcow2'),
      agentKey: image.agentKey.toString('hex'),
    })
    assert.deepEqual(await readVmGuestImage(h.kovoHome), image)
    assert.deepEqual(await readVmGuestImage(h.kovoHome, 'x86_64'), image)
    assert.deepEqual(await h.provision('x86_64'), image)
    assert.equal(h.buildCount(), 1, 'an intact image is not built again')
    assert.match(readFileSync(join(h.context, 'agent.py'), 'utf8'), /vmgenid_addr[^]*\/dev\/mem/)
  })
})

/** Why the real engine cannot be asked for the aarch64 build here, or `false`. */
function arm64BuildSkip(): string | false {
  if (!REQUIRE_KVM) return 'KOVO_REQUIRE_KVM_TESTS is not set'
  const { stdout } = spawnSync('docker', ['buildx', 'inspect'], { encoding: 'utf8' })
  return stdout?.includes('linux/arm64') ? false : 'this engine runs no arm64 build step'
}

describe('aarch64 guest image', () => {
  test('it is sealed with the kernel and initrd that boot it, beside the x86_64 one', async t => {
    const h = node(t)
    const image = await h.provision('aarch64')
    const name = /guest-aarch64-[0-9a-f]{64}(?=\.qcow2$)/.exec(image.path)?.[0]
    assert.ok(name, image.path)
    const files = ['initrd', 'json', 'qcow2', 'vmlinuz'].map(ext => `${name}.${ext}`)
    assert.deepEqual(readdirSync(h.images).toSorted(), files)
    for (const file of files) assert.equal(statSync(join(h.images, file)).mode & 0o777, 0o600)
    assert.ok(image.boot.kind === 'direct_kernel')
    assert.equal(image.sha256, sha256('built guest.qcow2'))
    assert.equal(image.boot.kernelSha256, sha256('built vmlinuz'))
    assert.equal(image.boot.initrdSha256, sha256('built initrd'))
    assert.equal(image.boot.directKernel.kernelPath, join(h.images, `${name}.vmlinuz`))
    assert.equal(image.boot.directKernel.initrdPath, join(h.images, `${name}.initrd`))
    assert.deepEqual(await readVmGuestImage(h.kovoHome, 'aarch64'), image)
    assert.equal((await readVmGuestImage(h.kovoHome)).kind, 'not_provisioned')
  })

  test('the argv grammar admits its kernel command line, which names the root disk', async t => {
    const { boot } = await node(t).provision('aarch64')
    assert.ok(boot.kind === 'direct_kernel')
    const words = boot.directKernel.kernelAppend.split(' ')
    for (const word of ['console=ttyAMA0', 'root=/dev/vda', 'init=/guest-init'])
      assert.ok(words.includes(word), word)
    const { argv } = buildCanonicalVmArgv({
      mode: 'restore',
      shape: { arch: 'aarch64', accel: 'kvm', cpus: 2, memoryMiB: 2048 },
      // The node home of this test is under /tmp, which the grammar refuses for any host file.
      directKernel: {
        ...boot.directKernel,
        ...{ kernelPath: '/data/vm/vmlinuz', initrdPath: '/data/vm/initrd' },
      },
      ...{ firmwareDir: '/data/vm/qemu', ramFile: '/data/ram', ramWrites: 'private' },
      ...{ overlayDisk: '/data/disk.qcow2', backingDisk: '/data/base.qcow2' },
      ...{ qmpSocket: '/data/qmp.sock', pidfile: '/data/vm.pid' },
      generationId: '7c1f3a52-9d0e-4b6a-8f21-0a1b2c3d4e5f',
      ...{ hostForwards: [], guestForwards: [], socat: { argv: ['/data/socat'], env: {} } },
    })
    assertSandboxRuleVmArgv(argv, 'linux')
  })

  test('it is built for arm64 alone, with no BIOS loader and no x86 generation id device', async t => {
    const h = node(t)
    await h.provision('aarch64')
    const read = (file: string) => readFileSync(join(h.context, file), 'utf8')
    const bases = read('Dockerfile').match(/^FROM (?!scratch).*$/gm) ?? []
    assert.equal(bases.length, 2)
    for (const from of bases) assert.match(from, /^FROM --platform=linux\/arm64 alpine:\S+@sha256:/)
    assert.deepEqual(readdirSync(h.context).toSorted(), [
      ...['Dockerfile', 'agent.key', 'agent.py', 'guest-init'],
    ])
    for (const file of ['Dockerfile', 'agent.py', 'guest-init'])
      assert.doesNotMatch(read(file), /syslinux|vmgenid_addr|\/dev\/mem|qemu_fw_cfg/, file)
  })

  test('its build makes one ext4 disk and leaves the kernel and initrd beside it', async t => {
    const h = node(t)
    await h.provision('aarch64')
    const dockerfile = readFileSync(join(h.context, 'Dockerfile'), 'utf8')
    for (const step of [
      'mkinitfs -F "base ext4 virtio" -o /boot/kovo-initrd',
      'COPY guest-init /guest-init',
      'mke2fs -q -t ext4 -d /rootfs $img',
      'qemu-img convert -O qcow2 $img /out/guest.qcow2',
      'cp /rootfs/boot/vmlinuz-virt /out/vmlinuz',
      'cp /rootfs/boot/kovo-initrd /out/initrd',
      'COPY --from=disk /out/ /',
    ])
      assert.ok(dockerfile.includes(step), step)
    assert.doesNotMatch(dockerfile, /sfdisk|offset=/, 'the disk is the bare filesystem')
  })

  test('the real engine builds it', { skip: arm64BuildSkip() }, async t => {
    const image = await provisionedGuestImage(t.signal, 'aarch64')
    assert.ok(image.boot.kind === 'direct_kernel')
    const at = (path: string, offset: number, length: number) => {
      const bytes = Buffer.alloc(length)
      const fd = openSync(path, 'r')
      try {
        readSync(fd, bytes, 0, length, offset)
      } finally {
        closeSync(fd)
      }
      return bytes
    }
    assert.equal(at(image.path, 0, 4).toString('latin1'), 'QFI\xfb', 'a qcow2 disk')
    // `Documentation/arch/arm64/booting.rst` for a plain Image; an EFI zboot one names its type at 4.
    const kernel = at(image.boot.directKernel.kernelPath, 0, 64)
    const plain = kernel.subarray(56, 60).toString('latin1') === 'ARM\x64'
    assert.ok(plain || kernel.subarray(4, 8).toString('latin1') === 'zimg', kernel.toString('hex'))
    assert.deepEqual([...at(image.boot.directKernel.initrdPath, 0, 2)], [0x1f, 0x8b], 'gzip')
    assert.equal(await vmGuestImageProblem(image, t.signal), null)
  })

  test('a changed file of any kind is found and built again; a build that lacks one leaves nothing', async t => {
    const h = node(t)
    const image = await h.provision('aarch64')
    assert.ok(image.boot.kind === 'direct_kernel')
    const { kernelPath, initrdPath } = image.boot.directKernel
    let builds = 1
    for (const path of [image.path, kernelPath, initrdPath]) {
      writeFileSync(path, 'altered')
      assert.ok((await vmGuestImageProblem(image, signal))?.startsWith(`${path}: `))
      const again = await h.provision('aarch64')
      assert.equal(h.buildCount(), (builds += 1))
      assert.equal(await vmGuestImageProblem(again, signal), null)
    }
    const partial = node(t, 'guest.qcow2 vmlinuz')
    await assert.rejects(partial.provision('aarch64'), /initrd/)
    assert.deepEqual(readdirSync(partial.images), [])
  })
})

/** Runs the guest's `agent.py` here: its key and engine socket under `dir`, free ports, and a recorder for the RNG ioctls. */
const AGENT_HARNESS = String.raw`
import fcntl, json, os, socketserver, sys
context, state = sys.argv[1:]
def ioctl(fd, request, arg=b""):
    if os.path.exists(state + "/refuse"): raise PermissionError("ioctl refused")
    with open(state + "/ioctls", "a") as f: f.write(json.dumps([os.readlink("/proc/self/fd/%d" % fd.fileno()), request, arg.hex()]) + "\n")
fcntl.ioctl = ioctl
activate = socketserver.TCPServer.server_activate
def announce(self):
    activate(self); print(self.RequestHandlerClass.__name__, self.server_address[1], flush=True)
socketserver.TCPServer.server_activate = announce
source = open(context + "/agent.py").read()
for old, new in [("/agent.key", context + "/agent.key"), ("/var/run/docker.sock", state), ('"0.0.0.0", 7000', '"127.0.0.1", 0'), ('"0.0.0.0", 8080', '"127.0.0.1", 0')]:
    assert old in source, old
    source = source.replace(old, new)
exec(compile(source, "agent.py", "exec"), {"__name__": "agent"})
`

/** Send one sealed operation, as the host does; `null` when the guest drops the connection without a reply. */
async function send(port: number, key: Buffer, operation: object): Promise<unknown> {
  const socket = connect({ host: '127.0.0.1', port })
  try {
    const lines = createInterface({ input: socket })[Symbol.asyncIterator]()
    const { challenge } = JSON.parse(String((await lines.next()).value)) as { challenge: string }
    const body = JSON.stringify({ ...operation, nonce: 'ab'.repeat(32) })
    const mac = vmGuestMac(key, 'request', [challenge, body])
    socket.write(`${JSON.stringify({ body, mac })}\n`)
    const reply = await lines.next()
    return reply.done === true ? null : JSON.parse(JSON.parse(String(reply.value)).body)
  } finally {
    socket.destroy()
  }
}

test('the aarch64 guest reports the id the host sent, and only once its kernel RNG has reseeded for it', async t => {
  const h = node(t)
  const { agentKey } = await h.provision('aarch64')
  const state = join(h.home, 'state')
  mkdirSync(state)
  const { child, output } = startForTest(t, 'python3', ['-c', AGENT_HARNESS, h.context, state], {
    cwd: h.home,
    env: h.env,
  })
  assert.ok(child.stdout)
  let port = 0
  for await (const line of createInterface({ input: child.stdout })) {
    if (!line.startsWith('Agent ')) continue
    port = Number(line.slice('Agent '.length))
    break
  }
  assert.ok(port > 0, `the agent does not listen: ${output()}`)
  const target = { hostPort: port, key: agentKey }
  const reset = (generationId: string) =>
    send(port, agentKey, { op: 'generation_reset', generationId })
  const ioctls = () =>
    readFileSync(join(state, 'ioctls'), 'utf8')
      .trimEnd()
      .split('\n')
      .map(line => JSON.parse(line) as [string, number, string])

  await assert.rejects(readVmGuestGenerationId(target, signal), /closed before its reply/)

  const [template, clone] = [
    '7c1f3a52-9d0e-4b6a-8f21-0a1b2c3d4e5f',
    '1d2e3f40-5162-4738-894a-5b6c7d8e9fa0',
  ]
  assert.deepEqual(await reset(template), { ok: true })
  assert.equal(await readVmGuestGenerationId(target, signal), template)
  assert.deepEqual(await reset(clone), { ok: true })
  assert.equal(await readVmGuestGenerationId(target, signal), clone)
  // `struct rand_pool_info` with the id and no entropy credited, then the reseed.
  const mixedIn = (id: string) => `0000000010000000${id.replaceAll('-', '')}`
  assert.deepEqual(
    ioctls(),
    [template, clone].flatMap(id => [
      ['/dev/urandom', 0x40085203, mixedIn(id)],
      ['/dev/urandom', 0x5207, ''],
    ]),
  )

  const [arm, x86] = (['aarch64', 'x86_64'] as const).map(arch =>
    kvmGuestShape(arch, { cpus: 1, memoryMiB: 512 }),
  ) as [VmMachineShape, VmMachineShape]
  const sent = '2e3f4051-6273-4849-9a5b-6c7d8e9fa0b1'
  await sendVmGuestGeneration(target, arm, sent, signal)
  assert.equal(await readVmGuestGenerationId(target, signal), sent)
  assert.deepEqual(ioctls().slice(-2)[0]?.[2], mixedIn(sent))
  const before = ioctls().length
  await sendVmGuestGeneration(target, x86, template, signal)
  assert.equal(ioctls().length, before, 'an x86_64 guest has a device: nothing is sent')
  assert.deepEqual(await reset(clone), { ok: true })

  assert.equal(await send(port, Buffer.alloc(32), { op: 'generation_reset' }), null)
  assert.equal(await readVmGuestGenerationId(target, signal), clone, 'an unsealed reset is ignored')

  writeFileSync(join(state, 'refuse'), '')
  await assert.rejects(sendVmGuestGeneration(target, arm, template, signal), /closed before/)
  assert.equal(await reset(template), null)
  await assert.rejects(
    readVmGuestGenerationId(target, signal),
    /closed before its reply/,
    'a kernel that did not reseed has no id to report',
  )
})

describe('snapshot-host.mts picks by host (real processes)', () => {
  /** Run it as on a `platform`/`arch` host whose network refuses every request. */
  function run(h: ReturnType<typeof node>, mode: string, platform: string, arch: string) {
    const edge =
      `Object.defineProperty(process, 'platform', { value: '${platform}' });` +
      `Object.defineProperty(process, 'arch', { value: '${arch}' });` +
      "globalThis.fetch = async url => { process.stderr.write('FETCH ' + url + '\\n'); " +
      "throw new Error('offline') }"
    const NODE_OPTIONS = `--import=data:text/javascript,${encodeURIComponent(edge)}`
    const env = { ...h.env, NODE_OPTIONS }
    return spawnSync(process.execPath, [SNAPSHOT_HOST, mode], {
      ...{ env, encoding: 'utf8', timeout: 20_000 },
    })
  }

  test('Linux reads and unpacks what its own CPU needs', t => {
    for (const [arch, image, qemu] of [
      ['x64', `guest-${X86_64_RECIPE_ID}.json`, '/x86_64/'],
      ['arm64', 'guest-aarch64-', '/aarch64/'],
    ] as const) {
      const h = node(t)
      const check = run(h, 'check', 'linux', arch)
      assert.equal(check.status, 1, check.stderr)
      assert.match(check.stdout, /GAP bundle_missing /)
      const gap = check.stdout.split('\n').find(l => l.includes('GAP guest_image_not_provisioned'))
      assert.ok(gap?.includes(join(h.images, image)), check.stdout)
      const unpack = run(h, 'unpack', 'linux', arch)
      assert.equal(unpack.status, 1)
      assert.ok(unpack.stderr.includes(qemu), unpack.stderr)
    }
  })

  test('Linux on arm64 verifies the disk, kernel and initrd', async t => {
    const h = node(t)
    const image = await h.provision('aarch64')
    assert.ok(image.boot.kind === 'direct_kernel')
    const gaps = () => run(h, 'check', 'linux', 'arm64').stdout
    assert.doesNotMatch(gaps(), /guest_image_not_provisioned|guest_image_sha256_mismatch/)
    const { kernelPath, initrdPath } = image.boot.directKernel
    for (const path of [initrdPath, kernelPath, image.path]) {
      writeFileSync(path, 'altered')
      assert.ok(gaps().includes(`GAP guest_image_sha256_mismatch ${path}: `))
    }
  })

  test('macOS stays on cold Docker: nothing is downloaded, built or written', t => {
    for (const [arch, reason] of [
      ['arm64', 'hvf_not_enabled'],
      ['x64', 'unsupported_platform'],
    ] as const) {
      const h = node(t)
      const check = run(h, 'check', 'darwin', arch)
      assert.equal(check.status, 1, check.stderr)
      assert.match(check.stdout, new RegExp(`status=cold_docker_only reason=${reason}\n`))
      const unpack = run(h, 'unpack', 'darwin', arch)
      assert.equal(unpack.status, 1)
      assert.match(unpack.stdout, /^pool-join: FAILED step=snapshot-host reason=VM snapshots /)
      assert.doesNotMatch(unpack.stderr, /FETCH/)
      assert.ok(!existsSync(h.kovoHome))
      assert.deepEqual(readdirSync(join(h.home, 'builds')), [])
    }
  })
})
