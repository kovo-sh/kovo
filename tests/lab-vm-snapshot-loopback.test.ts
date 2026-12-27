/**
 * Snapshot-fork cloning against a real guest: the pinned QEMU boots a Linux VM with its own container engine, a Postgres
 * image is staged into it offline, `S_0` is captured once, and two sibling clones wake from it. Only structure is
 * asserted; restore latency and memory are printed as diagnostics.
 *
 * Gate: runs only with `KOVO_REQUIRE_KVM_TESTS=1`, where a missing `/dev/kvm`, Docker or `postgres:16-alpine` FAILS it.
 * The pinned QEMU/socat bundle and the guest image (built by `docker build`, no container is run on the host) are cached
 * under `~/.cache/kovo/vm-loopback`.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync } from 'node:fs'
import { rmSync, writeFileSync } from 'node:fs'
import * as fs from 'node:fs/promises'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { promisify } from 'node:util'
import { RunScope } from '../src/server/core/fx/run-scope.ts'
import { labExtServicesBinding } from '../src/server/runtime/lab/lab-ext-binding.ts'
import { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import {
  LabForkRssLedger,
  measureVmClonePrivateBytes,
} from '../src/server/runtime/lab/lab-fork-memory.ts'
import { LabRunExtServices } from '../src/server/runtime/lab/lab-run-ext-services.ts'
import { parseLabBridgeIpv4 } from '../src/server/runtime/lab/sandbox-rule-dns.ts'
import { probeHostVmCapability } from '../src/server/runtime/lab/vm/vm-capability.ts'
import {
  openCloneIngress,
  restoreClone,
} from '../src/server/runtime/lab/vm/vm-clone-materializer.ts'
import { openCloneRelays } from '../src/server/runtime/lab/vm/vm-clone-relays.ts'
import { createGuestDbExecutor } from '../src/server/runtime/lab/vm/vm-guest-engine.ts'
import type { VmGuestEngine, VmHostPorts } from '../src/server/runtime/lab/vm/vm-guest-engine.ts'
import { captureTemplate } from '../src/server/runtime/lab/vm/vm-template-builder.ts'
import { sha256OfFile, templateFiles } from '../src/server/runtime/lab/vm/vm-template-store.ts'
import {
  ContainerSupervisor,
  readLabRunRecord,
} from '../src/server/runtime/sandbox/container-supervisor.ts'

const REQUIRE_KVM = process.env.KOVO_REQUIRE_KVM_TESTS === '1'
const CACHE = join(homedir(), '.cache', 'kovo', 'vm-loopback')
const RUN_ID = 'run-vm-loopback'
const DB_IMAGE = 'postgres:16-alpine'
const AGENT_PORT = 7000
const APP_PORT = 8080
/** Baked into the guest image; the VM is reachable from this host's loopback only while the test runs. */
const AGENT_KEY = createHash('sha256').update('kovo-vm-loopback').digest()

/** The guest's end of `vm-guest-agent.ts`, and a one-page app on {@link APP_PORT}. */
const AGENT = String.raw`
import hashlib, hmac, http.server, json, mmap, os, secrets, socket, socketserver, struct, threading, time, uuid
KEY = bytes.fromhex("${AGENT_KEY.toString('hex')}")
def mac(direction, parts):
    text = json.dumps(["kovo-vm-guest/1", direction, *parts], separators=(",", ":"), ensure_ascii=False)
    return hmac.new(KEY, text.encode(), hashlib.sha256).hexdigest()
def generation():
    with open("/sys/firmware/qemu_fw_cfg/by_name/etc/vmgenid_addr/raw", "rb") as f:
        at = struct.unpack("<Q", f.read(8))[0]
    fd = os.open("/dev/mem", os.O_RDONLY)
    base = at & ~4095
    page = mmap.mmap(fd, 4096, mmap.MAP_SHARED, mmap.PROT_READ, offset=base)
    raw = page[at - base:at - base + 16]
    page.close(); os.close(fd)
    return str(uuid.UUID(bytes_le=raw))
def pump(a, b):
    try:
        while (data := a.recv(65536)): b.sendall(data)
    except OSError: pass
    try: b.shutdown(socket.SHUT_WR)
    except OSError: pass
class Agent(socketserver.StreamRequestHandler):
    def handle(self):
        challenge = secrets.token_hex(32)
        self.wfile.write((json.dumps({"v": 1, "challenge": challenge}) + "\n").encode())
        sealed = json.loads(self.rfile.readline())
        if not hmac.compare_digest(sealed["mac"], mac("request", [challenge, sealed["body"]])): return
        req = json.loads(sealed["body"]); reply = {"ok": True}; engine = None
        if req["op"] == "clock_step": time.clock_settime_ns(time.CLOCK_REALTIME, int(req["realtimeNs"]))
        if req["op"] in ("clock_step", "clock_read"): reply["realtimeNs"] = str(time.time_ns())
        if req["op"] == "vmgenid_read": reply["generationId"] = generation()
        if req["op"] == "docker_forward":
            engine = socket.socket(socket.AF_UNIX); engine.connect("/var/run/docker.sock")
        body = json.dumps(reply)
        out = {"body": body, "mac": mac("reply", [challenge, req["nonce"], body])}
        self.wfile.write((json.dumps(out) + "\n").encode())
        if engine is not None:
            up = threading.Thread(target=pump, args=(self.connection, engine)); up.start()
            pump(engine, self.connection); up.join(); engine.close()
class App(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("content-length", "3"); self.end_headers(); self.wfile.write(b"app")
    def log_message(self, *args): pass
class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True; daemon_threads = True
while not os.path.exists("/var/run/docker.sock"): time.sleep(0.05)
threading.Thread(target=Server(("0.0.0.0", ${APP_PORT}), App).serve_forever, daemon=True).start()
Server(("0.0.0.0", ${AGENT_PORT}), Agent).serve_forever()
`

const INIT = `#!/bin/sh
export PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root
mount -t proc proc /proc; mountpoint -q /sys || mount -t sysfs sys /sys; mount -o remount,rw /
mkdir -p /dev/pts /dev/shm; mount -t devpts pts /dev/pts; mount -t tmpfs shm /dev/shm
mount -t tmpfs run /run; mount -t tmpfs tmp /tmp; mount -t cgroup2 cgroup /sys/fs/cgroup
for m in virtio_net virtio_rng overlay qemu_fw_cfg vmgenid; do modprobe $m; done
ip link set lo up; ip link set eth0 up; ip addr add 10.0.2.15/24 dev eth0; ip route add default via 10.0.2.2
dockerd --bridge=none --iptables=false --ip6tables=false >/var/log/dockerd.log 2>&1 &
exec python3 /agent.py >/var/log/agent.log 2>&1
`

const SYSLINUX = `DEFAULT kovo
PROMPT 0
TIMEOUT 0
LABEL kovo
  LINUX vmlinuz
  INITRD initrd
  APPEND root=/dev/vda2 rootfstype=ext4 rw modules=virtio_pci,virtio_blk,ext4 init=/guest-init quiet
`

/** An MBR disk: a FAT boot partition with syslinux and the kernel, and the ext4 root. Built without privileges. */
const DOCKERFILE = `FROM alpine:3.24.0 AS root
RUN apk add --no-cache linux-virt python3 docker-engine containerd runc iproute2 kmod
RUN . /etc/os-release && kver=$(ls /lib/modules) && \\
  mkinitfs -F "base ext4 virtio" -o /boot/kovo-initrd "$kver"
COPY agent.py /agent.py
COPY guest-init /guest-init
RUN chmod 755 /guest-init && rm -f /var/run/docker.sock
FROM alpine:3.24.0 AS disk
RUN apk add --no-cache syslinux mtools dosfstools e2fsprogs qemu-img sfdisk
COPY --from=root / /rootfs/
COPY syslinux.cfg /syslinux.cfg
RUN set -e; mkdir -p /out; img=/out/raw; truncate -s 4G $img; \\
  printf 'label: dos\\nstart=2048,size=262144,type=c,bootable\\nstart=264192,type=83\\n' | sfdisk -q $img; \\
  dd if=/usr/share/syslinux/mbr.bin of=$img conv=notrunc bs=440 count=1; \\
  truncate -s 128M /fat; mkfs.vfat /fat; \\
  mcopy -i /fat /rootfs/boot/vmlinuz-virt ::vmlinuz; mcopy -i /fat /rootfs/boot/kovo-initrd ::initrd; \\
  mcopy -i /fat /syslinux.cfg ::syslinux.cfg; \\
  dd if=/fat of=$img conv=notrunc bs=1M seek=1; syslinux -t 1048576 -i $img; \\
  mke2fs -q -t ext4 -d /rootfs -E offset=135266304 $img 3900M; \\
  qemu-img convert -O qcow2 $img /out/guest.qcow2; rm $img
FROM scratch
COPY --from=disk /out/guest.qcow2 /guest.qcow2
`

const exec = promisify(execFile)
const docker = async (args: readonly string[], env: NodeJS.ProcessEnv = process.env) =>
  (await exec('docker', [...args], { env, maxBuffer: 64 * 1024 * 1024 })).stdout.trim()

async function guestImage(): Promise<{ readonly path: string; readonly sha256: string }> {
  const files = {
    ...{ 'agent.py': AGENT, 'guest-init': INIT },
    ...{ 'syslinux.cfg': SYSLINUX, Dockerfile: DOCKERFILE },
  }
  const id = createHash('sha256').update(JSON.stringify(files)).digest('hex')
  const path = join(CACHE, `guest-${id}.qcow2`)
  if (!existsSync(path)) {
    const work = mkdtempSync(join(CACHE, 'build-'))
    try {
      for (const [name, text] of Object.entries(files)) writeFileSync(join(work, name), text)
      const out = join(work, 'out')
      await docker(['build', '--quiet', '--output', `type=local,dest=${out}`, work])
      renameSync(join(out, 'guest.qcow2'), path)
    } finally {
      rmSync(work, { recursive: true, force: true })
    }
  }
  return { path, sha256: await sha256OfFile(path, new AbortController().signal) }
}

async function snapshotHost() {
  const artifacts = new URL('../packages/cli/src/runtime/vm-artifacts.mjs', import.meta.url).href
  const { ensureSnapshotHost } = (await import(artifacts)) as {
    ensureSnapshotHost(
      ctx: { fs: typeof fs; fetch: typeof fetch; log: () => void },
      opts: { kovoHome: string; onProgress: () => void },
    ): Promise<{ kind: 'ready'; firmware: string } | { kind: 'failed'; reason: string }>
  }
  const installed = await ensureSnapshotHost(
    { fs, fetch, log: () => {} },
    { kovoHome: CACHE, onProgress: () => {} },
  )
  assert.ok(installed.kind === 'ready', JSON.stringify(installed))
  const host = await probeHostVmCapability({
    ...{ platform: process.platform, arch: 'x86_64', kvmDevice: '/dev/kvm' },
    artifactRoot: join(installed.firmware, '..', '..', '..'),
    guestImage: await guestImage(),
  })
  assert.ok(host.kind === 'kvm_snapshot', JSON.stringify(host))
  return host
}

/** The run's real relays, supervisor and directories. */
async function hostPorts(scope: RunScope) {
  mkdirSync(CACHE, { recursive: true })
  const scratchBaseDir = mkdtempSync(join(CACHE, 'run-'))
  const socketBaseDir = mkdtempSync('/var/tmp/kvs-')
  for (const dir of [scratchBaseDir, socketBaseDir])
    scope.defer(() => rmSync(dir, { recursive: true, force: true }))
  const extSockets = join(socketBaseDir, 'ext')
  mkdirSync(extSockets, { mode: 0o700 })
  const extHost = await LabExternalServicesHost.create(
    { issuer: 'http://mock-idp:8080', tokenLifetimeSec: 600, captureBudgetBytes: 1 << 20 },
    {
      ...{ statePath: join(scratchBaseDir, 'ext.json'), socketDir: extSockets },
      ...{ loopback: 'enabled', nowMs: () => Date.now() },
    },
  )
  const endpoints = await extHost.start()
  const extServices = new LabRunExtServices()
  await extServices.bind(
    RUN_ID,
    labExtServicesBinding({
      ...{ host: extHost, endpoints, signal: scope.signal },
      close: () => extHost.close(),
    }),
    {
      ...{ containers: [], fsSentinelRoots: [], attachDbWireJournal: () => () => {} },
      docker: () => assert.fail('a clone never asks the host engine'),
    },
  )
  scope.defer(() => extServices.releaseAll())
  const sinkhole = parseLabBridgeIpv4('10.220.0.14')
  assert.ok(sinkhole.kind === 'admitted')
  const stateDir = join(scratchBaseDir, 'state')
  const custody = new ContainerSupervisor({ docker: async () => '', stateDir, env: {} })
  const ports: VmHostPorts = {
    ...{ runId: RUN_ID, host: await snapshotHost(), custody, scratchBaseDir, socketBaseDir },
    env: process.env,
    openRelays: vm =>
      openCloneRelays({
        ...{ ...vm, runId: RUN_ID, sinkholeIp: sinkhole.ip, extHost, extServices },
        ...{ env: {}, emit: () => {} },
      }),
  }
  const left = (): string[] => [
    ...readdirSync(scratchBaseDir).filter(name => name.startsWith('kovo-lab-vm-')),
    ...readdirSync(socketBaseDir).filter(name => name.startsWith('kovo-lab-vm-')),
    ...readdirSync('/proc').filter(pid => {
      try {
        const cmdline = readFileSync(`/proc/${pid}/cmdline`, 'utf8')
        return cmdline.includes(scratchBaseDir) || cmdline.includes(socketBaseDir)
      } catch {
        return false // not a process, or one that just ended
      }
    }),
  ]
  return { ports, left, record: () => readLabRunRecord(stateDir, RUN_ID) }
}

const DB = 'app-a-db'
const psql = (sql: string): string[] => [
  ...['exec', DB, 'psql', '--no-psqlrc', '--quiet', '--tuples-only', '--no-align'],
  ...['--set=ON_ERROR_STOP=1', '--username=postgres', `--command=${sql}`],
]

/** The digest of the whole database, as `pg_dump` writes it (without its per-dump random restrict keys). */
async function dbDigest(engine: VmGuestEngine, signal: AbortSignal): Promise<string> {
  const dump = await createGuestDbExecutor(engine).run(
    ['exec', DB, 'pg_dump', '--username=postgres', '--inserts'],
    signal,
  )
  assert.match(dump, /INSERT INTO/)
  const lines = dump.split('\n').filter(line => !/^\\(?:un)?restrict /.test(line))
  return createHash('sha256').update(lines.join('\n')).digest('hex')
}

async function bringUpS0(engine: VmGuestEngine, signal: AbortSignal) {
  const env = ['--env', 'POSTGRES_HOST_AUTH_METHOD=trust']
  await docker(['run', '--detach', '--network=none', `--name=${DB}`, ...env, DB_IMAGE], engine.env)
  const db = createGuestDbExecutor(engine)
  for (;;) {
    signal.throwIfAborted()
    try {
      // The init server listens on the Unix socket only; the final one also on loopback TCP.
      await db.run(['exec', DB, 'pg_isready', '--host=127.0.0.1'], signal)
      break
    } catch {
      await new Promise(resolve => setTimeout(resolve, 200))
    }
  }
  const rows = "INSERT INTO notes SELECT i, 'note ' || i FROM generate_series(1, 5000) i"
  await db.run(psql(`CREATE TABLE notes (id int PRIMARY KEY, body text); ${rows}`), signal)
  return { frozenDbDigest: await dbDigest(engine, signal) }
}

function countOf(t: TestContext, name: string): () => number {
  let count = 0
  const listener = (): void => void (count += 1)
  subscribe(name, listener)
  t.after(() => void unsubscribe(name, listener))
  return () => count
}

test(
  'two clones of one captured S_0 wake apart, share its RAM file and leave nothing behind',
  { skip: REQUIRE_KVM ? false : 'KOVO_REQUIRE_KVM_TESTS is not set' },
  async t => {
    const scope = new RunScope()
    t.after(() => scope.dispose())
    const { signal } = scope
    const { ports, left, record } = await hostPorts(scope)
    const seen = {
      captured: countOf(t, 'lab.fork.vm_template_captured'),
      bracket: countOf(t, 'lab.fork.vm_clone_clock_bracket_attested'),
      served: countOf(t, 'lab.fork.vm_clone_served'),
      measured: countOf(t, 'lab.fork.standby_sized.vm_private_measured'),
    }
    const captureStartedAt = performance.now()
    const captured = await captureTemplate({
      ...{ ports, s0Epoch: 'epoch-1', images: [DB_IMAGE], bringUpS0, signal },
      guest: {
        ...{ shape: { cpus: 2, memoryMiB: 1536 }, agentPort: AGENT_PORT, appPort: APP_PORT },
        agentKey: AGENT_KEY,
      },
      target: { healthTimeoutMs: 180_000 },
    })
    assert.ok(captured.kind === 'captured', JSON.stringify(captured))
    scope.defer(captured.dispose)
    t.diagnostic(`capture ${Math.round(performance.now() - captureStartedAt)} ms`)
    assert.equal(seen.captured(), 1)
    const { template } = captured
    const { identity } = template
    assert.equal(record()?.vmTemplates?.length, 1)
    assert.deepEqual(record()?.vmClones ?? [], [], 'the capture VM is gone')

    const ledger = new LabForkRssLedger(() => {})
    ledger.chargeTemplateRam(RUN_ID, identity.templateId, template.ramBytes)
    const binding = { s0Epoch: 'epoch-1', frozenDbDigest: identity.frozenDbDigest }
    const wake = async (forkId: string) => {
      const startedAt = performance.now()
      const restored = await restoreClone({ ports, template, binding, forkId, signal })
      assert.ok(restored.kind === 'restored', JSON.stringify(restored))
      scope.defer(restored.clone.dispose)
      assert.equal(restored.clone.phase, 'restored_paused')
      const clone = await openCloneIngress(await restored.clone.gate(signal), signal)
      t.diagnostic(`${forkId} served after ${Math.round(performance.now() - startedAt)} ms`)
      return clone
    }
    const [a, b] = await Promise.all([wake('f1'), wake('f2')])
    assert.equal(record()?.vmClones?.length, 2)
    assert.equal(seen.bracket(), 2)
    assert.equal(seen.served(), 2)

    const ids = [identity.templateGenId, a.gates.cloneGenId, b.gates.cloneGenId]
    assert.equal(new Set(ids).size, 3)
    for (const clone of [a, b]) {
      const { hostBeforeRealtimeNs, guestRealtimeNs, hostAfterRealtimeNs } = clone.gates.clock
      assert.ok(hostBeforeRealtimeNs <= guestRealtimeNs && guestRealtimeNs <= hostAfterRealtimeNs)
      assert.equal(await dbDigest(clone.engine, signal), identity.frozenDbDigest)
      assert.equal(await (await fetch(clone.appOrigin)).text(), 'app')
    }

    // A write in one clone is seen by neither its sibling nor the template.
    const db = createGuestDbExecutor(a.engine)
    await db.run(psql("UPDATE notes SET body = 'changed in f1'"), signal)
    assert.notEqual(await dbDigest(a.engine, signal), identity.frozenDbDigest)
    assert.equal(await dbDigest(b.engine, signal), identity.frozenDbDigest)

    for (const clone of [a, b]) {
      await ledger.sample(RUN_ID, 'template_clone', () =>
        measureVmClonePrivateBytes(clone.process, signal),
      )
      const reading = ledger.readingOf(RUN_ID, 'template_clone')
      assert.ok(reading.kind === 'measured', JSON.stringify(reading))
      assert.ok(reading.bytes < template.ramBytes, `${reading.bytes} private bytes`)
      t.diagnostic(`peak private ${reading.bytes} of ${template.ramBytes} template bytes`)
    }
    assert.equal(seen.measured(), 2)

    const stale = { s0Epoch: 'epoch-2', frozenDbDigest: identity.frozenDbDigest }
    const refused = await restoreClone({ ports, template, binding: stale, forkId: 'f3', signal })
    assert.ok(refused.kind === 'cold_docker_only')
    assert.match(refused.detail, /mismatch on s0Epoch/)

    await Promise.all([a.dispose(), b.dispose()])
    const files = templateFiles(template.dir)
    assert.equal(await sha256OfFile(files.ram, signal), identity.templateRamSha256)
    assert.equal(await sha256OfFile(files.disk, signal), identity.templateDiskSha256)
    const again = await wake('f4')
    assert.equal(await dbDigest(again.engine, signal), identity.frozenDbDigest)
    await again.dispose()
    await captured.dispose()
    assert.deepEqual(left(), [])
    assert.equal(record(), null)
  },
)

test(
  'an aborted or impossible capture leaves no VM, file or claim',
  {
    skip: REQUIRE_KVM ? false : 'KOVO_REQUIRE_KVM_TESTS is not set',
  },
  async t => {
    const scope = new RunScope()
    t.after(() => scope.dispose())
    const { ports, left, record } = await hostPorts(scope)
    const guest = {
      ...{ shape: { cpus: 1, memoryMiB: 512 }, agentPort: AGENT_PORT, appPort: APP_PORT },
      agentKey: randomBytes(32), // not the guest's: its replies never verify
    }
    const input = { ports, guest, s0Epoch: 'epoch-1', images: [], bringUpS0 }
    const target = { healthTimeoutMs: 3_000 }
    const failed = await captureTemplate({ ...input, target, signal: scope.signal })
    assert.ok(failed.kind === 'cold_docker_only')
    assert.match(failed.detail, /guest agent never answered/)
    const caller = new AbortController()
    const aborted = captureTemplate({
      ...{ ...input, target: { healthTimeoutMs: 60_000 } },
      signal: caller.signal,
    })
    setTimeout(() => caller.abort(new Error('run stopped')), 1_500)
    await assert.rejects(aborted, /run stopped/)
    assert.deepEqual(left(), [])
    assert.equal(record(), null)
  },
)
