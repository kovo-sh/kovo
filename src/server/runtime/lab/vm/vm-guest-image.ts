/**
 * The guest image every snapshot-fork VM boots (`layer: runtime`): Alpine with its own container engine and the guest's
 * end of `vm-guest-agent.ts`. `docker build` makes it without privileges, no container of it ever runs on the host, and
 * nothing here needs root.
 *
 *   - Provisioned once per host by {@link provisionVmGuestImage} (`scripts/pool-join.sh --unpack-snapshot-host`), never
 *     by a run: a run reads it ({@link readVmGuestImage}) or forks by cold Docker.
 *   - One recipe per CPU. x86_64 boots from its disk's own boot sector. aarch64 has no BIOS to read one with, so its disk
 *     is the bare root filesystem, and QEMU loads the kernel and initrd left beside it ({@link VmGuestBoot}).
 *   - Named by its recipe (`guest-<sha256 of every build input>`, `guest-aarch64-<sha256>`): a changed recipe is another
 *     image, and a changed x86_64 one makes every provisioned host build again.
 *   - A build is not byte-reproducible, so the SHA-256 of each file is recorded beside it, with the agent key drawn for that
 *     build. All files are `0600`. Every capture hashes the image again (`assertGuestImageIntact`).
 *   - The generation id: an x86_64 guest reads its `vmgenid` device. QEMU has none for aarch64, so there the host sends the
 *     id over the agent's authenticated channel (`generation_reset`), and the guest reports it only once its kernel RNG has
 *     mixed it in and reseeded. A clone nobody reset still reports its template's id, which the clone gate refuses.
 *   - The guest's app port answers for one container the host names (`app_route`), dialed inside that container's own
 *     network namespace: its bridge needs no gateway address, and none of its ports is published.
 *   - A port of a live peer's stand-in (`peer_route`) is listened on inside that container's network namespace, and dialed
 *     on from the guest's own, the only one that reaches the clone's host relays.
 *   - The agent mounts the witness `tmpfs` (`vm-guest-witness-agent.ts`) before it answers, so before any container runs.
 */
import { createHash, randomBytes } from 'node:crypto'
import { chmod, mkdir, mkdtemp, readFile, rename, rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { z } from 'zod'
import { assertNever } from '../../../../shared/run-status.ts'
import {
  VM_GUEST_IO_TIMEOUT_MS,
  VM_GUEST_REQUEST_MAX_BYTES,
} from '../../../core/budgets/run-safety-budgets-lab.ts'
import type { VmArch } from '../sandbox-rule-vm.ts'
import { errorText, runHostTool } from './vm-guest-engine.ts'
import type { VmGuestContract } from './vm-guest-engine.ts'
import { VM_GUEST_WITNESS_AGENT } from './vm-guest-witness-agent.ts'
import type { VmDirectKernel } from './vm-machine-spec.ts'
import { sha256OfFile } from './vm-template-store.ts'

/** The ports the image fixes. */
export const VM_GUEST_PORTS = {
  agentPort: 7000,
  appPort: 8080,
} as const satisfies Partial<VmGuestContract>

/** A directory of the guest any container user may write to: where a host-staged file of a pod is put. */
export const VM_GUEST_STAGE_DIR = '/kovo-stage'

const KEY_FILE = 'agent.key'
const BASE_IMAGE =
  'alpine:3.24.0@sha256:a2d49ea686c2adfe3c992e47dc3b5e7fa6e6b5055609400dc2acaeb241c829f4'

/** The part of the guest agent that knows where this CPU's generation id comes from. */
interface GenerationSource {
  /** Python that defines `generation()`: the id the guest kernel has reseeded for, or an exception. */
  readonly source: string
  /** Agent operations only this CPU's guest has. */
  readonly operations: string
}

/** The `vmgenid` device, read where the firmware says it is. */
const VMGENID_DEVICE: GenerationSource = {
  source: String.raw`def generation():
    with open("/sys/firmware/qemu_fw_cfg/by_name/etc/vmgenid_addr/raw", "rb") as f:
        at = struct.unpack("<Q", f.read(8))[0]
    fd = os.open("/dev/mem", os.O_RDONLY)
    base = at & ~4095
    page = mmap.mmap(fd, 4096, mmap.MAP_SHARED, mmap.PROT_READ, offset=base)
    raw = page[at - base:at - base + 16]
    page.close(); os.close(fd)
    return str(uuid.UUID(bytes_le=raw))`,
  operations: '',
}

/**
 * What the kernel's own `vmgenid` driver does with a new id (mix it in, reseed), asked for by the host: `RNDADDENTROPY`
 * (credited as no entropy) and `RNDRESEEDCRNG`. The old id is dropped first, so a failed reseed leaves none to report.
 */
const HOST_SENT_GENERATION: GenerationSource = {
  source: String.raw`import fcntl
GENERATION = None
def generation():
    if GENERATION is None: raise RuntimeError("the host has sent no generation id")
    return GENERATION
def reset_generation(text):
    global GENERATION
    GENERATION = None
    own = uuid.UUID(text)
    with open("/dev/urandom", "rb") as rng:
        fcntl.ioctl(rng, 0x40085203, struct.pack("ii16s", 0, 16, own.bytes)) # RNDADDENTROPY
        fcntl.ioctl(rng, 0x5207) # RNDRESEEDCRNG
    GENERATION = str(own)`,
  operations: `
        if req["op"] == "generation_reset": reset_generation(req["generationId"])`,
}

/** The guest's end of `vm-guest-agent.ts`, and the forward of the app port. */
const agentOf = ({ source, operations }: GenerationSource): string => String.raw`
import hashlib, hmac, json, mmap, os, secrets, socket, socketserver, struct, threading, time, uuid
KEY = bytes.fromhex(open("/agent.key").read().strip())
ROUTE = None
IO_TIMEOUT = ${VM_GUEST_IO_TIMEOUT_MS / 1000}
def mac(direction, parts):
    text = json.dumps(["kovo-vm-guest/1", direction, *parts], separators=(",", ":"), ensure_ascii=False)
    return hmac.new(KEY, text.encode(), hashlib.sha256).digest()
def frame(raw): return len(raw).to_bytes(4, "big") + raw
def read_frame(stream):
    size = int.from_bytes(stream.read(4), "big")
    if not 32 < size <= ${VM_GUEST_REQUEST_MAX_BYTES}: raise ValueError("a frame of %d bytes" % size)
    raw = stream.read(size)
    if len(raw) != size: raise EOFError("frame cut short")
    return raw[:32], raw[32:].decode()
${source}
def listener_in(pid, address, handler): # only this thread enters the container's network: its listener stays there
    made = []
    def listen():
        with open("/proc/%d/ns/net" % pid) as netns: os.setns(netns.fileno(), os.CLONE_NEWNET)
        made.append(Server(address, handler))
    entered = threading.Thread(target=listen); entered.start(); entered.join()
    server, = made
    return server
${VM_GUEST_WITNESS_AGENT}
def pump(a, b):
    try:
        while (data := a.recv(65536)): b.sendall(data)
    except OSError: pass
    try: b.shutdown(socket.SHUT_WR)
    except OSError: pass
def splice(a, b):
    up = threading.Thread(target=pump, args=(a, b)); up.start()
    pump(b, a); up.join(); b.close()
class Agent(socketserver.StreamRequestHandler):
    timeout = IO_TIMEOUT
    def handle(self):
        global ROUTE
        challenge = secrets.token_hex(32)
        self.wfile.write(frame(json.dumps({"v": 2, "challenge": challenge}).encode()))
        seal, asked = read_frame(self.rfile)
        if not hmac.compare_digest(seal, mac("request", [challenge, asked])): return
        req = json.loads(asked); reply = {"ok": True}; engine = None
        if req["op"] == "clock_step": time.clock_settime_ns(time.CLOCK_REALTIME, int(req["realtimeNs"]))
        if req["op"] in ("clock_step", "clock_read"): reply["realtimeNs"] = str(time.time_ns())
        if req["op"] == "vmgenid_read": reply["generationId"] = generation()${operations}
        if req["op"] == "app_route":
            ROUTE = (os.open("/proc/%d/ns/net" % req["pid"], os.O_RDONLY), req["ip"], req["port"])
        if req["op"] == "peer_route": peer_route(req)
        if req["op"] == "witness_arm": witness_arm(req)
        if req["op"] == "witness_fence": reply.update(witness_fence(req))
        if req["op"] == "sentinel_plant": sentinel_plant(req)
        if req["op"] == "docker_forward":
            engine = socket.socket(socket.AF_UNIX); engine.connect("/var/run/docker.sock")
        body = json.dumps(reply)
        self.wfile.write(frame(mac("reply", [challenge, req["nonce"], body]) + body.encode()))
        if engine is not None:
            self.connection.settimeout(None) # a stream may be silent
            splice(self.connection, engine)
class App(socketserver.BaseRequestHandler):
    def handle(self):
        if ROUTE is None: return
        netns, ip, port = ROUTE
        os.setns(netns, os.CLONE_NEWNET) # this connection's own thread only
        app = socket.socket()
        try: app.connect((ip, port))
        except OSError: return app.close()
        splice(self.request, app)
class Peer(socketserver.BaseRequestHandler):
    def handle(self):
        relay = socket.socket()
        try: relay.connect(self.server.relay)
        except OSError: return relay.close()
        splice(self.request, relay)
class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True; daemon_threads = True; request_queue_size = 128
def peer_route(req): # its dials are the guest's own
    server = listener_in(req["pid"], ("0.0.0.0", req["port"]), Peer)
    server.relay = (req["relayIp"], req["relayPort"])
    threading.Thread(target=server.serve_forever, daemon=True).start()
while not os.path.exists("/var/run/docker.sock"): time.sleep(0.05)
threading.Thread(target=Server(("0.0.0.0", ${VM_GUEST_PORTS.appPort}), App).serve_forever, daemon=True).start()
Server(("0.0.0.0", ${VM_GUEST_PORTS.agentPort}), Agent).serve_forever()
`

const initOf = (modules: string): string => `#!/bin/sh
export PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root
mount -t proc proc /proc; mountpoint -q /sys || mount -t sysfs sys /sys; mount -o remount,rw /
mkdir -p /dev/pts /dev/shm; mount -t devpts pts /dev/pts; mount -t tmpfs shm /dev/shm
mount -t tmpfs run /run; mount -t tmpfs tmp /tmp; mount -t cgroup2 cgroup /sys/fs/cgroup
for m in virtio_net virtio_rng overlay bridge veth${modules}; do modprobe $m; done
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

/** The one kernel command line of an aarch64 guest. `sandbox-rule-vm.ts` requires its console on the board's UART. */
const AARCH64_KERNEL_APPEND =
  'console=ttyAMA0 root=/dev/vda rootfstype=ext4 rw modules=virtio_pci,virtio_blk,ext4 init=/guest-init quiet'

/** The guest's root filesystem, its kernel and its initrd. `from` is the base image, with the platform it is pulled for. */
const rootStage = (from: string): string => `FROM ${from} AS root
RUN apk add --no-cache linux-virt python3 docker-engine containerd runc iproute2 iptables kmod
RUN kver=$(ls /lib/modules) && mkinitfs -F "base ext4 virtio" -o /boot/kovo-initrd "$kver"
COPY agent.py /agent.py
COPY ${KEY_FILE} /agent.key
COPY guest-init /guest-init
RUN chmod 755 /guest-init && chmod 600 /agent.key && rm -f /var/run/docker.sock && \\
  mkdir -m 1777 ${VM_GUEST_STAGE_DIR}
`

/** An MBR disk: a FAT boot partition with syslinux and the kernel, and the ext4 root (sparse: a run's images fit it). */
const X86_64_DOCKERFILE = `${rootStage(BASE_IMAGE)}FROM ${BASE_IMAGE} AS disk
RUN apk add --no-cache syslinux mtools dosfstools e2fsprogs qemu-img sfdisk
COPY --from=root / /rootfs/
COPY syslinux.cfg /syslinux.cfg
RUN set -e; mkdir -p /out; img=/out/raw; truncate -s 65G $img; \\
  printf 'label: dos\\nstart=2048,size=262144,type=c,bootable\\nstart=264192,type=83\\n' | sfdisk -q $img; \\
  dd if=/usr/share/syslinux/mbr.bin of=$img conv=notrunc bs=440 count=1; \\
  truncate -s 128M /fat; mkfs.vfat /fat; \\
  mcopy -i /fat /rootfs/boot/vmlinuz-virt ::vmlinuz; mcopy -i /fat /rootfs/boot/kovo-initrd ::initrd; \\
  mcopy -i /fat /syslinux.cfg ::syslinux.cfg; \\
  dd if=/fat of=$img conv=notrunc bs=1M seek=1; syslinux -t 1048576 -i $img; \\
  mke2fs -q -t ext4 -d /rootfs -E offset=135266304 $img 64G; \\
  qemu-img convert -O qcow2 $img /out/guest.qcow2; rm $img
FROM scratch
COPY --from=disk /out/guest.qcow2 /guest.qcow2
`

const ARM64_BASE = `--platform=linux/arm64 ${BASE_IMAGE}`
/** A disk that is one ext4 filesystem (sparse, as above), with the kernel and initrd that boot it beside it. */
const AARCH64_DOCKERFILE = `${rootStage(ARM64_BASE)}FROM ${ARM64_BASE} AS disk
RUN apk add --no-cache e2fsprogs qemu-img
COPY --from=root / /rootfs/
RUN set -e; mkdir -p /out; img=/out/raw; truncate -s 64G $img; mke2fs -q -t ext4 -d /rootfs $img; \\
  qemu-img convert -O qcow2 $img /out/guest.qcow2; rm $img; \\
  cp /rootfs/boot/vmlinuz-virt /out/vmlinuz; cp /rootfs/boot/kovo-initrd /out/initrd
FROM scratch
COPY --from=disk /out/ /
`

/** How a CPU's guest starts, and so which files a build leaves. */
type RecipeBoot =
  | { readonly kind: 'boot_sector' }
  | { readonly kind: 'direct_kernel'; readonly kernelAppend: string }

interface GuestRecipe {
  /** The file name, without its extension, of everything this recipe provisions. */
  readonly name: string
  /** The build context, without the key. */
  readonly context: Readonly<Record<string, string>>
  readonly boot: RecipeBoot
}

const idOf = (inputs: object): string =>
  createHash('sha256').update(JSON.stringify(inputs)).digest('hex')

// The key order is part of the x86_64 id.
const X86_64_CONTEXT = {
  ...{ 'agent.py': agentOf(VMGENID_DEVICE), 'guest-init': initOf(' qemu_fw_cfg vmgenid') },
  ...{ 'syslinux.cfg': SYSLINUX, Dockerfile: X86_64_DOCKERFILE },
}
const AARCH64_CONTEXT = {
  ...{ 'agent.py': agentOf(HOST_SENT_GENERATION), 'guest-init': initOf('') },
  Dockerfile: AARCH64_DOCKERFILE,
}
const AARCH64_BOOT = { kind: 'direct_kernel', kernelAppend: AARCH64_KERNEL_APPEND } as const

const RECIPES: Readonly<Record<VmArch, GuestRecipe>> = {
  x86_64: {
    name: `guest-${idOf(X86_64_CONTEXT)}`,
    context: X86_64_CONTEXT,
    boot: { kind: 'boot_sector' },
  },
  aarch64: {
    name: `guest-aarch64-${idOf({ context: AARCH64_CONTEXT, boot: AARCH64_BOOT })}`,
    context: AARCH64_CONTEXT,
    boot: AARCH64_BOOT,
  },
}

const sealSchema = z.strictObject({ sha256: z.hash('sha256'), agentKey: z.hex().length(64) })
const directKernelSealSchema = sealSchema.extend({
  kernelSha256: z.hash('sha256'),
  initrdSha256: z.hash('sha256'),
})

/** What starts the guest: its disk's own boot sector, or a kernel QEMU is given, each file with its sealed SHA-256. */
export type VmGuestBoot =
  | { readonly kind: 'boot_sector' }
  | {
      readonly kind: 'direct_kernel'
      readonly directKernel: VmDirectKernel
      readonly kernelSha256: string
      readonly initrdSha256: string
    }

export interface VmGuestImage {
  readonly kind: 'provisioned'
  readonly path: string
  readonly sha256: string
  readonly agentKey: Buffer
  readonly boot: VmGuestBoot
}

export type VmGuestImageReading =
  | VmGuestImage
  | { readonly kind: 'not_provisioned'; readonly detail: string }

/** Where `arch`'s image, its seal and (for a direct kernel) its boot files are. */
const filesIn = (kovoHome: string, arch: VmArch) => {
  const dir = join(kovoHome, 'vm', 'images')
  const base = join(dir, RECIPES[arch].name)
  return {
    ...{ dir, image: `${base}.qcow2`, seal: `${base}.json` },
    ...{ kernel: `${base}.vmlinuz`, initrd: `${base}.initrd` },
  }
}

/**
 * The image `arch`'s recipe left in `kovoHome` (x86_64 when none is named). Its bytes are not hashed here: the capability
 * probe and each capture do, and {@link vmGuestImageProblem} on demand.
 */
export async function readVmGuestImage(
  kovoHome: string,
  arch: VmArch = 'x86_64',
): Promise<VmGuestImageReading> {
  const { image, seal, kernel, initrd } = filesIn(kovoHome, arch)
  const { boot } = RECIPES[arch]
  try {
    const sealed: unknown = JSON.parse(await readFile(seal, 'utf8'))
    const provisioned = ({ sha256, agentKey }: z.infer<typeof sealSchema>, how: VmGuestBoot) =>
      ({
        kind: 'provisioned',
        path: image,
        sha256,
        agentKey: Buffer.from(agentKey, 'hex'),
        boot: how,
      }) as const
    switch (boot.kind) {
      case 'boot_sector':
        return provisioned(sealSchema.parse(sealed), boot)
      case 'direct_kernel': {
        const { kernelSha256, initrdSha256, ...rest } = directKernelSealSchema.parse(sealed)
        const { kernelAppend } = boot
        const directKernel = { kernelPath: kernel, initrdPath: initrd, kernelAppend }
        return provisioned(rest, { kind: boot.kind, directKernel, kernelSha256, initrdSha256 })
      }
      default:
        return assertNever(boot, 'guest boot')
    }
  } catch (err) {
    return { kind: 'not_provisioned', detail: `${seal}: ${errorText(err)}` }
  }
}

/** Every file a guest boots from, each with the SHA-256 it must have. */
export type VmGuestImageFiles = Pick<VmGuestImage, 'path' | 'sha256' | 'boot'>

/** The first file of `image` whose bytes are not the sealed ones, with why; `null` when it is intact. */
export async function vmGuestImageProblem(
  { path, sha256, boot }: VmGuestImageFiles,
  signal: AbortSignal,
): Promise<string | null> {
  const files = [{ path, sha256 }]
  switch (boot.kind) {
    case 'boot_sector':
      break
    case 'direct_kernel':
      files.push(
        { path: boot.directKernel.kernelPath, sha256: boot.kernelSha256 },
        { path: boot.directKernel.initrdPath, sha256: boot.initrdSha256 },
      )
      break
    default:
      return assertNever(boot, 'guest boot')
  }
  for (const file of files) {
    try {
      const actual = await sha256OfFile(file.path, signal)
      if (actual !== file.sha256) return `${file.path}: SHA-256 ${actual}, want ${file.sha256}`
    } catch (err) {
      signal.throwIfAborted()
      return `${file.path}: ${errorText(err)}`
    }
  }
  return null
}

/**
 * Build `arch`'s image (x86_64 when none is named) into `kovoHome` unless an intact one is there. Rejects when the build
 * fails; nothing partial is left.
 */
export async function provisionVmGuestImage(input: {
  readonly kovoHome: string
  readonly env: NodeJS.ProcessEnv
  readonly signal: AbortSignal
  readonly arch?: VmArch
}): Promise<VmGuestImage> {
  const { kovoHome, env, signal, arch = 'x86_64' } = input
  const present = await readVmGuestImage(kovoHome, arch)
  if (present.kind === 'provisioned' && (await vmGuestImageProblem(present, signal)) === null)
    return present
  signal.throwIfAborted()
  const { context: recipe, boot } = RECIPES[arch]
  const { dir, image, seal, kernel, initrd } = filesIn(kovoHome, arch)
  await mkdir(dir, { recursive: true, mode: 0o700 })
  const work = await mkdtemp(join(dir, 'build-'))
  try {
    const context = join(work, 'context')
    const out = join(work, 'out')
    await mkdir(context, { mode: 0o700 })
    const agentKey = randomBytes(32).toString('hex')
    for (const [name, text] of Object.entries({ ...recipe, [KEY_FILE]: agentKey }))
      await writeFile(join(context, name), text, { mode: 0o600 })
    const build = ['docker', 'build', '--quiet', '--output', `type=local,dest=${out}`, context]
    await runHostTool(build, env, signal)
    /** Take one file of the build: its SHA-256 as built, and where it goes. */
    const take = async (name: string, to: string) => {
      const built = join(out, name)
      await chmod(built, 0o600)
      return { built, to, sha256: await sha256OfFile(built, signal) }
    }
    const disk = await take('guest.qcow2', image)
    const taken = [disk]
    let facts: z.infer<typeof sealSchema> = { sha256: disk.sha256, agentKey }
    switch (boot.kind) {
      case 'boot_sector':
        break
      case 'direct_kernel': {
        const [vmlinuz, ramdisk] = [await take('vmlinuz', kernel), await take('initrd', initrd)]
        taken.push(vmlinuz, ramdisk)
        const bootFacts = { kernelSha256: vmlinuz.sha256, initrdSha256: ramdisk.sha256 }
        facts = { ...facts, ...bootFacts }
        break
      }
      default:
        return assertNever(boot, 'guest boot')
    }
    const sealed = join(work, 'seal.json')
    await writeFile(sealed, JSON.stringify(facts), { mode: 0o600 })
    // The old seal goes first: whatever a crash leaves between these is `not_provisioned`, never a mismatched set.
    await rm(seal, { force: true })
    for (const { built, to } of taken) await rename(built, to)
    await rename(sealed, seal)
  } finally {
    await rm(work, { recursive: true, force: true })
  }
  const provisioned = await readVmGuestImage(kovoHome, arch)
  if (provisioned.kind === 'not_provisioned') throw new Error(provisioned.detail)
  return provisioned
}
