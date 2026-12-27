/**
 * The guest image every snapshot-fork VM boots (`layer: runtime`): Alpine with its own container engine and the guest's
 * end of `vm-guest-agent.ts`. `docker build` makes it without privileges, no container of it ever runs on the host, and
 * nothing here needs root.
 *
 *   - Provisioned once per host by {@link provisionVmGuestImage} (`scripts/pool-join.sh --unpack-snapshot-host`), never
 *     by a run: a run reads it ({@link readVmGuestImage}) or forks by cold Docker.
 *   - x86_64 only: its boot sector and loader are BIOS code.
 *   - Named by its recipe (`guest-<sha256 of every build input>`): a changed recipe is another image.
 *   - A build is not byte-reproducible, so its SHA-256 is recorded beside it, with the agent key drawn for that build.
 *     Both files are `0600`. Every capture hashes the image again (`assertGuestImageIntact`).
 *   - The guest's app port answers for one container the host names (`app_route`), dialed inside that container's own
 *     network namespace: its bridge needs no gateway address, and none of its ports is published.
 *   - A port of a live peer's stand-in (`peer_route`) is listened on inside that container's network namespace, and dialed
 *     on from the guest's own, the only one that reaches the clone's host relays.
 */
import { createHash, randomBytes } from 'node:crypto'
import { chmod, mkdir, mkdtemp, readFile, rename, rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { z } from 'zod'
import { errorText, runHostTool } from './vm-guest-engine.ts'
import type { VmGuestContract } from './vm-guest-engine.ts'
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

/** The guest's end of `vm-guest-agent.ts`, and the forward of the app port. */
const AGENT = String.raw`
import hashlib, hmac, json, mmap, os, secrets, socket, socketserver, struct, threading, time, uuid
KEY = bytes.fromhex(open("/agent.key").read().strip())
ROUTE = None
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
def splice(a, b):
    up = threading.Thread(target=pump, args=(a, b)); up.start()
    pump(b, a); up.join(); b.close()
class Agent(socketserver.StreamRequestHandler):
    def handle(self):
        global ROUTE
        challenge = secrets.token_hex(32)
        self.wfile.write((json.dumps({"v": 1, "challenge": challenge}) + "\n").encode())
        sealed = json.loads(self.rfile.readline())
        if not hmac.compare_digest(sealed["mac"], mac("request", [challenge, sealed["body"]])): return
        req = json.loads(sealed["body"]); reply = {"ok": True}; engine = None
        if req["op"] == "clock_step": time.clock_settime_ns(time.CLOCK_REALTIME, int(req["realtimeNs"]))
        if req["op"] in ("clock_step", "clock_read"): reply["realtimeNs"] = str(time.time_ns())
        if req["op"] == "vmgenid_read": reply["generationId"] = generation()
        if req["op"] == "app_route":
            ROUTE = (os.open("/proc/%d/ns/net" % req["pid"], os.O_RDONLY), req["ip"], req["port"])
        if req["op"] == "peer_route": peer_route(req)
        if req["op"] == "docker_forward":
            engine = socket.socket(socket.AF_UNIX); engine.connect("/var/run/docker.sock")
        body = json.dumps(reply)
        out = {"body": body, "mac": mac("reply", [challenge, req["nonce"], body])}
        self.wfile.write((json.dumps(out) + "\n").encode())
        if engine is not None: splice(self.connection, engine)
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
def peer_route(req):
    made = []
    def listen(): # only this thread enters the container's network: the listener stays in it, its dials do not
        with open("/proc/%d/ns/net" % req["pid"]) as netns: os.setns(netns.fileno(), os.CLONE_NEWNET)
        made.append(Server(("0.0.0.0", req["port"]), Peer))
    entered = threading.Thread(target=listen); entered.start(); entered.join()
    server, = made
    server.relay = (req["relayIp"], req["relayPort"])
    threading.Thread(target=server.serve_forever, daemon=True).start()
while not os.path.exists("/var/run/docker.sock"): time.sleep(0.05)
threading.Thread(target=Server(("0.0.0.0", ${VM_GUEST_PORTS.appPort}), App).serve_forever, daemon=True).start()
Server(("0.0.0.0", ${VM_GUEST_PORTS.agentPort}), Agent).serve_forever()
`

const INIT = `#!/bin/sh
export PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root
mount -t proc proc /proc; mountpoint -q /sys || mount -t sysfs sys /sys; mount -o remount,rw /
mkdir -p /dev/pts /dev/shm; mount -t devpts pts /dev/pts; mount -t tmpfs shm /dev/shm
mount -t tmpfs run /run; mount -t tmpfs tmp /tmp; mount -t cgroup2 cgroup /sys/fs/cgroup
for m in virtio_net virtio_rng overlay bridge veth qemu_fw_cfg vmgenid; do modprobe $m; done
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

/** An MBR disk: a FAT boot partition with syslinux and the kernel, and the ext4 root (sparse: a run's images fit it). */
const DOCKERFILE = `FROM ${BASE_IMAGE} AS root
RUN apk add --no-cache linux-virt python3 docker-engine containerd runc iproute2 iptables kmod
RUN kver=$(ls /lib/modules) && mkinitfs -F "base ext4 virtio" -o /boot/kovo-initrd "$kver"
COPY agent.py /agent.py
COPY ${KEY_FILE} /agent.key
COPY guest-init /guest-init
RUN chmod 755 /guest-init && chmod 600 /agent.key && rm -f /var/run/docker.sock && \\
  mkdir -m 1777 ${VM_GUEST_STAGE_DIR}
FROM ${BASE_IMAGE} AS disk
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

const RECIPE = {
  ...{ 'agent.py': AGENT, 'guest-init': INIT },
  ...{ 'syslinux.cfg': SYSLINUX, Dockerfile: DOCKERFILE },
}
const RECIPE_ID = createHash('sha256').update(JSON.stringify(RECIPE)).digest('hex')

const sealSchema = z.strictObject({ sha256: z.hash('sha256'), agentKey: z.hex().length(64) })

export interface VmGuestImage {
  readonly kind: 'provisioned'
  readonly path: string
  readonly sha256: string
  readonly agentKey: Buffer
}

export type VmGuestImageReading =
  | VmGuestImage
  | { readonly kind: 'not_provisioned'; readonly detail: string }

/** Where this recipe's image and its seal are. */
const filesIn = (kovoHome: string) => {
  const dir = join(kovoHome, 'vm', 'images')
  const base = join(dir, `guest-${RECIPE_ID}`)
  return { dir, image: `${base}.qcow2`, seal: `${base}.json` }
}

/** The image this recipe left in `kovoHome`. Its bytes are not hashed here: the capability probe and each capture do. */
export async function readVmGuestImage(kovoHome: string): Promise<VmGuestImageReading> {
  const { image, seal } = filesIn(kovoHome)
  try {
    const { sha256, agentKey } = sealSchema.parse(JSON.parse(await readFile(seal, 'utf8')))
    return {
      kind: 'provisioned',
      path: image,
      sha256,
      agentKey: Buffer.from(agentKey, 'hex'),
    }
  } catch (err) {
    return { kind: 'not_provisioned', detail: `${seal}: ${errorText(err)}` }
  }
}

/** Build the image into `kovoHome` unless an intact one is there. Rejects when the build fails; nothing partial is left. */
export async function provisionVmGuestImage(input: {
  readonly kovoHome: string
  readonly env: NodeJS.ProcessEnv
  readonly signal: AbortSignal
}): Promise<VmGuestImage> {
  const { kovoHome, env, signal } = input
  const present = await readVmGuestImage(kovoHome)
  if (present.kind === 'provisioned') {
    const actual = await sha256OfFile(present.path, signal).catch(errorText)
    if (actual === present.sha256) return present
  }
  const { dir, image, seal } = filesIn(kovoHome)
  await mkdir(dir, { recursive: true, mode: 0o700 })
  const work = await mkdtemp(join(dir, 'build-'))
  try {
    const context = join(work, 'context')
    const out = join(work, 'out')
    await mkdir(context, { mode: 0o700 })
    const agentKey = randomBytes(32)
    const files = { ...RECIPE, [KEY_FILE]: agentKey.toString('hex') }
    for (const [name, text] of Object.entries(files))
      await writeFile(join(context, name), text, { mode: 0o600 })
    const build = ['docker', 'build', '--quiet', '--output', `type=local,dest=${out}`, context]
    await runHostTool(build, env, signal)
    const built = join(out, 'guest.qcow2')
    await chmod(built, 0o600)
    const sha256 = await sha256OfFile(built, signal)
    const sealed = join(work, 'seal.json')
    await writeFile(sealed, JSON.stringify({ sha256, agentKey: agentKey.toString('hex') }), {
      mode: 0o600,
    })
    // The old seal goes first: whatever a crash leaves between these is `not_provisioned`, never a mismatched pair.
    await rm(seal, { force: true })
    await rename(built, image)
    await rename(sealed, seal)
    return { kind: 'provisioned', path: image, sha256, agentKey }
  } finally {
    await rm(work, { recursive: true, force: true })
  }
}
