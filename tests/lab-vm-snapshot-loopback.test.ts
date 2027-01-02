/**
 * Snapshot-fork cloning against a real guest: the pinned QEMU boots a Linux VM with its own container engine, a Postgres
 * image is staged into it offline, `S_0` is captured once, and two sibling clones wake from it. Only structure is
 * asserted; restore latency and memory are printed as diagnostics.
 *
 * Gate: runs only with `KOVO_REQUIRE_KVM_TESTS=1`, where a missing `/dev/kvm`, Docker or `postgres:16-alpine` FAILS it.
 * The production QEMU/socat bundle and guest image are provisioned under `~/.cache/kovo/vm-loopback/.kovo`
 * (`helpers/vm-host-artifacts.ts`). A run's whole stack in a guest: `ffr-warm-resets-pg-docker.test.ts`.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { linkSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { promisify } from 'node:util'
import { labForkIds } from '../src/server/core/ids/lab-ids.ts'
import { RunScope } from '../src/server/core/fx/run-scope.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { labForkDbSnapshots } from '../src/server/orchestration/run-fork-prewarm.ts'
import { runEngineArgv } from '../src/server/runtime/lab/container-engine-runner.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { discoverAttachLiveDbs } from '../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import { hostForkSnapshots } from '../src/server/runtime/lab/lab-fork-snapshot-host.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { labExtServicesBinding } from '../src/server/runtime/lab/lab-ext-binding.ts'
import { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import {
  LabForkRssLedger,
  measureVmClonePrivateBytes,
} from '../src/server/runtime/lab/lab-fork-memory.ts'
import { LabRunExtServices } from '../src/server/runtime/lab/lab-run-ext-services.ts'
import { parseLabBridgeIpv4 } from '../src/server/runtime/lab/sandbox-rule-dns.ts'
import {
  openCloneIngress,
  restoreClone,
} from '../src/server/runtime/lab/vm/vm-clone-materializer.ts'
import { openCloneRelays } from '../src/server/runtime/lab/vm/vm-clone-relays.ts'
import { createGuestDbExecutor } from '../src/server/runtime/lab/vm/vm-guest-engine.ts'
import type { VmGuestEngine, VmHostPorts } from '../src/server/runtime/lab/vm/vm-guest-engine.ts'
import { VM_GUEST_PORTS } from '../src/server/runtime/lab/vm/vm-guest-image.ts'
import { guestImageOf } from '../src/server/runtime/lab/vm/vm-image-stage.ts'
import { openVmGuestWitness } from '../src/server/runtime/lab/vm/vm-guest-witness.ts'
import type { ServingClone } from '../src/server/runtime/lab/vm/vm-clone-materializer.ts'
import { witnessMountsOn } from '../src/server/runtime/lab/lab-fork-witness-mount.ts'
import { kvmGuestShape } from '../src/server/runtime/lab/vm/vm-machine-spec.ts'
import { captureTemplate } from '../src/server/runtime/lab/vm/vm-template-builder.ts'
import {
  VM_RAM_STAGE,
  sha256OfFile,
  templateFiles,
} from '../src/server/runtime/lab/vm/vm-template-store.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { hashFrozenStateDigest } from '../src/server/runtime/lab/lab-s0-universe.ts'
import { FRESH_STATE, hostAttachForks, testS0State } from './helpers/fork-db-ports.ts'
import {
  NO_RUN_RELAYS,
  REQUIRE_KVM,
  VM_CACHE,
  provisionedCloningHost,
  published,
} from './helpers/vm-host-artifacts.ts'
import { listDockerSqliteFiles } from '../src/server/lab-proxy.ts'
import { readLabRunRecord } from './helpers/lab-run-record.ts'

const RUN_ID = 'run-vm-loopback'
const DB_IMAGE = 'postgres:16-alpine'
const APP_PORT = 3000

const exec = promisify(execFile)
const docker = async (args: readonly string[], env: NodeJS.ProcessEnv = process.env) =>
  (await exec('docker', [...args], { env, maxBuffer: 64 * 1024 * 1024 })).stdout.trim()

/** The run's real relays, supervisor and directories. */
async function hostPorts(scope: RunScope) {
  mkdirSync(VM_CACHE, { recursive: true })
  const scratchBaseDir = mkdtempSync(join(VM_CACHE, 'run-'))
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
  const { vm: host, agentKey } = await provisionedCloningHost(scope.signal)
  assert.equal(host.kind, 'kvm_snapshot')
  const ports: VmHostPorts = {
    ...{ runId: RUN_ID, host, custody, scratchBaseDir, socketBaseDir },
    env: process.env,
    openRelays: vm =>
      openCloneRelays({
        ...{ ...vm, runId: RUN_ID, sinkholeIp: sinkhole.ip },
        ext: { host: extHost, services: extServices },
        peers: [],
        peerTransports: new Map(),
        ...{ env: {}, emit: () => {} },
      }),
  }
  const staged = new Set(readdirSync(VM_RAM_STAGE))
  const left = (): string[] => [
    ...readdirSync(VM_RAM_STAGE).filter(
      name => name.startsWith('kovo-lab-vm-') && !staged.has(name),
    ),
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
  return { ports, agentKey, left, record: () => readLabRunRecord(stateDir, RUN_ID) }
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

async function bringUpS0(engine: VmGuestEngine, signal: AbortSignal): Promise<void> {
  const env = ['--env', 'POSTGRES_HOST_AUTH_METHOD=trust']
  const mounts = witnessMountsOn(engine.endpoint, []).flatMap(value => ['--mount', value])
  const of = ['--network=none', `--name=${DB}`, ...mounts, ...env]
  await docker(['run', '--detach', ...of, DB_IMAGE], engine.env)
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
  // A one-page app beside the server, answering inside its container alone.
  const page = 'HTTP/1.1 200 OK\\r\\nContent-Length: 3\\r\\nConnection: close\\r\\n\\r\\napp'
  const serve = `while :; do printf '${page}' | nc -l -p ${APP_PORT}; done`
  await docker(['exec', '--detach', DB, 'sh', '-c', serve], engine.env)
  const pid = Number(await docker(['inspect', '--format', '{{.State.Pid}}', DB], engine.env))
  await engine.routeApp({ pid, ip: '127.0.0.1', port: APP_PORT }, signal)
  const rows = "INSERT INTO notes SELECT i, 'note ' || i FROM generate_series(1, 5000) i"
  await db.run(psql(`CREATE TABLE notes (id int PRIMARY KEY, body text); ${rows}`), signal)
}

/** What code in the container of clone `a` leaves is read back whole, `b` holds none of it, and a full tmpfs says so. */
async function assertWitness(a: ServingClone, b: ServingClone, signal: AbortSignal): Promise<void> {
  const open = async ({ agent, engine, entropy }: ServingClone) => {
    const pid = Number(await docker(['inspect', '--format', '{{.State.Pid}}', DB], engine.env))
    const at = { agent, generationId: entropy.vmgenidUuid, lifetime: engine.lifetime }
    const sh = (script: string) =>
      docker(['exec', '--user', '65534:65534', DB, 'sh', '-c', script], engine.env)
    return { ...openVmGuestWitness({ ...at, netnsPids: [pid] }), sh }
  }
  const [mine, other] = [await open(a), await open(b)]
  const { witnessDir: dir, witnessUrl: url } = mine.witness
  for (const { witness } of [mine, other]) await witness.arm('w1', signal)
  await mine.plant({ name: 'kovo-fs-1', secretName: 'secret-1', secretHex: 'ab12' }, signal)
  assert.equal(await mine.sh(`cat ${dir}/kovo-fs-1/secret-1`), 'ab12')
  await assert.rejects(mine.sh(`echo x > ${dir}/kovo-fs-1/secret-1`), /Permission denied/)
  await assert.rejects(other.sh(`cat ${dir}/kovo-fs-1/secret-1`), /No such file/)
  await mine.sh(`head -c 200000 /dev/zero | tr '\\0' x > ${dir}/w1/drop`)
  await mine.sh(`wget -q -O /dev/null --post-data 'k=v' '${url}/w1/ping?n=1'`)
  const read = await mine.witness.fence('w1', 0, signal)
  assert.deepEqual(read, {
    nextSeq: 2,
    capture: {
      kind: 'complete',
      dropEntries: [{ name: 'drop', bytesUtf8: 'x'.repeat(200_000) }],
      loopbackRequests: [{ target: '/w1/ping?n=1', bodyUtf8: 'k=v' }],
    },
  })
  const none = { kind: 'complete', dropEntries: [], loopbackRequests: [] }
  assert.deepEqual((await other.witness.fence('w1', 0, signal)).capture, none)
  const script = `printf '#!/bin/sh\necho ran' > ${dir}/w1/x; chmod 755 ${dir}/w1/x; ${dir}/w1/x`
  await assert.rejects(other.sh(script), /Permission denied/, 'noexec holds in the container')

  // The app fills the tmpfs outside any armed directory, so its next drop has no inode left.
  await other.sh(
    `mkdir ${dir}/junk; i=0; while touch ${dir}/junk/$i; do i=$((i+1)); done 2>/dev/null; true`,
  )
  const full = { kind: 'truncated', reason: 'entry_ceiling' }
  assert.deepEqual((await other.witness.fence('w1', 0, signal)).capture, full)
  await other.sh(`rm -r ${dir}/junk`)
  assert.deepEqual((await other.witness.fence('w1', 0, signal)).capture, full)
}

test(
  'two clones of one captured S_0 wake apart, share its RAM file and leave nothing behind',
  { skip: REQUIRE_KVM ? false : 'KOVO_REQUIRE_KVM_TESTS is not set' },
  async t => {
    const scope = new RunScope()
    t.after(() => scope.dispose())
    const { signal } = scope
    const { ports, agentKey, left, record } = await hostPorts(scope)
    const seen = {
      captured: published(t, 'lab.fork.vm_template_captured'),
      bracket: published(t, 'lab.fork.vm_clone_clock_bracket_attested'),
      served: published(t, 'lab.fork.vm_clone_served'),
      measured: published(t, 'lab.fork.standby_sized.vm_private_measured'),
    }
    const target = { healthTimeoutMs: 180_000 }
    const captureStartedAt = performance.now()
    const binding = { s0Epoch: 'epoch-1', s0State: testS0State('digest-1') }
    let frozen = ''
    const captured = await captureTemplate({
      ...{ ports, binding, images: [DB_IMAGE], cachedImages: [], signal },
      bringUpS0: async (engine, signal) => {
        await bringUpS0(engine, signal)
        frozen = await dbDigest(engine, signal)
      },
      guest: {
        shape: kvmGuestShape(ports.host.arch, { cpus: 2, memoryMiB: 1536 }),
        ...{ ...VM_GUEST_PORTS, agentKey },
      },
      target,
    })
    assert.ok(captured.kind === 'captured', JSON.stringify(captured))
    scope.defer(captured.dispose)
    t.diagnostic(`capture ${Math.round(performance.now() - captureStartedAt)} ms`)
    assert.equal(seen.captured.length, 1)
    const { template } = captured
    const { identity } = template
    assert.equal(record()?.vmTemplates?.length, 1)
    assert.deepEqual(record()?.vmClones ?? [], [], 'the capture VM is gone')

    const ledger = new LabForkRssLedger(() => {})
    ledger.chargeTemplateRam(RUN_ID, identity.templateId, template.ramBytes)
    assert.equal(identity.s0StateDigest, hashFrozenStateDigest(binding.s0State))
    const wake = async (forkId: string) => {
      const startedAt = performance.now()
      const restored = await restoreClone({
        ports,
        template,
        binding,
        forkId: labForkIds.of(forkId),
        target,
        signal,
      })
      assert.ok(restored.kind === 'restored', JSON.stringify(restored))
      scope.defer(restored.clone.dispose)
      assert.equal(restored.clone.phase, 'restored_paused')
      const clone = await openCloneIngress(await restored.clone.gate(signal), signal)
      t.diagnostic(`${forkId} served after ${Math.round(performance.now() - startedAt)} ms`)
      return clone
    }
    const [a, b] = await Promise.all([wake('f1'), wake('f2')])
    assert.equal(record()?.vmClones?.length, 2)
    assert.equal(seen.bracket.length, 2)
    assert.equal(seen.served.length, 2)

    const ids = [identity.templateGenId, a.gates.cloneGenId, b.gates.cloneGenId]
    assert.equal(new Set(ids).size, 3)
    for (const clone of [a, b]) {
      const { hostBeforeRealtimeNs, guestRealtimeNs, hostAfterRealtimeNs } = clone.gates.clock
      assert.ok(hostBeforeRealtimeNs <= guestRealtimeNs && guestRealtimeNs <= hostAfterRealtimeNs)
      assert.equal(await dbDigest(clone.engine, signal), frozen)
      assert.equal(await (await fetch(clone.appOrigin)).text(), 'app')
    }

    await assertWitness(a, b, signal)

    // A write in one clone is seen by neither its sibling nor the template.
    const db = createGuestDbExecutor(a.engine)
    await db.run(psql("UPDATE notes SET body = 'changed in f1'"), signal)
    assert.notEqual(await dbDigest(a.engine, signal), frozen)
    assert.equal(await dbDigest(b.engine, signal), frozen)

    for (const clone of [a, b]) {
      await ledger.sample(RUN_ID, 'template_clone', () =>
        measureVmClonePrivateBytes(clone.process, signal),
      )
      const reading = ledger.readingOf(RUN_ID, 'template_clone')
      assert.ok(reading.kind === 'measured', JSON.stringify(reading))
      assert.ok(reading.bytes < template.ramBytes, `${reading.bytes} private bytes`)
      t.diagnostic(`peak private ${reading.bytes} of ${template.ramBytes} template bytes`)
    }
    assert.equal(seen.measured.length, 2)

    const stale = { ...binding, s0Epoch: 'epoch-2' }
    const refused = await restoreClone({
      ...{ ports, template, target, signal, binding: stale, forkId: labForkIds.of('f3') },
    })
    assert.ok(refused.kind === 'template_unusable')
    assert.match(refused.reason, /mismatch on s0Epoch/)

    await Promise.all([a.dispose(), b.dispose()])
    const files = templateFiles(template.dir)
    assert.equal(await sha256OfFile(files.ram, signal), identity.templateRamSha256)
    assert.equal(await sha256OfFile(files.disk, signal), identity.templateDiskSha256)
    const again = await wake('f4')
    assert.equal(await dbDigest(again.engine, signal), frozen)
    await again.dispose()
    await captured.dispose()
    assert.deepEqual(left(), [])
    assert.equal(record(), null)
  },
)

test(
  'a capture on an image layer loads nothing, and its clone serves a file of the image',
  { skip: REQUIRE_KVM ? false : 'KOVO_REQUIRE_KVM_TESTS is not set' },
  async t => {
    const scope = new RunScope()
    t.after(() => scope.dispose())
    const { signal } = scope
    const { ports: shared, agentKey, left, record } = await hostPorts(scope)
    // Layers lie beside the guest image: a second name of it keeps those of this test out of the shared cache.
    const { guestImage } = shared.host
    const path = join(shared.scratchBaseDir, 'guest.qcow2')
    linkSync(guestImage.path, path)
    const ports = { ...shared, host: { ...shared.host, guestImage: { ...guestImage, path } } }
    const builds = published(t, 'lab.fork.vm_image_layer_build')
    const refused = published(t, 'lab.fork.vm_image_layer_refused')
    const captures = published(t, 'lab.fork.vm_template_captured')
    const served = '/etc/alpine-release'
    const expected = await docker([
      ...['run', '--rm', '--network=none', '--cap-drop=ALL', '--user=65534:65534'],
      ...['--security-opt=no-new-privileges', '--entrypoint=cat', DB_IMAGE, served],
    ])
    assert.notEqual(expected, '')
    const binding = { s0Epoch: 'epoch-1', s0State: testS0State('digest-1') }
    const target = { healthTimeoutMs: 180_000 }
    const capture = async () => {
      const captured = await captureTemplate({
        ...{ ports, binding, target, images: [DB_IMAGE], cachedImages: [], signal },
        guest: {
          shape: kvmGuestShape(ports.host.arch, { cpus: 2, memoryMiB: 1536 }),
          ...{ ...VM_GUEST_PORTS, agentKey },
        },
        bringUpS0: async (engine, on, guestImages) => {
          const before = await docker(['ps', '--all', '--quiet'], engine.env)
          assert.equal(before, '', 'no container ever ran on this disk')
          const head = 'HTTP/1.1 200 OK\\r\\nConnection: close\\r\\n\\r\\n'
          const serve = `while :; do { printf '${head}'; cat ${served}; } | nc -l -p ${APP_PORT}; done`
          const image = guestImageOf(guestImages, DB_IMAGE)
          const of = ['--network=none', '--name=app-a', '--entrypoint=sh', image, '-c', serve]
          await docker(['run', '--detach', ...of], engine.env)
          const state = ['inspect', '--format', '{{.State.Pid}}', 'app-a']
          const pid = Number(await docker(state, engine.env))
          await engine.routeApp({ pid, ip: '127.0.0.1', port: APP_PORT }, on)
        },
      })
      assert.ok(captured.kind === 'captured', JSON.stringify(captured))
      scope.defer(captured.dispose)
      const { captureMs, stepMs, imageSource, imageStages } = captures.at(-1) ?? {}
      t.diagnostic(JSON.stringify({ imageSource, captureMs, stepMs, imageStages }))
      return { ...captured, imageSource }
    }
    const loaded = await capture()
    assert.deepEqual(loaded.imageSource, { kind: 'loaded' })
    while (builds.length === 0) await new Promise(resolve => setTimeout(resolve, 100))
    assert.equal(builds[0]?.['outcome'], 'built')
    const layersDir = join(shared.scratchBaseDir, 'layers')
    const [layer = '', ...others] = readdirSync(layersDir).filter(name => !name.endsWith('.lock'))
    assert.deepEqual(others, [])
    const { size, blocks } = statSync(join(layersDir, layer, 'layer.qcow2'))
    t.diagnostic(`built in ${builds[0]?.['buildMs']} ms, ${size} bytes, ${blocks * 512} on disk`)
    await loaded.dispose()

    const { template, imageSource, dispose } = await capture()
    assert.deepEqual(imageSource, { kind: 'layer' })
    assert.deepEqual(refused, [])
    const restored = await restoreClone({
      ports,
      template,
      binding,
      forkId: labForkIds.of('f1'),
      target,
      signal,
    })
    assert.ok(restored.kind === 'restored', JSON.stringify(restored))
    scope.defer(restored.clone.dispose)
    const clone = await openCloneIngress(await restored.clone.gate(signal), signal)
    assert.equal((await (await fetch(clone.appOrigin)).text()).trim(), expected)
    await clone.dispose()
    await dispose()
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
    const { ports, agentKey, left, record } = await hostPorts(scope)
    const guest = {
      shape: kvmGuestShape(ports.host.arch, { cpus: 1, memoryMiB: 512 }),
      ...VM_GUEST_PORTS,
      agentKey: randomBytes(32), // not the guest's: its replies never verify
    }
    const binding = { s0Epoch: 'epoch-1', s0State: testS0State('digest-1') }
    const input = { ports, guest, binding, images: [], cachedImages: [], bringUpS0 }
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
    const { host } = ports
    const altered = { ...host, guestImage: { ...host.guestImage, sha256: '0'.repeat(64) } }
    const refused = await captureTemplate({
      ...{ ...input, target, ports: { ...ports, host: altered }, signal: scope.signal },
    })
    assert.ok(refused.kind === 'cold_docker_only')
    assert.match(refused.detail, /guest image .* SHA-256/, 'altered bytes are never booted')
    assert.deepEqual(left(), [])
    assert.equal(record(), null)
  },
)

/** Counts the notes of its SQLite file beside one uploaded file; `POST` adds a note and rewrites the upload. */
const SQLITE_APP = `
import http.server, os, sqlite3
def db(): return sqlite3.connect(os.environ["DB_FILE"])
class App(http.server.BaseHTTPRequestHandler):
    def answer(self):
        with db() as c: rows = c.execute("SELECT count(*) FROM notes").fetchone()[0]
        body = ("%d %s" % (rows, open("/uploads/seed").read())).encode()
        self.send_response(200); self.send_header("content-length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def do_GET(self): self.answer()
    def do_POST(self):
        with db() as c: c.execute("INSERT INTO notes (body) VALUES ('probe')")
        open("/uploads/seed", "w").write("changed"); self.answer()
if not os.path.exists(os.environ["DB_FILE"]):
    with db() as c: c.executescript("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT); INSERT INTO notes (body) VALUES ('first')")
    open("/uploads/seed", "w").write("seed")
http.server.ThreadingHTTPServer(("0.0.0.0", 3000), App).serve_forever()
`

for (const [where, dbFile] of [
  ['on a volume', '/data/app.db'],
  ['on its own rootfs', '/srv/app.db'],
] as const)
  test(
    `an attached app with SQLite ${where} and a mounted directory is cloned whole`,
    { skip: REQUIRE_KVM ? false : 'KOVO_REQUIRE_KVM_TESTS is not set' },
    async t => {
      await provisionedCloningHost(t.signal)
      const cold = published(t, 'lab.fork.snapshot_cold_docker_only')
      const served = published(t, 'lab.fork.vm_clone_served')
      const runId = `vmsqlite-${process.pid}-${Date.now().toString(36)}`
      const label = ['--label', `dev.kovo.test=${runId}`]
      const dir = mkdtempSync(join(VM_CACHE, 'app-'))
      const image = `kovo-vm-sqlite-app:${runId}`
      const [uploads, data, net] = [`${runId}-uploads`, `${runId}-data`, `${runId}-net`]
      t.after(async () => {
        await docker(['rm', '--force', runId]).catch(() => '')
        await docker(['volume', 'rm', '--force', uploads, data])
        await docker(['network', 'rm', net]).catch(() => '')
        await docker(['image', 'rm', '--force', image]).catch(() => '')
        rmSync(dir, { recursive: true, force: true })
      })
      mkdirSync(join(dir, 'context'))
      writeFileSync(join(dir, 'context', 'app.py'), SQLITE_APP)
      const own = 'mkdir /data /uploads && chown 1000:1000 /data /uploads /srv'
      const from = `FROM alpine:3.24.0\nRUN apk add --no-cache python3 sqlite && ${own}\nCOPY --chmod=644 app.py /\n`
      writeFileSync(join(dir, 'context', 'Dockerfile'), from)
      await docker(['build', '--quiet', '--tag', image, join(dir, 'context')])
      await docker(['network', 'create', ...label, net])
      await docker([
        ...['run', '--detach', '--name', runId, ...label, '--network', net],
        ...['--label', `com.docker.compose.project=${runId}`],
        ...[
          '--label',
          'com.docker.compose.service=web',
          '--label',
          'com.docker.compose.oneoff=False',
        ],
        ...['--user', '1000:1000', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges'],
        ...['--memory', '256m', '--publish', '127.0.0.1::3000', '--env', `DB_FILE=${dbFile}`],
        ...['--volume', `${uploads}:/uploads`],
        ...(dbFile.startsWith('/data/') ? ['--volume', `${data}:/data`] : []),
        ...[image, 'python3', '/app.py'],
      ])
      const published3000 = await docker(['port', runId, '3000/tcp']).catch(async () =>
        assert.fail((await exec('docker', ['logs', runId])).stderr),
      )
      const origin = `http://${published3000}`
      const ask = async (at: string, method = 'GET') => (await fetch(at, { method })).text()
      while ((await ask(origin).catch(() => '')) !== '1 seed')
        await new Promise(resolve => setTimeout(resolve, 100))

      const engine: DockerRunner = (argv, signal, role) =>
        runEngineArgv(argv, signal, role ?? 'lab', process.env)
      const run: DbPlantExecutor = {
        run: (argv, signal) => engine([...argv], signal),
        listSqliteFiles: listDockerSqliteFiles,
        readSession: { kind: 'startup_one_shot' },
      }
      const stateDir = join(dir, 'state')
      const router = hostAttachForks({
        ...{ docker: engine, exec: run, env: process.env, healthTimeoutMs: 60_000 },
        ...{ s0: new S0Ledger(), relayImage: { kind: 'lab_proxy_default' } },
        ...{ fsSentinelFor: () => undefined, watchForkSensors: async () => async () => undefined },
        discover: (at, signal, peers) => discoverAttachLiveDbs(run, at, signal, peers),
        supervisor: new ContainerSupervisor({ docker: engine, stateDir, ownerPid: process.pid }),
        snapshots: hostForkSnapshots(VM_CACHE)(NO_RUN_RELAYS),
      })
      t.after(() => router.disposeAll())
      const port = router.portFor(runId, origin)
      const open = async () => {
        const out = await port.fork(t.signal, FRESH_STATE)
        return out.kind === 'forked' ? out.fork : assert.fail(JSON.stringify(out))
      }
      const [a, b] = [await open(), await open()]
      assert.deepEqual(cold, [])
      assert.deepEqual([a.entropy.kind, b.entropy.kind], ['template_clone', 'template_clone'])
      assert.deepEqual([await ask(a.origin), await ask(b.origin)], ['1 seed', '1 seed'])
      assert.equal(await ask(a.origin, 'POST'), '2 changed')
      assert.deepEqual([await ask(b.origin), await ask(origin)], ['1 seed', '1 seed'])
      await a.dispose()
      const next = await open()
      assert.equal(await ask(next.origin), '1 seed')
      const digests = await Promise.all(
        [b, next].map(async fork => {
          const db = labForkDbSnapshots(fork)
          const read = db.kind === 'bound' ? await db.digestScope(t.signal) : assert.fail(db.reason)
          return read.kind === 'attested' ? read.digest : assert.fail(JSON.stringify(read))
        }),
      )
      assert.equal(new Set(digests).size, 1)
      assert.ok(served.length >= 3)
      await router.disposeRun(runId)
      const ours = `label=dev.kovo.run=${runId}`
      for (const listing of [
        ['ps', '--all'],
        ['volume', 'ls'],
        ['network', 'ls'],
      ])
        assert.equal(await docker([...listing, '--quiet', '--filter', ours]), '', listing.join(' '))
      assert.equal(readLabRunRecord(stateDir, runId), null)
    },
  )
