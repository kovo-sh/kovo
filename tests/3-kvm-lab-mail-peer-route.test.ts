/**
 * An attached stack whose app dials sidecars the operator's sensors descriptor attests (`bridgePeers`), cloned from VM
 * snapshots instead of booted cold:
 *
 *   (1) `$0`, no Docker, no KVM: what each of three peers becomes in a clone, and what still keeps the run cold;
 *   (2) with `KOVO_REQUIRE_KVM_TESTS=1`, the real thing: production's own route, a real guest, and an app that sends mail
 *       from inside its clones. A missing `/dev/kvm`, Docker or image FAILS it.
 *
 * @landing-docker-images alpine:3.24.0 node:24-bookworm-slim
 * @landing-requires-kvm
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { TestContext } from 'node:test'
import { promisify } from 'node:util'
import { LAB_EXT_DIR, LAB_EXT_PIPES } from '../packages/cli/src/lab-ext.mjs'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { runEngineArgv } from '../src/server/runtime/lab/container-engine-runner.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { labExtServicesBinding } from '../src/server/runtime/lab/lab-ext-binding.ts'
import { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import { discoverAttachLiveDbs } from '../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import { eligibleOn, hostForkSnapshots } from '../src/server/runtime/lab/lab-fork-snapshot-host.ts'
import type { RunRelayLookup } from '../src/server/runtime/lab/lab-fork-snapshot-host.ts'
import type { SnapshotCandidate } from '../src/server/runtime/lab/lab-fork-snapshot.ts'
import { LabRunExtServices } from '../src/server/runtime/lab/lab-run-ext-services.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { VM_GUEST_RELAY_PORTS } from '../src/server/runtime/lab/vm/vm-clone-relays.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { attachedSqliteLab } from './helpers/attached-sqlite-lab.ts'
import { FRESH_STATE, hostAttachForks } from './helpers/fork-db-ports.ts'
import { VM_HOST, scratch } from './helpers/scripted-qemu.ts'
import {
  NO_RUN_RELAYS,
  appNetworkOf,
  peerOn,
  REQUIRE_KVM,
  VM_CACHE,
  peerRouteOf,
  provisionedCloningHost,
  published,
  routedBy,
} from './helpers/vm-host-artifacts.ts'
import { strangerOwned } from './helpers/owner-labels.ts'
import { listDockerSqliteFiles } from '../src/server/lab-proxy.ts'
import { unwatchedForks } from './helpers/fork-sensor-watch.ts'

const exec = promisify(execFile)

describe('three attested sidecars beside the target', () => {
  const NETWORK_ID = '0123456789ab'.padEnd(64, 'f')
  const BRIDGE = 'br-0123456789ab'
  const HOST = { kind: 'cloning_host', vm: VM_HOST, agentKey: Buffer.alloc(32, 7) } as const
  const [MAIL, OOB, FRONT] = ['a', 'b', 'c'].map(c => c.repeat(64)) as [string, string, string]
  const names = { [MAIL]: 'app-a-lab-mail-1', [OOB]: 'app-a-oob-1', [FRONT]: 'app-a-ext-1' }
  const aliases = { [MAIL]: ['lab-mail'], [OOB]: ['oob-relay'], [FRONT]: ['mock-smtp'] }

  /** `app-a` beside its own mail catcher, an idle canary relay, and the front of external services in `front`. */
  async function lab(t: TestContext) {
    const [oob, front] = [scratch(t), scratch(t)]
    const seen: SnapshotCandidate[] = []
    const attached = await attachedSqliteLab(t, 'run-p61', (_req, res) => void res.end('ok'), {
      engine: { capture: () => assert.fail('no VM'), restore: () => assert.fail('no VM') },
      eligibilityOf: async candidate => {
        seen.push(candidate)
        return { kind: 'cold_docker_only', detail: 'scripted' }
      },
    })
    const forked = await attached.port.fork(AbortSignal.timeout(10_000), FRESH_STATE)
    assert.equal(forked.kind, 'forked')
    const base = seen[0] ?? assert.fail('the coordinator asked for no eligibility')
    const doc = (Id: string, ip: string, port: string, mounts: readonly object[]) => ({
      ...{ Id, Config: { ExposedPorts: { [port]: {} } }, Mounts: mounts },
      NetworkSettings: {
        Ports: {},
        Networks: { app: { NetworkID: appNetworkOf(base), IPAddress: ip } },
      },
    })
    const bind = (Source: string, Destination: string) => ({ Type: 'bind', Source, Destination })
    const docs: Record<string, object> = {
      [MAIL]: doc(MAIL, '10.89.0.7', '1025/tcp', []),
      [OOB]: doc(OOB, '10.89.0.8', '8080/tcp', [bind(oob, '/run/oob')]),
      [FRONT]: doc(FRONT, '10.89.0.9', '2525/tcp', [bind(front, LAB_EXT_DIR)]),
    }
    /** The run's candidate, on an engine that answers for `network` and each peer. */
    const candidateOf = (network: () => object, changed: Record<string, object> = {}) => {
      const { live } = base.io
      const run = async (argv: readonly string[]): Promise<string> =>
        JSON.stringify(argv[0] === 'network' ? network() : { ...docs, ...changed }[argv.at(-1)!])
      const peers = [MAIL, OOB, FRONT].map(container =>
        peerOn(base, {
          ...{ container, name: names[container]!, aliases: aliases[container]! },
          attestedBy: 'sensors_descriptor',
        }),
      )
      return {
        ...{ ...base, env: {} },
        io: { ...base.io, live: { ...live, exec: { ...live.exec, run } } },
        peers,
      }
    }
    return { candidateOf, front, doc, bind }
  }
  const bridge = (): object => ({ Id: NETWORK_ID, Driver: 'bridge' })
  const onThisHost = () => ({ [BRIDGE]: [] })
  const services = (servesSocketsIn: (dir: string) => boolean): RunRelayLookup['extServices'] => ({
    extHostFor: () => ({ openCloneScope: () => assert.fail('nothing is cloned') }),
    servesSocketsIn: (_runId, dir) => servesSocketsIn(dir),
    bindClone: () => assert.fail('nothing is cloned'),
  })

  it('are no loss to a clone: relayed, idle, and served by the clone itself', async t => {
    const { candidateOf, front } = await lab(t)
    const candidate = candidateOf(bridge)
    const peerRoute = await peerRouteOf(candidate, onThisHost)
    assert.deepEqual(peerRoute, { kind: 'live_bridge_relay' })
    const extServices = services(dir => dir === front)
    const out = await eligibleOn(HOST, candidate, {
      ...{ ...NO_RUN_RELAYS, ...routedBy(candidate, peerRoute), extServices },
    })
    assert.ok(out.kind === 'eligible', JSON.stringify(out))
    const { relayed } = out.plan
    assert.ok(relayed.kind === 'run_services' && relayed.ext !== null)
    const live = [
      { networkName: appNetworkOf(candidate), name: names[MAIL], ip: '10.89.0.7', port: 1025 },
    ]
    assert.deepEqual(relayed.peers, live, "the run's shared inbox is relayed to no clone")
  })

  it('keep the run cold where this host is not on their bridge', async t => {
    const { candidateOf } = await lab(t)
    const unresolved = published(t, 'lab.fork.snapshot_peer_unresolved')
    const none = { kind: 'none' }
    const elsewhere = () => ({ 'br-ffffffffffff': [], docker0: [] })
    assert.deepEqual(await peerRouteOf(candidateOf(bridge), elsewhere), none, 'a rootless engine')
    assert.equal(unresolved.length, 0)
    for (const network of [
      () => ({ Id: NETWORK_ID, Driver: 'overlay' }),
      () => ({ Id: 'short', Driver: 'bridge' }),
      () => assert.fail('scripted'),
    ])
      assert.deepEqual(await peerRouteOf(candidateOf(network), onThisHost), none)
    assert.equal(unresolved.length, 3, 'each says why')
    assert.deepEqual(await eligibleOn(HOST, candidateOf(bridge), NO_RUN_RELAYS), {
      kind: 'cold_docker_only',
      detail: `bridged_peer: ${names[MAIL]} (no bridge route to guest)`,
    })
  })

  it('keep the run cold when any one of them cannot be stood in for', async t => {
    const { candidateOf, front, doc, bind } = await lab(t)
    const ours = services(dir => dir === front)
    const volume = { ...bind(front, LAB_EXT_DIR), Type: 'volume' }
    const [far, udp] = [
      doc(MAIL, '203.0.114.7', '1025/tcp', []),
      doc(MAIL, '10.89.0.7', '53/udp', []),
    ]
    const [notOurs, noBind] = [
      `this run does not serve the sockets in its ${LAB_EXT_DIR}`,
      `${LAB_EXT_DIR} is not one bind mount`,
    ]
    const cases: readonly (readonly [string, Record<string, object>, typeof ours, string])[] = [
      [MAIL, { [MAIL]: far }, ours, 'peer IP 203.0.114.7 is not a private or TEST-NET address'],
      [MAIL, { [MAIL]: udp }, ours, 'declares no TCP port'],
      [FRONT, {}, services(() => false), notOurs],
      [FRONT, { [FRONT]: doc(FRONT, '10.89.0.9', '2525/tcp', [volume]) }, ours, noBind],
    ]
    for (const [lost, changed, extServices, why] of cases) {
      const candidate = candidateOf(bridge, changed)
      const routed = routedBy(candidate, { kind: 'live_bridge_relay' })
      const out = await eligibleOn(HOST, candidate, { ...NO_RUN_RELAYS, ...routed, extServices })
      const detail = `bridged_peer: ${names[lost]} (${why})`
      assert.deepEqual(out, { kind: 'cold_docker_only', detail })
    }
  })

  it('have a front for every external service a clone has a stream of', () => {
    const streams = LAB_EXT_PIPES.map(({ socket }) => socket.replace('.sock', ''))
    for (const stream of streams) assert.ok(Object.hasOwn(VM_GUEST_RELAY_PORTS, stream), stream)
  })
})

/** Counts its notes, and answers `/mail/<host>/<port>/<to>` with what sending one mail there said. */
const APP = `
import http.server, os, smtplib, sqlite3
def notes():
    with sqlite3.connect("/data/app.db") as c: return c.execute("SELECT count(*) FROM notes").fetchone()[0]
class App(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        status, body = 200, str(notes())
        if self.path.startswith("/mail/"):
            host, port, to = self.path.split("/")[2:]
            try:
                with smtplib.SMTP(host, int(port), timeout=10) as s: s.sendmail("app@example.test", [to], "Subject: reset\\n\\nhi")
                body = "sent"
            except Exception as e: status, body = 502, repr(e)
        raw = body.encode()
        self.send_response(status); self.send_header("content-length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
with sqlite3.connect("/data/app.db") as c:
    c.executescript("CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY); INSERT INTO notes DEFAULT VALUES")
http.server.ThreadingHTTPServer(("0.0.0.0", 3000), App).serve_forever()
`
/** The stack's own mail catcher: prints each recipient. */
const CATCHER = `
import socketserver
class Mail(socketserver.StreamRequestHandler):
    def handle(self):
        say = lambda line: self.wfile.write(line + b"\\r\\n")
        say(b"220 lab-mail")
        while (line := self.rfile.readline()):
            verb = line[:4].upper()
            if verb == b"RCPT": print(line.decode().strip(), flush=True)
            if verb == b"DATA":
                say(b"354 go")
                while self.rfile.readline() != b".\\r\\n": pass
            say(b"221 bye" if verb == b"QUIT" else b"250 ok")
            if verb == b"QUIT": return
socketserver.ThreadingTCPServer(("0.0.0.0", 1025), Mail).serve_forever()
`

it(
  'an attached app sends mail from inside its clones, through each kind of peer',
  { skip: REQUIRE_KVM ? false : 'KOVO_REQUIRE_KVM_TESTS is not set' },
  async t => {
    await provisionedCloningHost(t.signal)
    const docker = async (...args: string[]) => (await exec('docker', args)).stdout.trim()
    const cold = published(t, 'lab.fork.snapshot_cold_docker_only')
    const runId = `p613-${process.pid}-${Date.now().toString(36)}`
    const dir = mkdtempSync(join(VM_CACHE, 'app-'))
    const sockets = mkdtempSync('/var/tmp/kvp-')
    const [image, net, data] = [`kovo-p613:${runId}`, `${runId}-net`, `${runId}-data`]
    const [mail, oob, front] = [`${runId}-mail`, `${runId}-oob`, `${runId}-front`]
    const extServices = new LabRunExtServices()
    t.after(async () => {
      await extServices.releaseAll() // it writes its last state to `dir`
      await docker('rm', '--force', runId, mail, oob, front).catch(() => '')
      await docker('volume', 'rm', '--force', data)
      await docker('network', 'rm', net).catch(() => '')
      await docker('image', 'rm', '--force', image).catch(() => '')
      for (const path of [dir, sockets]) rmSync(path, { recursive: true, force: true })
    })
    const [context, oobDir, extDir] = [join(dir, 'context'), join(sockets, 'o'), join(sockets, 'e')]
    for (const path of [context, oobDir, extDir]) mkdirSync(path)
    chmodSync(extDir, 0o711) // whatever the umask
    writeFileSync(join(context, 'app.py'), APP)
    writeFileSync(join(context, 'mail.py'), CATCHER)
    const own = 'mkdir /data && chown 1000:1000 /data'
    const from = `FROM alpine:3.24.0\nRUN apk add --no-cache python3 sqlite && ${own}\nCOPY --chmod=644 *.py /\n`
    writeFileSync(join(context, 'Dockerfile'), from)
    await docker('build', '--quiet', '--tag', image, context)
    await docker('network', 'create', ...strangerOwned, net)
    await docker('volume', 'create', ...strangerOwned, data)
    const hardened = [
      ...['--user', '1000:1000', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges'],
      ...['--memory', '256m', '--network', net],
    ]
    const sidecar = (name: string, alias: string, ...rest: string[]) =>
      docker(
        ...['run', '--detach', ...strangerOwned, '--name', name, '--network-alias', alias],
        ...[...hardened, ...rest],
      )
    const peers = await Promise.all([
      sidecar(mail, 'lab-mail', '--expose', '1025', image, 'python3', '/mail.py'),
      sidecar(oob, 'oob-relay', '--volume', `${oobDir}:/run/oob`, image, 'sleep', 'infinity'),
      sidecar(
        front,
        'mock-smtp',
        '--volume',
        `${extDir}:${LAB_EXT_DIR}:ro`,
        image,
        'sleep',
        'infinity',
      ),
    ])
    await docker(
      ...['run', '--detach', ...strangerOwned, '--name', runId, ...hardened],
      ...['--volume', `${data}:/data`],
      ...['--label', `com.docker.compose.project=${runId}`],
      ...[
        '--label',
        'com.docker.compose.service=web',
        '--label',
        'com.docker.compose.oneoff=False',
      ],
      ...[
        '--publish',
        '127.0.0.1::3000',
        '--env',
        'DB_FILE=/data/app.db',
        image,
        'python3',
        '/app.py',
      ],
    )
    const origin = `http://${await docker('port', runId, '3000/tcp')}`
    const ask = async (at: string, path = '/') => (await fetch(at + path)).text()
    while ((await ask(origin).catch(() => '')) !== '1')
      await new Promise(resolve => setTimeout(resolve, 100))

    const host = await LabExternalServicesHost.create(
      { issuer: 'http://mock-idp:8080', tokenLifetimeSec: 600, captureBudgetBytes: 1 << 20 },
      {
        ...{ statePath: join(dir, 'ext.json'), socketDir: extDir },
        ...{ loopback: 'enabled', nowMs: () => Date.now() },
      },
    )
    const endpoints = await host.start()
    const engine: DockerRunner = (argv, signal, role) =>
      runEngineArgv(argv, signal, role ?? 'lab', process.env)
    const close = (): Promise<void> => host.close()
    await extServices.bind(
      runId,
      labExtServicesBinding({ host, endpoints, signal: t.signal, close }),
      {
        ...{ containers: [], fsSentinelRoots: [], attachDbWireJournal: () => () => {} },
        docker: engine,
      },
    )
    const run: DbPlantExecutor = {
      run: (argv, signal) => engine([...argv], signal),
      listSqliteFiles: listDockerSqliteFiles,
      readSession: { kind: 'startup_one_shot' },
    }
    const stateDir = join(dir, 'state')
    const router = hostAttachForks({
      ...{ docker: engine, exec: run, env: process.env, healthTimeoutMs: 60_000 },
      ...{ s0: new S0Ledger(), relayImage: { kind: 'lab_proxy_default' } },
      ...{ fsSentinelFor: () => undefined, watchForkSensors: unwatchedForks },
      discover: (at, signal, attested) => discoverAttachLiveDbs(run, at, signal, attested),
      supervisor: new ContainerSupervisor({ docker: engine, stateDir, ownerPid: process.pid }),
      // The route to the peers is production's own finding.
      snapshots: hostForkSnapshots(VM_CACHE)({ sinkholeIpFor: () => undefined, extServices }),
    })
    t.after(() => router.disposeAll())
    router.attestBridgePeers(runId, new Set(peers))
    const port = router.portFor(runId, origin)
    const open = async () => {
      const out = await port.fork(t.signal, FRESH_STATE)
      return out.kind === 'forked' ? out.fork : assert.fail(JSON.stringify(out))
    }
    const [a, b] = [await open(), await open()]
    assert.deepEqual(cold, [])
    assert.deepEqual([a.entropy.kind, b.entropy.kind], ['template_clone', 'template_clone'])

    for (const [fork, who] of [
      [a, 'f1'],
      [b, 'f2'],
    ] as const) {
      assert.equal(await ask(fork.origin, `/mail/lab-mail/1025/${who}@example.test`), 'sent')
      assert.equal(await ask(fork.origin, `/mail/mock-smtp/2525/${who}@example.test`), 'sent')
      // An idle relay has no stand-in.
      assert.match(await ask(fork.origin, `/mail/oob-relay/8080/${who}@example.test`), /gaierror/)
    }
    const caught = await docker('logs', mail)
    for (const who of ['f1', 'f2']) assert.ok(caught.includes(`${who}@example.test`), caught)
    for (const [fork, who, other] of [
      [a, 'f1', 'f2'],
      [b, 'f2', 'f1'],
    ] as const) {
      const planes = extServices.planeCapturesForClone(runId, `vm-fork:${fork.forkId}`)
      const { smtp } = planes.kind === 'bound' ? planes.port : assert.fail(planes.reason)
      assert.equal(smtp.list({ to: `${who}@example.test` }).length, 1, who)
      assert.equal(smtp.list({ to: `${other}@example.test` }).length, 0, `${who} sees ${other}`)
      assert.equal(
        host.smtp.list({ to: `${who}@example.test` }).length,
        0,
        'never the shared inbox',
      )
    }
    await router.disposeRun(runId)
  },
)
