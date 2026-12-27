/**
 * What used to keep a VM template capture from running a real target's stack (`$0`, no KVM):
 *
 *   (1) an image the guest's engine loads under another ref than the host's: every guest container runs the loaded one;
 *   (2) a named volume holding `0600` entries of another uid: one reader may be root, in exactly one shape;
 *   (3) a live peer the operator's sensors descriptor attests: relayed only to its own bridge address and ports, and only
 *       where a guest is routed to its relays.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { connect } from 'node:net'
import type { Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { describe, it } from 'node:test'
import type { TestContext } from 'node:test'
import { promisify } from 'node:util'
import { RunScope } from '../src/server/core/fx/run-scope.ts'
import { LAB_PROXY_IMAGE_DEFAULT } from '../src/server/lab-proxy.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import type { PgForkBridgePeer } from '../src/server/runtime/lab/lab-fork-pg-peers.ts'
import { eligibleOn } from '../src/server/runtime/lab/lab-fork-snapshot-host.ts'
import type { GuestPeerRoute } from '../src/server/runtime/lab/lab-fork-snapshot-host.ts'
import {
  runOnGuestImage,
  volumeReaderArgv,
} from '../src/server/runtime/lab/lab-fork-snapshot-pod.ts'
import type { SnapshotCandidate } from '../src/server/runtime/lab/lab-fork-snapshot.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import type { SandboxRuleRole } from '../src/server/runtime/lab/sandbox-rule.ts'
import {
  VM_GUEST_RELAY_IP,
  VM_GUEST_RELAY_PORTS,
  openCloneRelays,
} from '../src/server/runtime/lab/vm/vm-clone-relays.ts'
import type { ClonePeerTarget } from '../src/server/runtime/lab/vm/vm-clone-relays.ts'
import { guestImageOf, stageImagesIntoGuest } from '../src/server/runtime/lab/vm/vm-image-stage.ts'
import { attachedSqliteLab } from './helpers/attached-sqlite-lab.ts'
import { FRESH_STATE } from './helpers/fork-db-ports.ts'
import { NO_RUN_RELAYS } from './helpers/vm-host-artifacts.ts'

const exec = promisify(execFile)
const HOST_ID = `sha256:${'a'.repeat(64)}`
const GUEST_ID = `sha256:${'b'.repeat(64)}`

function scratch(t: TestContext, base = tmpdir()): string {
  const dir = mkdtempSync(join(base, 'kvc-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

describe('an image the guest loads under a ref of its own', () => {
  /** Two engines behind one `docker` shim: `save` writes the ref it was asked for, `load` prints `answers[ref]`. */
  async function staged(t: TestContext, answers: Readonly<Record<string, string>>) {
    // Image archives may not live under the RAM-backed /tmp.
    const dir = scratch(t, '/var/tmp')
    const [bin, log] = [join(dir, 'bin'), join(dir, 'log')]
    mkdirSync(bin)
    writeFileSync(join(dir, 'answers.json'), JSON.stringify(answers))
    writeFileSync(
      join(bin, 'docker'),
      `#!${process.execPath}
const fs = require('fs'), [, verb, , archive, ...images] = process.argv.slice(2)
fs.appendFileSync(${JSON.stringify(log)}, process.env.DOCKER_HOST + ' ' + [verb, ...images].join(' ') + '\\n')
if (verb === 'save') fs.writeFileSync(archive, images.join('\\n'))
else process.stdout.write(JSON.parse(fs.readFileSync(${JSON.stringify(join(dir, 'answers.json'))}))[fs.readFileSync(archive, 'utf8')])
`,
      { mode: 0o755 },
    )
    const env = (engine: string) => ({
      PATH: `${bin}${delimiter}${process.env.PATH ?? ''}`,
      DOCKER_HOST: `unix:///run/${engine}.sock`,
    })
    const images = [...Object.keys(answers), ...Object.keys(answers)]
    const map = await stageImagesIntoGuest({
      ...{ images, guest: { env: env('guest') }, hostEnv: env('host'), scratchDir: dir },
      signal: AbortSignal.timeout(30_000),
    })
    assert.equal(existsSync(join(dir, 'image.tar')), false)
    return { map, calls: readFileSync(log, 'utf8').trim().split('\n') }
  }

  it('maps each host ref to what the guest engine says it loaded, once per image', async t => {
    const { map, calls } = await staged(t, {
      [HOST_ID]: `Loaded image ID: ${GUEST_ID}\n`,
      'app-1-db:16': 'Loaded image: localhost/app-1-db:16\n',
    })
    assert.deepEqual(
      [...map],
      [
        [HOST_ID, GUEST_ID],
        ['app-1-db:16', 'localhost/app-1-db:16'],
      ],
    )
    assert.deepEqual(calls, [
      `unix:///run/host.sock save ${HOST_ID}`,
      'unix:///run/guest.sock load',
      'unix:///run/host.sock save app-1-db:16',
      'unix:///run/guest.sock load',
    ])
    assert.throws(() => guestImageOf(map, 'app-2:1'), /never staged/)
  })

  it('refuses a load that names no image, or several', async t => {
    for (const output of [
      '',
      'Loaded image: \n',
      'done\n',
      `Loaded image ID: ${GUEST_ID}\nLoaded image: app-1:1\n`,
    ])
      await assert.rejects(staged(t, { [HOST_ID]: output }), /not one image/, output)
    // The same image said twice is still one.
    const twice = `Loaded image: app-1:1\n`.repeat(2)
    assert.equal((await staged(t, { [HOST_ID]: twice })).map.get(HOST_ID), 'app-1:1')
  })

  it('replaces the image of a run and no other word that equals it', () => {
    const images = new Map([[HOST_ID, GUEST_ID]])
    const run = (image: string): string[] => [
      ...['run', '--detach', '--name', 'app', '--network', 'kovo-lab-forknet-1'],
      ...['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--user', '1000:1000'],
      ...['--label', HOST_ID, '--env', `IMAGE=${HOST_ID}`, '--entrypoint', HOST_ID],
      ...[image, 'serve', HOST_ID],
    ]
    assert.deepEqual(runOnGuestImage(run(HOST_ID), HOST_ID, images), run(GUEST_ID))
    assert.throws(() => runOnGuestImage(run('app-2:1'), HOST_ID, images), /runs app-2:1/)
    assert.throws(() => runOnGuestImage(run(HOST_ID), HOST_ID, new Map()), /never staged/)
  })
})

describe('the reader of a live volume', () => {
  const VOLUME = 'app-1_secrets'
  const reader = (image = 'relay:1', volume = VOLUME, name = 'kovo-lab-volread-1') =>
    volumeReaderArgv(
      { volume, mountedAt: '/kovo-from', entry: '.' },
      { image, name, labels: ['--label', 'dev.kovo.lab=1'] },
    )
  const admits = (argv: readonly string[], role: SandboxRuleRole = 'lab'): boolean => {
    try {
      return assertSandboxRuleArgv(argv, role) === 'run'
    } catch {
      return false
    }
  }
  /** `argv` with the flag `at` (and its value) replaced by `by`. */
  const swap = (at: string, width: 1 | 2, ...by: string[]): string[] => {
    const argv = reader()
    assert.ok(argv.includes(at), at)
    return argv.toSpliced(argv.indexOf(at), width, ...by)
  }

  it('is root with DAC_READ_SEARCH alone, over readonly named volumes', () => {
    const argv = reader()
    assert.equal(assertSandboxRuleArgv(argv, 'lab'), 'run')
    for (const [flag, value] of [
      ['--user', '0:0'],
      ['--cap-drop', 'ALL'],
      ['--cap-add', 'DAC_READ_SEARCH'],
      ['--network', 'none'],
      ['--security-opt', 'no-new-privileges'],
      ['--mount', `type=volume,source=${VOLUME},target=/kovo-from,readonly`],
    ] as const)
      assert.equal(argv[argv.indexOf(flag) + 1], value, flag)
    for (const flag of ['--rm', '--read-only']) assert.ok(argv.includes(flag), flag)
  })

  it('is admitted in no other shape', () => {
    const mount = (value: string): string[] => swap('--mount', 2, '--mount', value)
    const added = (...flags: string[]): string[] => swap('--rm', 1, '--rm', ...flags)
    const volume = `type=volume,source=${VOLUME},target=/kovo-from`
    const refused: Readonly<Record<string, string[]>> = {
      'a writable volume': mount(volume),
      'readonly=false': mount(`${volume},readonly=false`),
      'a bind': mount('type=bind,source=/srv/data,target=/kovo-from,readonly'),
      'a path for a volume': mount('type=volume,source=/srv/data,target=/kovo-from,readonly'),
      'a volume mounted nowhere': mount(`type=volume,source=${VOLUME},readonly`),
      'a subpath of a volume': mount(`${volume},readonly,volume-subpath=d`),
      'an anonymous volume': mount('type=volume,target=/kovo-from,readonly'),
      'a tmpfs': mount('type=tmpfs,target=/kovo-from,readonly'),
      'no mount': swap('--mount', 2),
      'a second, writable mount': added('--mount', 'type=volume,source=other,target=/w'),
      '--volume': added('--volume', 'other:/w:ro'),
      '--volumes-from': added('--volumes-from', 'app:ro'),
      '--tmpfs': added('--tmpfs', '/w'),
      'a bridge': swap('--network', 2, '--network', 'bridge'),
      'a second network': added('--network', 'kovo-lab-forknet-1'),
      'a writable rootfs': swap('--read-only', 1),
      '--read-only=false': swap('--read-only', 1, '--read-only=false'),
      'no --rm': swap('--rm', 1),
      '--rm=false': swap('--rm', 1, '--rm=false'),
      '--detach': added('--detach'),
      'no cap-drop': swap('--cap-drop', 2),
      'no no-new-privileges': swap('--security-opt', 2),
      DAC_OVERRIDE: swap('--cap-add', 2, '--cap-add', 'DAC_OVERRIDE'),
      SYS_ADMIN: swap('--cap-add', 2, '--cap-add', 'SYS_ADMIN'),
      'a second capability': added('--cap-add', 'SYS_ADMIN'),
      'root without the capability': swap('--cap-add', 2),
      'the capability without root': swap('--user', 2, '--user', '1000:1000'),
      'a named root': swap('--user', 2, '--user', 'root'),
      'root in a second --user': added('--user', '1000:1000'),
      create: reader().with(0, 'create'),
    }
    for (const [what, argv] of Object.entries(refused)) assert.equal(admits(argv), false, what)
    for (const role of ['relay', 'worker'] as const)
      assert.equal(admits(reader(), role), false, role)
  })

  it('reads a 0600 file of root, which the fork user then owns', async t => {
    const image = LAB_PROXY_IMAGE_DEFAULT
    try {
      await exec('docker', ['image', 'inspect', image])
    } catch {
      return t.skip(`no Docker engine with ${image}`)
    }
    const [from, to] = [`kvc-from-${process.pid}`, `kvc-to-${process.pid}`]
    t.after(() => exec('docker', ['volume', 'rm', '--force', from, to]))
    const hardened = [
      '--rm',
      '--network=none',
      '--cap-drop=ALL',
      '--security-opt=no-new-privileges',
    ]
    const sh = (volume: string, user: string, script: string) =>
      exec('docker', [
        ...[
          'run',
          ...hardened,
          '--user',
          user,
          '--mount',
          `type=volume,source=${volume},target=/v`,
        ],
        ...['--entrypoint', 'sh', image, '-c', script],
      ])
    await sh(from, '0:0', 'umask 077; mkdir /v/d; echo benign > /v/d/key')
    await sh(to, '0:0', 'chmod 777 /v')
    await assert.rejects(sh(from, '1000:1000', 'cat /v/d/key'), /Permission denied/)
    const argv = reader(image, from, `kvc-reader-${process.pid}`)
    const { stdout } = await exec('docker', argv, { encoding: 'buffer' })
    const writer = exec('docker', [
      ...['run', ...hardened, '--interactive', '--user', '1000:1000'],
      ...['--mount', `type=volume,source=${to},target=/v`, '--entrypoint', 'sh', image],
      ...['-c', 'mkdir /v/in && tar -C /v/in --no-same-owner -xf - && stat -c "%u %a" /v/in/d/key'],
    ])
    writer.child.stdin?.end(stdout)
    assert.equal((await writer).stdout.trim(), '1000 600')
    assert.equal((await sh(to, '1000:1000', 'cat /v/in/d/key')).stdout, 'benign\n')
  })
})

describe('a live peer the sensors descriptor attests', () => {
  async function relaysTo(t: TestContext, peers: readonly ClonePeerTarget[]) {
    const [socketBaseDir, overlayDir] = [scratch(t, '/var/tmp'), scratch(t, '/var/tmp')]
    const relays = await openCloneRelays({
      ...{ runId: 'run-peers', forkId: 'f1', socketBaseDir, overlayDir, env: {} },
      ...{ sinkholeIp: null, ext: null, peers, emit: () => {} },
      peerTransport: { kind: 'host_bridge' },
    })
    t.after(() => relays.close())
    return relays
  }
  /** What the socket at `path` answers `payload` once this side has ended. */
  const answerOf = (path: string, payload: string): Promise<string> =>
    new Promise((resolve, reject) => {
      let got = ''
      const socket = connect({ path, allowHalfOpen: true }, () => socket.end(payload))
      socket.on('data', chunk => (got += chunk.toString()))
      socket.on('error', reject)
      socket.on('close', () => resolve(got))
    })

  it('is spliced to a socket of the clone, both ways, until the relays close', async t => {
    const scope = new RunScope()
    t.after(() => scope.dispose())
    const tail = 'x'.repeat(1 << 20)
    const live = new Set<Socket>()
    const serve = (socket: Socket): void => {
      live.add(socket)
      socket.on('close', () => live.delete(socket)).on('error', () => {})
      let asked = ''
      socket.on('data', chunk => (asked += chunk.toString()))
      // Answers only after the asker's own side has ended.
      socket.on('end', () => socket.end(`${asked}:${tail}`))
    }
    const server = await listenDisposableStream(scope, serve, { allowHalfOpen: true })
    assert.ok(server.kind === 'tcp')
    const at = (port: number): ClonePeerTarget => ({ name: 'app-1-idp', ip: '127.0.0.1', port })
    const gone = await listenDisposableStream(scope, () => {}, {})
    assert.ok(gone.kind === 'tcp')
    await gone.close()
    const relays = await relaysTo(t, [at(server.port), at(gone.port)])
    const [row, dead] = relays.guestForwards
    assert.ok(row && dead)
    assert.deepEqual(
      relays.guestForwards.map(({ guestIp, guestPort }) => [guestIp, guestPort]),
      [
        [VM_GUEST_RELAY_IP, 8100],
        [VM_GUEST_RELAY_IP, 8101],
      ],
    )
    const fixed: readonly number[] = Object.values(VM_GUEST_RELAY_PORTS)
    assert.ok(relays.guestForwards.every(f => !fixed.includes(f.guestPort)))
    assert.equal(statSync(row.socketPath).mode & 0o777, 0o600)
    assert.equal(await answerOf(row.socketPath, 'hello'), `hello:${tail}`)
    assert.equal(
      await answerOf(dead.socketPath, 'hello').catch(() => ''),
      '',
      'a dead peer answers nothing',
    )

    const idle = connect({ path: row.socketPath })
    idle.on('error', () => {})
    const closed = new Promise(resolve => idle.once('close', resolve))
    while (live.size === 0) await new Promise(resolve => setImmediate(resolve))
    const [upstream] = live
    const upstreamClosed = new Promise(resolve => upstream?.once('close', resolve))
    await relays.close()
    await Promise.all([closed, upstreamClosed])
    assert.equal(existsSync(relays.socketDir), false)
  })

  it('never takes a guest port past the last one', async t => {
    const peers = Array.from({ length: 65_535 - 8100 + 2 }, () => ({
      ...{ name: 'app-1-idp', ip: '10.89.0.7', port: 1 },
    }))
    const base = scratch(t, '/var/tmp')
    const input = {
      runId: 'run-peers',
      forkId: 'f1',
      socketBaseDir: base,
      overlayDir: '/var/tmp/o',
    }
    const peerTransport = { kind: 'host_bridge' } as const
    const services = { sinkholeIp: null, ext: null, env: {}, peerTransport, emit: () => {} }
    await assert.rejects(openCloneRelays({ ...input, ...services, peers }), /no guest port is left/)
  })

  const launcher = { argv: [], env: {} }
  const host: Parameters<typeof eligibleOn>[0] = {
    kind: 'cloning_host',
    vm: {
      kind: 'kvm_snapshot',
      ...{ qemu: launcher, qemuImg: launcher, socat: launcher },
      ...{ firmwareDir: '/fw', guestImage: { path: '/guest.qcow2', sha256: 'a'.repeat(64) } },
    },
    agentKey: Buffer.alloc(32, 7),
  }
  const container = 'c'.repeat(64)
  const RELAYED: GuestPeerRoute = { kind: 'live_bridge_relay' }

  /** The eligibility of a real candidate whose admission carries one peer, inspected as `answer`. */
  async function eligibility(t: TestContext) {
    const seen: SnapshotCandidate[] = []
    const lab = await attachedSqliteLab(t, 'run-peers', (_req, res) => void res.end('ok'), {
      engine: { capture: () => assert.fail('no VM'), restore: () => assert.fail('no VM') },
      eligibilityOf: async candidate => {
        seen.push(candidate)
        return { kind: 'cold_docker_only', detail: 'scripted' }
      },
    })
    assert.equal((await lab.port.fork(AbortSignal.timeout(10_000), FRESH_STATE)).kind, 'forked')
    const candidate = seen[0] ?? assert.fail('the coordinator asked for no eligibility')
    const { networkName } = candidate.target
    const doc = (ip: string, ports: object | null, id = container) => ({
      Id: id,
      Config: { ExposedPorts: ports },
      NetworkSettings: { Ports: {}, Networks: { [networkName]: { IPAddress: ip } } },
    })
    const ask = async (
      answer: () => object,
      peerRoute: GuestPeerRoute,
      attestedBy: PgForkBridgePeer['attestedBy'] = 'sensors_descriptor',
    ) => {
      const asked: string[][] = []
      const run = async (argv: readonly string[]): Promise<string> => {
        asked.push([...argv])
        return JSON.stringify(answer())
      }
      const { io } = candidate
      const peers = [{ container, name: 'app-1-lab-idp', aliases: ['idp'], attestedBy }]
      const out = await eligibleOn(
        host,
        {
          ...candidate,
          io: { ...io, live: { ...io.live, exec: { ...io.live.exec, run } } },
          admit: async () => ({ kind: 'admitted' as const, peers }),
        },
        { ...NO_RUN_RELAYS, peerRoute },
      )
      return { out, asked }
    }
    return { ask, doc, networkName }
  }

  it('is relayed to its own exposed TCP ports on the live bridge, where a guest is routed to them', async t => {
    const { ask, doc } = await eligibility(t)
    const ports = { '9000/tcp': {}, '53/udp': {}, '8443/tcp': {} }
    const { out, asked } = await ask(() => doc('10.89.0.7', ports), RELAYED)
    assert.ok(out.kind === 'eligible', JSON.stringify(out))
    const { relayed } = out.plan
    assert.ok(relayed.kind === 'run_services')
    assert.deepEqual(
      relayed.peers,
      [8443, 9000].map(port => ({ name: 'app-1-lab-idp', ip: '10.89.0.7', port })),
    )
    assert.deepEqual(
      asked.map(argv => argv.at(-1)),
      [container],
      'asked by its attested id',
    )
  })

  it('keeps the run on cold Docker in every other case', async t => {
    const { ask, doc, networkName } = await eligibility(t)
    const tcp = { '9000/tcp': {} }
    const at = (ip: string) => () => doc(ip, tcp)
    const noIp = `no IP on network ${networkName}`
    const offNetwork = () => ({ ...doc('', tcp), NetworkSettings: { Networks: {} } })
    const stranger = () => doc('10.89.0.7', tcp, 'd'.repeat(64))
    const notPrivate = (ip: string) => `peer IP ${ip} is not a private address`
    const cases: readonly (readonly [string, () => object, GuestPeerRoute, 'run_ext_sidecar'?])[] =
      [
        ['no bridge route to guest', at('10.89.0.7'), { kind: 'none' }],
        [
          "a sidecar of the run's own that no clone has",
          at('10.89.0.7'),
          RELAYED,
          'run_ext_sidecar',
        ],
        [noIp, at(''), RELAYED],
        [notPrivate('127.0.0.1'), at('127.0.0.1'), RELAYED],
        [notPrivate('0.0.0.0'), at('0.0.0.0'), RELAYED],
        [notPrivate('203.0.113.7'), at('203.0.113.7'), RELAYED],
        ['declares no TCP port', () => doc('10.89.0.7', null), RELAYED],
        ['declares no TCP port', () => doc('10.89.0.7', { '53/udp': {} }), RELAYED],
        ['unattested peer: the engine answered another id', stranger, RELAYED],
        [noIp, offNetwork, RELAYED],
        ['unresolved: scripted', () => assert.fail('scripted'), RELAYED],
      ]
    for (const [why, answer, route, attestedBy] of cases) {
      const { out } = await ask(answer, route, attestedBy)
      const detail = `bridged_peer: app-1-lab-idp (${why})`
      assert.deepEqual(out, { kind: 'cold_docker_only', detail })
    }
    const { out } = await ask(() => [], RELAYED)
    assert.ok(out.kind === 'cold_docker_only', 'no document')
    assert.match(out.detail, /^bridged_peer: app-1-lab-idp \(unresolved: [^\n]+\)$/)
  })
})
