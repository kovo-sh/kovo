/**
 * Lab runtime resource-exhaustion bounds and credential scrubbing, through the real host primitives: the per-sensor
 * peer attestor (single-flight, cached peer map), the `kovo-net-sinkhole` host stream (bounded SMTP DATA, RFC 8446
 * TLS record rules, backpressured replies), DB-tap credential scrubbing, boot-failure healthcheck sanitization, and the
 * attach-fork `docker run` argv (cgroup limits, read-only shared mounts). Only the docker CLI is faked.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { maxHeaderSize } from 'node:http'
import { connect } from 'node:net'
import type { Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { TestContext } from 'node:test'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import { buildAttachForkRunArgs } from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import type {
  AttachForkTemplate,
  AppRootfs,
  ForkOwnMount,
} from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import { withLabContainerExitDiagnostics } from '../src/server/runtime/lab/lab-container-exit-diagnostics.ts'
import { scrubDbWireCredentials } from '../src/server/runtime/lab/lab-db-wire-codecs.ts'
import {
  SmtpDataBody,
  parseTlsClientHelloSni,
} from '../src/server/runtime/lab/lab-net-sinkhole-codecs.ts'
import { startLabNetSinkhole } from '../src/server/runtime/lab/lab-net-sinkhole-sidecar.ts'
import type { NetSinkholeWitness } from '../src/server/runtime/lab/lab-net-sinkhole-sidecar.ts'
import { writePaced } from '../src/server/runtime/lab/lab-paced-socket.ts'
import { createLabNetworkPeerAttestor } from '../src/server/runtime/lab/lab-proxy-egress-sink.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { fromTest } from './helpers/disposable.ts'
import { ROOTFUL_DOCKER_PLAN } from './helpers/relay-portability-plans.ts'

const RUN_ID = 'run-dos-a'
const NETWORK = 'kovo-lab-rundos-0011aabb'
const OWN = { id: 'cidown', name: 'kovo-lab-app-own', ip: '10.220.4.2' }
const LATE = { id: 'cidlate', name: 'kovo-lab-app-late', ip: '10.220.4.3' }
const OWN_LABELS = { 'dev.kovo.lab': '1', 'dev.kovo.run': RUN_ID }

type Member = { readonly id: string; readonly name: string; readonly ip: string }

/** Docker CLI fake: a mutable network member list, run labels for every member, and a log of every argv. */
function fakeDocker(members: Member[]) {
  const calls: string[][] = []
  let failNext = false
  const docker: DockerRunner = async args => {
    calls.push(args)
    if (args[0] === 'run') return ''
    if (failNext) {
      failNext = false
      throw new Error('docker daemon unavailable')
    }
    if (args[0] === 'network' && args[1] === 'inspect') {
      await new Promise(resolve => setImmediate(resolve))
      return JSON.stringify(
        Object.fromEntries(members.map(m => [m.id, { Name: m.name, IPv4Address: `${m.ip}/28` }])),
      )
    }
    if (args[0] === 'inspect') return JSON.stringify(OWN_LABELS)
    throw new Error(`unexpected docker argv ${args.join(' ')}`)
  }
  const count = (verb: 'network' | 'inspect') => calls.filter(a => a[0] === verb).length
  return { docker, calls, count, failOnce: () => (failNext = true) }
}

describe('peer attestor: one cached, single-flight peer map per sensor', () => {
  const fixed = { kind: 'fixed', networks: [NETWORK] } as const

  it('a burst of datagrams shares one peer-map read and one label read; later peers spawn nothing', async () => {
    const engine = fakeDocker([OWN])
    const attestor = createLabNetworkPeerAttestor(engine.docker, { runId: RUN_ID, networks: fixed })
    const burst = await Promise.all(Array.from({ length: 40 }, () => attestor.attest(OWN.ip)))
    for (const peer of burst)
      assert.deepEqual(peer, { kind: 'attested', containerId: OWN.id, containerName: OWN.name })
    assert.equal(engine.count('network'), 1)
    assert.equal(engine.count('inspect'), 1)
    for (let i = 0; i < 10; i += 1) assert.equal((await attestor.attest(OWN.ip)).kind, 'attested')
    assert.equal(engine.calls.length, 2, 'steady-state datagrams cost zero docker CLI spawns')
  })

  it('a peer the cached map does not hold forces one fresh read (a just-started container is attested)', async () => {
    const members: Member[] = [OWN]
    const engine = fakeDocker(members)
    const attestor = createLabNetworkPeerAttestor(engine.docker, { runId: RUN_ID, networks: fixed })
    assert.equal((await attestor.attest(OWN.ip)).kind, 'attested')
    members.push(LATE)
    assert.deepEqual(await attestor.attest(LATE.ip), {
      kind: 'attested',
      containerId: LATE.id,
      containerName: LATE.name,
    })
    assert.equal(engine.count('network'), 2)
    const stranger = await attestor.attest('10.220.4.9')
    assert.equal(stranger.kind === 'rejected' && stranger.reason, 'peer_unattributed')
  })

  it('a docker failure is never cached: its peer fails closed, the next peer reads afresh', async () => {
    const engine = fakeDocker([OWN])
    const attestor = createLabNetworkPeerAttestor(engine.docker, { runId: RUN_ID, networks: fixed })
    engine.failOnce()
    const failed = await attestor.attest(OWN.ip)
    assert.equal(failed.kind === 'rejected' && failed.reason, 'attestation_failed')
    assert.equal((await attestor.attest(OWN.ip)).kind, 'attested')
    attestor.clear()
    assert.equal((await attestor.attest(OWN.ip)).kind, 'attested')
    assert.equal(engine.count('network'), 3)
  })
})

/** One sinkhole host stream behind the fake engine; `stream` speaks the sidecar's 9-byte preamble + payload. */
async function withSinkhole(
  t: TestContext,
  body: (open: (localPort: number) => Socket, witnesses: NetSinkholeWitness[]) => Promise<void>,
): Promise<NetSinkholeWitness[]> {
  const sensorDir = mkdtempSync(join(tmpdir(), 'kds-'))
  t.after(() => rmSync(sensorDir, { recursive: true, force: true }))
  const engine = fakeDocker([OWN])
  const witnesses: NetSinkholeWitness[] = []
  const sinkhole = await startLabNetSinkhole(engine.docker, {
    portability: ROOTFUL_DOCKER_PLAN,
    runId: RUN_ID,
    networkName: NETWORK,
    subnet: '10.220.4.0/28',
    sensorDir,
    image: 'node:24-bookworm-slim',
    user: '1000:1000',
    ownerLabels: { 'dev.kovo.owner-pid': '1' },
    signal: undefined,
    onContainerNamed: () => undefined,
    emit: (kind, _message, detail) => {
      if (kind === 'lab.net_sinkhole.witness')
        witnesses.push(detail as unknown as NetSinkholeWitness)
    },
  })
  const open = (localPort: number): Socket => {
    const pre = Buffer.alloc(9)
    pre[0] = 2
    OWN.ip.split('.').forEach((n, i) => (pre[1 + i] = Number(n)))
    pre.writeUInt16BE(40_000, 5)
    pre.writeUInt16BE(localPort, 7)
    const socket = connect(join(sensorDir, 'sink.sock'))
    socket.on('error', () => socket.destroy())
    socket.write(pre)
    return socket
  }
  try {
    await body(open, witnesses)
  } finally {
    await sinkhole.close()
  }
  return witnesses
}

const replies = (socket: Socket): Promise<string> =>
  new Promise(resolve => {
    let text = ''
    socket.on('data', (chunk: Buffer) => (text += chunk.toString('latin1')))
    socket.on('close', () => resolve(text))
  })

describe('sinkhole: bounded SMTP DATA and RFC 8446 TLS record rules', () => {
  it('SmtpDataBody finds a terminator straddling chunks, completes an empty body, and refuses past its ceiling', () => {
    const split = new SmtpDataBody(64)
    assert.deepEqual(split.push(Buffer.from('Subject: hi\r\n\r\nbody\r')), { kind: 'more' })
    const done = split.push(Buffer.from('\n.\r\nQUIT\r\n'))
    assert.equal(done.kind, 'complete')
    if (done.kind !== 'complete') return
    assert.equal(done.data.toString(), 'Subject: hi\r\n\r\nbody\r\n')
    assert.equal(done.rest.toString(), 'QUIT\r\n')
    const empty = new SmtpDataBody(64).push(Buffer.from('.\r\n'))
    assert.equal(empty.kind === 'complete' && empty.data.length, 0)
    const bounded = new SmtpDataBody(8)
    assert.deepEqual(bounded.push(Buffer.from('12345')), { kind: 'more' })
    assert.deepEqual(bounded.push(Buffer.from('6789')), { kind: 'overflow', bytes: 9 })
  })

  it('zero-length and oversize TLS handshake fragments are malformed, never buffered forever', () => {
    const record = (len: number) => Buffer.from([0x16, 0x03, 0x01, len >> 8, len & 0xff])
    assert.deepEqual(parseTlsClientHelloSni(Buffer.concat([record(0), record(0), record(0)])), {
      kind: 'malformed',
      detail: 'zero-length handshake fragment',
    })
    assert.equal(parseTlsClientHelloSni(record(2 ** 14 + 1)).kind, 'malformed')
    assert.equal(parseTlsClientHelloSni(record(4)).kind, 'incomplete')
  })

  it('the host stream seals a DATA body whose terminator straddles two reads', async t => {
    const witnesses = await withSinkhole(t, async open => {
      const ok = open(25)
      const answered = replies(ok)
      ok.write('EHLO a\r\nMAIL FROM:<a@x>\r\nDATA\r\nhello\r')
      await new Promise(resolve => setTimeout(resolve, 20))
      ok.end('\n.\r\nQUIT\r\n')
      assert.match(await answered, /^220 [\s\S]*354 [\s\S]*250 OK\r\n221 Bye\r\n$/)
    })
    const data = witnesses.find(w => w.event.kind === 'smtp_data')
    assert.equal(data?.event.kind === 'smtp_data' && data.event.text, 'hello\r\n')
    assert.equal(data?.peer.kind, 'attested')
  })

  it('a client-first TLS peer sending zero-length records gets one decode_failed witness', async t => {
    const witnesses = await withSinkhole(t, async open => {
      const tls = open(443)
      const closed = replies(tls)
      tls.write(Buffer.from([0x16, 0x03, 0x01, 0x00, 0x00, 0x16, 0x03, 0x01, 0x00, 0x00]))
      await closed
    })
    assert.deepEqual(
      witnesses.map(w => w.event),
      [{ kind: 'decode_failed', detail: 'TLS: zero-length handshake fragment' }],
    )
  })

  it('a ClientHello still incomplete past the HTTP header ceiling is decided and closed, not buffered', async t => {
    const hello = Buffer.alloc(maxHeaderSize + 1)
    const fragment = 2 ** 14
    for (let at = 0; at + 5 <= hello.length; at += 5 + fragment) {
      hello.set([0x16, 0x03, 0x01], at)
      hello.writeUInt16BE(fragment, at + 3)
    }
    // Handshake type client_hello, declaring a 2^24 - 1 byte body that never arrives.
    hello.set([0x01, 0xff, 0xff, 0xff], 5)
    const witnesses = await withSinkhole(t, async open => {
      const tls = open(443)
      const closed = replies(tls)
      tls.write(hello)
      await closed
    })
    assert.deepEqual(
      witnesses.map(w => w.event),
      [
        {
          kind: 'decode_failed',
          detail: `TLS: ClientHello incomplete after ${hello.length} bytes`,
        },
      ],
    )
  })
})

describe('writePaced: replies a peer does not read stop the read side', () => {
  it('pauses the socket once its write queue refuses, and resumes on drain', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kdp-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    let onAccept: (socket: Socket) => void = () => undefined
    const accepted = new Promise<Socket>(resolve => (onAccept = resolve))
    await listenDisposableStream(fromTest(t), socket => onAccept(socket), {
      socketPath: join(dir, 'p.sock'),
    })
    const peer = connect(join(dir, 'p.sock'))
    peer.pause()
    const host = await accepted
    host.on('data', () => undefined)
    const reply = Buffer.alloc(64 * 1024, 0x41)
    for (let i = 0; i < 64 && !host.isPaused(); i += 1) writePaced(host, reply)
    assert.equal(host.isPaused(), true, 'a peer that never reads pauses the host read side')
    peer.resume()
    await new Promise(resolve => host.once('drain', resolve))
    await new Promise(resolve => setImmediate(resolve))
    assert.equal(host.isPaused(), false)
    peer.destroy()
    host.destroy()
  })
})

describe('db-tap: credentials and bound values never reach a persisted witness', () => {
  const digest = (bytes: Buffer) => `d${bytes.length}`

  it('Redis AUTH / HELLO AUTH / MIGRATE AUTH2 passwords become length + keyed digest', () => {
    assert.deepEqual(
      scrubDbWireCredentials({ protocol: 'redis', args: ['auth', 'pw-1'] }, digest),
      {
        protocol: 'redis',
        args: ['auth', { kind: 'redacted', bytes: 4, hmacSha256: 'd4' }],
      },
    )
    assert.deepEqual(
      scrubDbWireCredentials({ protocol: 'redis', args: ['AUTH', 'alice', 'pw-22'] }, digest),
      {
        protocol: 'redis',
        args: ['AUTH', 'alice', { kind: 'redacted', bytes: 5, hmacSha256: 'd5' }],
      },
    )
    const hello = scrubDbWireCredentials(
      { protocol: 'redis', args: ['HELLO', '3', 'AUTH', 'bob', 'pw-333', 'SETNAME', 'app'] },
      digest,
    )
    assert.ok('args' in hello)
    assert.deepEqual(hello.args.slice(3), [
      'bob',
      { kind: 'redacted', bytes: 6, hmacSha256: 'd6' },
      'SETNAME',
      'app',
    ])
    const migrate = scrubDbWireCredentials(
      { protocol: 'redis', args: ['MIGRATE', 'h', '6379', 'k', '0', '5000', 'AUTH2', 'u', 'pw'] },
      digest,
    )
    assert.ok('args' in migrate)
    assert.deepEqual(migrate.args.at(-1), { kind: 'redacted', bytes: 2, hmacSha256: 'd2' })
    const plain = { protocol: 'redis', args: ['GET', 'auth'] } as const
    assert.equal(
      scrubDbWireCredentials(plain, digest),
      plain,
      'a non-credential command is unchanged',
    )
  })

  it('every Postgres Bind value is redacted; NULL and the statement stay', () => {
    const sealed = scrubDbWireCredentials(
      {
        protocol: 'postgres',
        message: 'bind',
        portal: '',
        statement: 's1',
        params: [
          { kind: 'text', value: 'hunter2' },
          { kind: 'null' },
          { kind: 'binary', base64: 'AQID' },
        ],
      },
      digest,
    )
    assert.deepEqual(sealed, {
      protocol: 'postgres',
      message: 'bind',
      portal: '',
      statement: 's1',
      params: [
        { kind: 'redacted', format: 'text', bytes: 7, hmacSha256: 'd7' },
        { kind: 'null' },
        { kind: 'redacted', format: 'binary', bytes: 3, hmacSha256: 'd3' },
      ],
    })
    assert.doesNotMatch(JSON.stringify(sealed), /hunter2/)
  })
})

describe('boot-failure state: healthcheck output passes the container env sanitizer', () => {
  const SECRET = 'pg-secret-Zq81vXr4'
  const state = JSON.stringify({
    Status: 'running',
    ExitCode: 0,
    OOMKilled: false,
    Error: `dial postgres://app:${SECRET}@db:5432 refused`,
    Health: { Status: 'unhealthy', Log: [{ ExitCode: 1, Output: `auth failed for ${SECRET}\n` }] },
  })

  it('a probe echoing a secret env value is redacted before it is folded into the failure', async () => {
    const docker: DockerRunner = async args => {
      if (args.includes('{{json .State}}')) return state
      if (args.includes('{{json .Config.Env}}')) return JSON.stringify([`DB_PASSWORD=${SECRET}`])
      if (args[0] === 'logs') return `boot ${SECRET}\n`
      throw new Error(`unexpected ${args.join(' ')}`)
    }
    const err = await withLabContainerExitDiagnostics(docker, 'kovo-lab-web-1', new Error('probe'))
    assert.match(err.message, /health=unhealthy lastHealthcheck\(exit=1\)=/)
    assert.doesNotMatch(err.message, new RegExp(SECRET))
  })

  it('an unreadable env withholds the healthcheck output and the logs (fail closed)', async () => {
    const docker: DockerRunner = async args => {
      if (args.includes('{{json .State}}')) return state
      throw new Error('inspect: permission denied')
    }
    const err = await withLabContainerExitDiagnostics(docker, 'kovo-lab-web-1', new Error('probe'))
    assert.match(err.message, /\[withheld: container env unreadable: inspect: permission denied\]/)
    assert.match(err.message, /logs unavailable: inspect: permission denied/)
    assert.doesNotMatch(err.message, new RegExp(SECRET))
  })
})

describe('attach fork argv: cgroup limits and no shared live mount', () => {
  const volumeClone = (name: string, target: string, clone: string): ForkOwnMount => ({
    live: { kind: 'volume', name, target, readOnly: false },
    value: `type=volume,source=${clone},target=${target}`,
  })
  const uploads = volumeClone('app-a_uploads', '/app/uploads', 'kovo-lab-up-fork-0011')
  const data = volumeClone('app-a_data', '/data', 'kovo-lab-data-fork-0022')
  const cache: ForkOwnMount = {
    live: { kind: 'bind', source: '/srv/app-a/cache', target: '/app/cache', readOnly: false },
    value: 'type=volume,source=kovo-lab-cache-fork-0033,target=/app/cache,volume-subpath=c',
  }
  const conf: ForkOwnMount = {
    live: { kind: 'bind', source: '/srv/app-a/conf', target: '/app/conf', readOnly: true },
    value: 'type=volume,source=kovo-lab-conf-fork-0044,target=/app/conf,readonly',
  }
  const template: AttachForkTemplate = {
    image: 'sha256:0011',
    primaryContainer: { name: 'app-a-web-1', id: 'cid-primary' },
    env: {},
    entrypoint: { kind: 'none' },
    cmd: ['node', 'server.js'],
    workdir: '/app',
    user: { kind: 'non_root', user: '1000:1000' },
    quotas: {
      memoryBytes: { kind: 'limited', amount: 3 * 1024 ** 3 },
      cpus: { kind: 'limited', amount: 2 },
      pids: { kind: 'limited', amount: 300 },
    },
    mounts: [
      { kind: 'volume', name: 'app-a_data', subpath: null, target: '/data', readOnly: false },
      {
        ...{ kind: 'volume', name: 'app-a_uploads', subpath: null },
        ...{ target: '/app/uploads', readOnly: false },
      },
      { kind: 'bind', source: '/srv/app-a/cache', target: '/app/cache', readOnly: false },
      { kind: 'bind', source: '/srv/app-a/conf', target: '/app/conf', readOnly: true },
    ],
    tmpfs: [{ target: '/tmp', options: ['rw', 'size=64m', 'nosuid', 'nodev'] }],
    internalPort: 3000,
    originBase: { scheme: 'http', host: '127.0.0.1', bind: '127.0.0.1' },
  }
  const build = (
    env: NodeJS.ProcessEnv,
    ownMounts: readonly ForkOwnMount[] = [uploads, cache, conf, data],
    rootfs: AppRootfs = { kind: 'own_image' },
  ) =>
    buildAttachForkRunArgs({
      runId: RUN_ID,
      containerName: 'kovo-lab-fork-0011',
      template,
      forkNetwork: 'kovo-lab-forknet-0011',
      forkUser: '1000:1000',
      rootfs,
      ownMounts,
      addedMounts: [],
      droppedMounts: [],
      owner: { 'dev.kovo.owner-pid': '1' },
      engineCpus: { kind: 'reported', count: 8 },
      env,
    })
  const flag = (argv: readonly string[], name: string) => argv[argv.indexOf(name) + 1]
  const mounts = (argv: readonly string[]) =>
    argv.flatMap((arg, i) => (argv[i - 1] === '--mount' ? [arg] : []))

  it('bounds memory, swap, CPU and PIDs with the live primary own limits, clamped by the operator memory ceiling', () => {
    const argv = build({})
    assertSandboxRuleArgv(argv, 'lab')
    assert.equal(flag(argv, '--memory'), '3072m')
    assert.equal(flag(argv, '--memory-swap'), '3072m')
    assert.equal(flag(argv, '--cpus'), '2.0')
    assert.equal(flag(argv, '--pids-limit'), '300')
    assert.equal(flag(build({ KOVO_LAB_MAX_MEMORY_LIMIT: '512m' }), '--memory'), '512m')
  })

  it('every mount, volume or bind, read-only or not, is its own clone', () => {
    const live = mounts(build({}))
    assert.deepEqual(live, [
      'type=volume,source=kovo-lab-data-fork-0022,target=/data',
      'type=volume,source=kovo-lab-up-fork-0011,target=/app/uploads',
      'type=volume,source=kovo-lab-cache-fork-0033,target=/app/cache,volume-subpath=c',
      conf.value,
    ])
    assert.ok(
      !live.some(m => m.includes('source=app-a_data') || m.includes('source=app-a_uploads')),
      'the fork never mounts a live writable volume',
    )
    assert.throws(
      () => build({}, [cache, conf, data]),
      /app-a_uploads at \/app\/uploads has no per-fork clone/,
    )
    assert.throws(
      () => build({}, [uploads, data]),
      /bind \/srv\/app-a\/cache at \/app\/cache has no per-fork clone/,
    )
    assert.throws(
      () => build({}, [uploads, cache, data]),
      /bind \/srv\/app-a\/conf at \/app\/conf has no per-fork clone/,
    )
    assert.throws(
      () => build({}, [uploads, cache, conf]),
      /app-a_data at \/data has no per-fork clone/,
    )
    const argv = build({})
    assert.equal(flag(argv, '--tmpfs'), '/tmp:rw,size=64m,nosuid,nodev')
  })

  it('runs a committed rootfs with every label it inherited emptied, before its own', () => {
    const project = 'com.docker.compose.project'
    const argv = build({}, undefined, {
      ...{ kind: 'committed', image: 'kovo-lab-s0:0011' },
      inheritedLabels: [project, 'dev.kovo.role'],
    })
    assertSandboxRuleArgv(argv, 'lab')
    assert.ok(argv.includes('kovo-lab-s0:0011') && !argv.includes(template.image))
    assert.ok(argv.includes(`${project}=`))
    assert.ok(argv.indexOf('dev.kovo.role=') < argv.indexOf('dev.kovo.role=fork'))
    const own = build({})
    assert.ok(own.includes(template.image) && !own.includes(`${project}=`))
  })
})
