/**
 * Attach fork (hermetic, < 5s, scripted engine edge) of a TLS-serving primary attached by an `https://` loopback
 * origin (`--local-lab --origin https://127.0.0.1:8443`). The run's `fork.sock` proxy forwards bytes unchanged, so
 * the fork speaks TLS on its loopback origin: its health probe must open with a TLS handshake and the fork origin it
 * hands out must keep the attached origin's `https:` scheme and host name (`localhost`, `[::1]`), the only one the
 * certificate names. The fork app is a real HTTPS server that
 * counts completed handshakes and failed ones (a plaintext request fails its handshake). Its throwaway certificate joins
 * this process's trust store: certificate checks stay on.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:https'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import { AttachLabForks } from '../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import { createLabUniversePort } from '../src/server/runtime/lab/lab-universe-pool.ts'
import { trustedLoopbackCert } from './helpers/loopback-tls-cert.ts'
import { fromTest } from './helpers/disposable.ts'
import { withForkIngress } from './helpers/fork-ingress-engine.ts'
import { pgForkEngine } from './helpers/pg-fork-server-engine.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

/** Each attached origin, the only name its certificate holds, and the address its fork listens on. */
const ATTACHED = [
  { host: '127.0.0.1', subjectAltName: 'IP:127.0.0.1', bind: '127.0.0.1' },
  { host: 'localhost', subjectAltName: 'DNS:localhost', bind: '127.0.0.1' },
  { host: '[::1]', subjectAltName: 'IP:::1', bind: '::1' },
] as const
const RUN = 'run-tls'
const PRIMARY_ID = 'a'.repeat(64)
const DB_ID = 'b'.repeat(64)

for (const attached of ATTACHED)
  test(`an https://${attached.host} attach origin forks over TLS under its own scheme and host`, t =>
    forksOverTls(t, attached))

async function forksOverTls(
  t: TestContext,
  { host, subjectAltName, bind }: (typeof ATTACHED)[number],
): Promise<void> {
  const stateDir = mkdtempSync(join(tmpdir(), 'kqa-tls-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const app = createServer(trustedLoopbackCert(t, subjectAltName), (_q, res) => res.end('ok'))
  let handshakes = 0
  const plaintext: string[] = []
  app.on('secureConnection', () => void (handshakes += 1))
  app.on('tlsClientError', err => void plaintext.push(err.message))
  await new Promise<void>(resolve => app.listen(0, bind, resolve))
  t.after(async () => {
    const closed = new Promise<void>(resolve => app.close(() => resolve()))
    app.closeAllConnections()
    await closed
  })
  const forkPort = (app.address() as AddressInfo).port

  const pg = pgForkEngine({
    network: 'app-a_backend',
    servers: [{ container: DB_ID, aliases: ['db'] }],
  })
  const env = ['DATABASE_URL=postgres://app:pw@db:5432/appdb']
  const portsOn = (hostPort: string, ...hostIps: readonly string[]) => ({
    '3000/tcp': hostIps.map(HostIp => ({ HostIp, HostPort: hostPort })),
  })
  // `localhost` is owned only by a container published on both loopback families (Docker's default pair of bindings).
  const attachedPorts = portsOn('8443', ...(host === 'localhost' ? ['0.0.0.0', '::'] : [bind]))
  const answer = (args: readonly string[]): string => {
    const answered = pg.answer(args)
    if (answered !== undefined) return answered
    const [verb, , , , format = ''] = args
    if (verb === 'ps') return `${PRIMARY_ID}\n${DB_ID}\n`
    if (verb !== 'inspect') return ''
    const labels = { 'com.docker.compose.project': 'app-a' }
    if (format.startsWith('[{{json .Id}}'))
      return [
        JSON.stringify([PRIMARY_ID, attachedPorts, labels]),
        JSON.stringify([DB_ID, { '5432/tcp': null }, labels]),
      ].join('\n')
    if (format === '{{json .}}')
      return JSON.stringify({
        ...{ Id: PRIMARY_ID, Name: '/app-a-web-1', Image: `sha256:${'c'.repeat(64)}`, Mounts: [] },
        State: { Status: 'running', Running: true },
        Config: { Env: env, Cmd: ['/server'], User: '1000:1000' },
        NetworkSettings: { Ports: attachedPorts, Networks: { 'app-a_backend': {} } },
      })
    if (format === '{{json .NetworkSettings.Networks}}')
      return JSON.stringify({ 'app-a_backend': {} })
    if (args.includes('{{json .State}}'))
      return JSON.stringify({ Running: true, Status: 'running', ExitCode: 0, OOMKilled: false })
    if (args.includes('{{json .Config.Env}}')) return JSON.stringify(env)
    return ''
  }
  const engineCli: DockerRunner = async (args, signal) => {
    signal?.throwIfAborted()
    return answer(args)
  }
  const ingress = withForkIngress(fromTest(t), engineCli, {
    kind: 'loopback',
    host: bind,
    port: forkPort,
  })
  const { docker } = ingress
  const universe = createLabUniversePort({ standby: 1 })
  t.after(() => universe.disposeAll())
  const router = new AttachLabForks({
    watchForkSensors: async () => async () => undefined,
    s0: new S0Ledger(),
    docker,
    exec: { run: (argv, signal) => docker([...argv], signal), readSession: HERMETIC_READS },
    discover: async () => ({
      kind: 'discovered',
      conns: [
        {
          ...{ engine: 'postgres', container: DB_ID, user: 'app', database: 'appdb' },
          auth: { kind: 'container_local' },
        },
      ],
    }),
    supervisor: new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid }),
    universe,
    healthTimeoutMs: 1_200,
    fsSentinelFor: () => undefined,
    relayImage: { kind: 'lab_proxy_default' },
    env: {},
  })
  t.after(() => router.disposeAll())

  let forkOrigin: string | null = null
  let launchError = ''
  try {
    const outcome = await router
      .portFor(RUN, `https://${host}:8443`)
      .fork(AbortSignal.timeout(4_000))
    if (outcome.kind === 'forked') {
      forkOrigin = outcome.fork.origin
      await outcome.fork.dispose()
    } else launchError = JSON.stringify(outcome)
  } catch (err) {
    launchError = err instanceof Error ? err.message : String(err)
  }

  assert.deepEqual(
    plaintext,
    [],
    `a fork health probe of a TLS primary failed TLS (${launchError})`,
  )
  assert.ok(handshakes > 0, `the fork was never probed over TLS (${launchError})`)
  assert.ok(forkOrigin !== null, `no fork was handed out: ${launchError}`)
  const { protocol, hostname, port } = new URL(forkOrigin)
  assert.deepEqual([protocol, hostname], ['https:', host])
  assert.notEqual(port, '8443', 'the fork answers on its own forwarder port')
  assert.ok(ingress.routed().length > 0, 'every probe went through the run fork.sock')
  assert.equal(ingress.proxies.length, 1)
}
