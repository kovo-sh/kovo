/**
 * Attach fork (hermetic, < 5s, scripted engine edge) of a TLS-serving primary attached by an `https://` loopback
 * origin (`--local-lab --origin https://127.0.0.1:8443`). The fork's ingress relay forwards TCP bytes unchanged, so
 * the fork speaks TLS on its published port: its health probe must open with a TLS handshake and the fork origin it
 * hands out must keep the attached origin's `https:` scheme. The fork's published port is a real HTTPS server behind a
 * TCP front that records the first byte each probe sends (a TLS record starts with `0x16`, a plain HTTP request with an
 * ASCII method). Its throwaway certificate joins this process's trust store: certificate checks stay on.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer as createHttpsServer } from 'node:https'
import { createServer, type AddressInfo, type Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { getCACertificates, setDefaultCACertificates } from 'node:tls'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import { LabAttachForkRouter } from '../src/server/runtime/lab/lab-attach-fork.ts'
import { createLabUniversePort } from '../src/server/runtime/lab/lab-universe-pool.ts'
import { pgForkEngine } from './helpers/pg-fork-server-engine.ts'

const TLS_ORIGIN = 'https://127.0.0.1:8443'
const RUN = 'run-tls'
const PRIMARY_ID = 'a'.repeat(64)
const DB_ID = 'b'.repeat(64)
const TLS_HANDSHAKE_RECORD = 0x16

test('an https attach origin forks over TLS: the probe opens a TLS handshake and the fork origin stays https', async t => {
  const stateDir = mkdtempSync(join(tmpdir(), 'kqa-tls-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const [key, cert] = [join(stateDir, 'key.pem'), join(stateDir, 'cert.pem')]
  execFileSync(
    'openssl',
    [
      ...['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes'],
      ...['-keyout', key, '-out', cert, '-days', '1', '-subj', '/CN=127.0.0.1'],
      ...['-addext', 'subjectAltName=IP:127.0.0.1'],
    ],
    { stdio: 'ignore' },
  )
  const trusted = getCACertificates()
  setDefaultCACertificates([...trusted, readFileSync(cert, 'utf8')])
  t.after(() => setDefaultCACertificates(trusted))
  const app = createHttpsServer({ key: readFileSync(key), cert: readFileSync(cert) }, (_q, res) =>
    res.end('ok'),
  )
  const firstBytes: number[] = []
  const sockets = new Set<Socket>()
  const peer = createServer(socket => {
    sockets.add(socket)
    socket.once('data', (chunk: Buffer) => {
      firstBytes.push(chunk[0] ?? -1)
      socket.pause()
      socket.unshift(chunk)
      app.emit('connection', socket)
    })
    socket.on('error', () => undefined)
    socket.on('close', () => sockets.delete(socket))
  })
  await new Promise<void>(resolve => peer.listen(0, '127.0.0.1', resolve))
  t.after(async () => {
    for (const s of sockets) s.destroy()
    await new Promise<void>(resolve => peer.close(() => resolve()))
  })
  const forkPort = (peer.address() as AddressInfo).port

  const pg = pgForkEngine({
    network: 'app-a_backend',
    servers: [{ container: DB_ID, aliases: ['db'] }],
  })
  const env = ['DATABASE_URL=postgres://app:pw@db:5432/appdb']
  const portsOn = (hostPort: string) => ({
    '3000/tcp': [{ HostIp: '127.0.0.1', HostPort: hostPort }],
  })
  const answer = (args: readonly string[]): string => {
    const answered = pg.answer(args)
    if (answered !== undefined) return answered
    const [verb, , , , format = ''] = args
    if (verb === 'ps') return `${PRIMARY_ID}\n${DB_ID}\n`
    if (verb !== 'inspect') return ''
    const labels = { 'com.docker.compose.project': 'app-a' }
    if (format.startsWith('[{{json .Id}}'))
      return [
        JSON.stringify([PRIMARY_ID, portsOn('8443'), labels]),
        JSON.stringify([DB_ID, { '5432/tcp': null }, labels]),
      ].join('\n')
    if (format === '{{json .}}')
      return JSON.stringify({
        ...{ Id: PRIMARY_ID, Name: '/app-a-web-1', Image: `sha256:${'c'.repeat(64)}`, Mounts: [] },
        Config: { Env: env, Cmd: ['/server'], User: '1000:1000' },
        NetworkSettings: { Ports: portsOn('8443'), Networks: { 'app-a_backend': {} } },
      })
    if (format === '{{json .NetworkSettings.Ports}}')
      return JSON.stringify(portsOn(String(forkPort)))
    if (format === '{{json .NetworkSettings.Networks}}')
      return JSON.stringify({ 'app-a_backend': {} })
    if (args.includes('{{json .State}}'))
      return JSON.stringify({ Running: true, Status: 'running', ExitCode: 0, OOMKilled: false })
    if (args.includes('{{json .Config.Env}}')) return JSON.stringify(env)
    return ''
  }
  const docker: DockerRunner = async (args, signal) => {
    signal?.throwIfAborted()
    return answer(args)
  }
  const universe = createLabUniversePort({ standby: 1 })
  t.after(() => universe.disposeAll())
  const router = new LabAttachForkRouter({
    exec: { run: (argv, signal) => docker([...argv], signal) },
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
    const outcome = await router.portFor(RUN, TLS_ORIGIN).fork(AbortSignal.timeout(4_000))
    if (outcome.kind === 'forked') {
      forkOrigin = outcome.fork.origin
      await outcome.fork.dispose()
    } else launchError = JSON.stringify(outcome)
  } catch (err) {
    launchError = err instanceof Error ? err.message : String(err)
  }

  assert.ok(firstBytes.length > 0, `the fork's published port was never probed (${launchError})`)
  assert.ok(
    firstBytes.every(b => b === TLS_HANDSHAKE_RECORD),
    `the fork health probe of a TLS primary opened in plaintext (first bytes ${firstBytes
      .map(b => `0x${b.toString(16)}`)
      .join(',')}; ${launchError})`,
  )
  assert.ok(forkOrigin !== null, `no fork was handed out: ${launchError}`)
  assert.equal(new URL(forkOrigin).protocol, 'https:', `fork origin ${forkOrigin}`)
})
