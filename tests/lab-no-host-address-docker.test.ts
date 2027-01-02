/**
 * An app in a lab cannot reach the computer it runs on, on a real engine (`packages/cli/src/lab-host-wall.mjs`), without the
 * Kovo server. "The computer" is the engine's own machine, so the listeners there are containers on its host network, and
 * the test also means something on an engine in a VM (`DOCKER_HOST`).
 *
 * - control: on the network an older Kovo made, the app reaches a listener on the bridge's address (unless the machine's own
 *   firewall drops it, which the test then says);
 * - the lab moves to today's network: no address of the computer answers any more, on IPv4 or IPv6, neither a listener on all
 *   of them nor another container's published port, nor does that container's own address, and the app has no raw sockets; the published lab port, lab names and a stand-in for the Kovo server still work;
 * - the same from a step of an image build;
 * - Kovo's check calls the old kind of network open, by its address.
 *
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, and then fails when there is no engine. It pulls two pinned images.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import { claimPort } from './helpers/claimed-port.ts'
import { composeProjectLabel, removeEngineLeftovers } from './helpers/engine-leftovers.ts'
import { idleSandbox } from './helpers/idle-sandbox.ts'
import { strangerOwned } from './helpers/owner-labels.ts'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const cli = (file: string) => import(pathToFileURL(join(SRC, file)).href)
const { egressOverride, GATE_IMAGE }: any = await cli('lab-egress.mjs')
const { checkHostClosed, closeLabToHost }: any = await cli('lab-host-wall.mjs')
const { FILES_HERE }: any = await cli('lab-client-files.mjs')
const { startLabBuild, stopLabBuild }: any = await cli('lab-build.mjs')
const { planLabSubnets }: any = await cli('lab-dns.mjs')
const { bringLabUp }: any = await cli('lab-up-failure.mjs')
const { LAB_UP_ARGS, labDown }: any = await cli('lab-boot.mjs')

const REQUIRE_DOCKER = process.env['KOVO_REQUIRE_DOCKER_TESTS'] === '1'
type Res = { code: number; stdout: string; stderr: string }
type Target = { host: string; port: number }

const execFileAsync = promisify(execFile)
/** One docker command run to its end, whatever its exit code. */
async function run(args: string[], options: { input?: Buffer } = {}): Promise<Res> {
  const running = execFileAsync('docker', args, { maxBuffer: Infinity })
  running.child.stdin?.end(options.input)
  return running.then(
    ({ stdout, stderr }) => ({ code: 0, stdout, stderr }),
    error => ({ code: Number(error.code) || 1, stdout: error.stdout, stderr: error.stderr }),
  )
}
async function docker(...args: string[]): Promise<string> {
  const res = await run(args)
  assert.equal(res.code, 0, `docker ${args.slice(0, 3).join(' ')}: ${res.stderr}`)
  return res.stdout.trim()
}

/** Serves `hello` over HTTP on every address, port 3000 (or the argument, 0 for a free one), and prints what it has. */
const SERVE =
  "const s=require('http').createServer((q,r)=>r.end('hello')).listen(Number(process.argv[1]??3000),()=>" +
  "console.log(JSON.stringify({port:s.address().port,nics:require('os').networkInterfaces()})))"
/** Tries each `{host,port}` of its argument and prints those that answer in any way. */
const TRY =
  "const n=require('net'),nic=Object.keys(require('os').networkInterfaces()).find(x=>x!=='lo');" +
  'Promise.all(JSON.parse(process.argv[1]).map(t=>new Promise(d=>{' +
  "const s=n.connect({host:t.host.startsWith('fe80:')?t.host+'%'+nic:t.host,port:t.port});" +
  'const e=y=>{s.destroy();d(y?[t]:[])};s.setTimeout(3000,()=>e(false));' +
  "s.on('connect',()=>e(true));s.on('error',x=>e(x.code==='ECONNREFUSED'))" +
  '}))).then(r=>console.log(JSON.stringify(r.flat())))'

const answering = async (container: string, targets: Target[]): Promise<Target[]> =>
  JSON.parse(await docker('exec', container, 'node', '-e', TRY, JSON.stringify(targets)))

/** What a `SERVE` container printed once it listens. */
async function served(
  id: string,
): Promise<{ port: number; nics: Record<string, { address: string; internal: boolean }[]> }> {
  for (let i = 0; i < 80; i++) {
    const out = await docker('logs', id)
    if (out !== '') return JSON.parse(out)
    await delay(250)
  }
  return assert.fail(`${id} never listened`)
}

/** The label of the containers `start` runs, which are not the lab's own. */
const testLabel = (project: string) => `sh.kovo.test=${project}`

/** `docker run -d` of a throwaway container of this test; the test's own clean-up removes it, by its label. */
async function start(project: string, args: string[], serve: string[] = []): Promise<string> {
  return docker(
    'run',
    '-d',
    ...strangerOwned,
    '--rm',
    '--label',
    testLabel(project),
    ...args,
    '--entrypoint',
    'node',
    GATE_IMAGE,
    '-e',
    SERVE,
    ...serve,
  )
}

/** The addresses of the engine's machine, on every device or on `device` alone, as a container on its host network has them. */
async function machine(project: string, device?: string) {
  const id = await start(project, ['--network', 'host'], ['0'])
  const { port, nics } = await served(id)
  const on = device === undefined ? Object.values(nics).flat() : (nics[device] ?? [])
  return { port, addresses: on.filter(a => !a.internal).map(a => a.address) }
}

const bridgeOf = async (network: string) =>
  `br-${(await docker('network', 'inspect', '-f', '{{.Id}}', network)).slice(0, 12)}`

test(
  'nothing on the computer answers a lab container or an image build, and the lab still works',
  { skip: !REQUIRE_DOCKER, timeout: 600_000 },
  async t => {
    const version = await docker('version', '--format', '{{.Server.Version}}')
    t.diagnostic(`Docker Engine ${version}`)
    await docker('pull', '-q', GATE_IMAGE)
    const root = mkdtempSync(join(tmpdir(), 'kovo-no-host-address-'))
    const project = `kovo-lab-nohost-${randomBytes(4).toString('hex')}`
    const home = join(root, 'home')
    mkdirSync(join(root, '.kovo'))
    const file = join(root, '.kovo', 'lab.compose.yml')
    const labPort = await claimPort(t)
    const service = (extra: object) => ({
      image: GATE_IMAGE,
      command: ['node', '-e', SERVE],
      ...extra,
    })
    const web = service({ ports: [`127.0.0.1:${labPort}:3000`], networks: ['front', 'back'] })
    const services = { web, db: service({ networks: ['back'] }) }
    writeFileSync(file, JSON.stringify({ services, networks: { front: {}, back: {} } }))
    const engine = {
      kovoProject: 'none',
      sandbox: idleSandbox(home),
      docker: run,
      compose: (args: string[], options?: { input?: Buffer }) => run(['compose', ...args], options),
    }
    const lab = (args: string[], options?: { input?: Buffer }) =>
      engine.compose(['-p', project, '-f', file, ...args], options)
    t.after(async () => {
      // This test's own containers first: one of them may still be on a network of the lab.
      const clean = (...labels: string[]) => removeEngineLeftovers('docker', { labels, images: [] })
      try {
        clean(testLabel(project))
        const down = await labDown(engine, home, project, 'remove')
        assert.equal(down.kind, 'down', JSON.stringify(down))
        for (const list of [
          ['ps', '-aq'],
          ['network', 'ls', '-q'],
          ['volume', 'ls', '-q'],
        ])
          assert.equal(
            await docker(...list, '--filter', `name=${project}`),
            '',
            `left behind: ${list[0]}`,
          )
      } finally {
        rmSync(root, { recursive: true, force: true })
        clean(composeProjectLabel(project))
      }
    })
    const model = JSON.parse((await lab(['config', '--format', 'json'])).stdout)
    const hostRoutes = () => ({ kind: 'read', routes: [] })
    const plan = await planLabSubnets(engine, {
      home,
      project,
      networks: ['front', 'back'],
      hostRoutes,
      onDownload: () => {},
    })
    assert.equal(plan.kind, 'planned', JSON.stringify(plan))
    const override: string = egressOverride('{}', model, [], plan.subnets.lab, { kind: 'off' })
    const old = override
      .replaceAll(
        ',"enable_ipv6":false,"driver_opts":{"com.docker.network.bridge.inhibit_ipv4":"true"}',
        '',
      )
      .replaceAll(',"cap_drop":["NET_RAW"]', '')
    assert.ok(!old.includes('inhibit') && !old.includes('NET_RAW'))

    // The user's own things: a published port on every address (IPv6 too) and the container behind it.
    const theirPort = await claimPort(t)
    const theirs = await start(project, ['-p', `${theirPort}:3000`])
    await served(theirs)
    const theirAddress = await docker(
      'inspect',
      '-f',
      '{{(index .NetworkSettings.Networks "bridge").IPAddress}}',
      theirs,
    )
    const front = `${project}_front`
    /** Every address of the machine, with the listener on all of them and the user's published port; and the user's container. */
    const everything = async () => {
      const { port, addresses } = await machine(project)
      const targets = addresses.flatMap(host => [
        { host, port },
        { host, port: theirPort },
      ])
      return { port, targets: [...targets, { host: theirAddress, port: 3000 }] }
    }
    const named = (port: number) =>
      port === theirPort ? '(published port)' : port === 3000 ? '(container)' : '(listener)'
    const container = (name: string) =>
      docker('ps', '-q', '--filter', `name=^${project}-${name}-1$`)

    // Control: a lab an older Kovo booted.
    const up = await lab(['-f', '-', ...LAB_UP_ARGS], { input: Buffer.from(old) })
    assert.equal(up.code, 0, up.stderr)
    const oldBridge = (await machine(project, await bridgeOf(front))).addresses
    const { gateway } = plan.subnets.lab.front
    assert.ok(oldBridge.includes(gateway), 'the old network gives the computer an address')
    const before = await everything()
    const reached = await answering(await container('web'), before.targets)
    const firewalled = reached.length === 0
    if (firewalled)
      t.diagnostic(
        "CONTROL SILENT: this machine's own firewall drops containers, so only the addresses are proof here",
      )
    else {
      assert.ok(
        reached.some(r => r.host === gateway && r.port === before.port),
        'the listener on the bridge address answered',
      )
      t.diagnostic(
        `control: the old network reached ${reached.map(r => `${r.host} ${named(r.port)}`).join(', ')}`,
      )
    }
    const network = `${project}_front`
    const check = await checkHostClosed({ now: Date.now, sleep: delay }, engine, {
      project,
      networks: [{ network, gate: 'kovo-egress' }],
      deadline: Date.now() + 60_000,
    })
    assert.equal(check.kind, firewalled ? 'closed' : 'open', JSON.stringify(check))
    if (!firewalled) assert.ok(check.reason.includes(gateway), check.reason)

    // Its next start: the lab moves, and nothing answers.
    const ctx = { now: Date.now, sleep: delay }
    const deadline = Date.now() + 240_000
    const closed = await closeLabToHost(ctx, engine, { project, model, lab, override, deadline })
    assert.deepEqual(closed, { kind: 'closed', moved: { kind: 'moved', kovoOn: [] } })
    const started = await bringLabUp(ctx, {
      attempt: 'boot',
      engine,
      boot: { project, before: { kind: 'known', rows: [] } },
      lab,
      override,
      deadline,
      model,
      recreate: true,
      seeded: new Set(),
      place: { root, hostRoot: root },
    })
    assert.equal(started.kind, 'up', JSON.stringify(started))
    for (const name of [front, `${project}_back`]) {
      const { addresses } = await machine(project, await bridgeOf(name))
      assert.deepEqual(
        addresses.filter(a => !a.startsWith('fe80:')),
        [],
        `${name}: the computer has an address`,
      )
    }
    const app = await container('web')
    const after = await everything()
    assert.ok(
      after.targets.some(target => target.host.includes(':')),
      'IPv6 addresses were tried',
    )
    assert.deepEqual(await answering(app, after.targets), [])
    // The link-local address stays on the bridge: the app has neither IPv6 nor the raw sockets to use it.
    assert.equal(
      await docker('exec', app, 'sh', '-c', 'grep -v " lo$" /proc/net/if_inet6 || true'),
      '',
    )
    const NET_RAW = 1n << 13n
    const bounding = await docker(
      'exec',
      '--user',
      '0',
      app,
      'sh',
      '-c',
      'grep CapBnd /proc/self/status | cut -f2',
    )
    assert.equal(BigInt(`0x${bounding}`) & NET_RAW, 0n)

    // What must keep working: lab names, the published port from the computer, the Kovo server's way in, a restart.
    assert.equal((await answering(app, [{ host: 'db', port: 3000 }])).length, 1, 'lab names')
    const onMachine = await start(project, ['--network', 'host'], ['0'])
    assert.deepEqual(await answering(onMachine, [{ host: '127.0.0.1', port: labPort }]), [
      { host: '127.0.0.1', port: labPort },
    ])
    const page = 'fetch(process.argv[1]).then(r=>r.text()).then(console.log)'
    assert.equal(
      await docker('exec', onMachine, 'node', '-e', page, `http://127.0.0.1:${labPort}`),
      'hello',
    )
    const server = await start(project, [])
    await docker('network', 'connect', front, server)
    assert.equal(await docker('exec', server, 'node', '-e', page, 'http://web:3000'), 'hello')
    await docker('network', 'disconnect', front, server)
    const again = await closeLabToHost(ctx, engine, { project, model, lab, override, deadline })
    assert.deepEqual(
      again,
      { kind: 'closed', moved: { kind: 'kept' } },
      'a second start moves nothing',
    )

    // An image build.
    const reach = { kind: 'locked', hosts: [] }
    const where = {
      project,
      externalServices: [],
      reach,
      fakedHosts: [],
      net: plan.subnets.build,
      deadline,
      files: FILES_HERE,
    }
    const build = await startLabBuild({ ...ctx, platform: process.platform }, engine, where)
    assert.equal(build.kind, 'started', JSON.stringify(build))
    try {
      const { addresses } = await machine(project, await bridgeOf(build.network))
      const isolates = Number.parseInt(version, 10) >= 28
      assert.deepEqual(
        isolates ? addresses : addresses.filter(a => !a.startsWith('fe80:')),
        [],
        'the build network',
      )
      const { targets } = await everything()
      const step = `FROM ${GATE_IMAGE}\nRUN ["node", "-e", ${JSON.stringify(TRY)}, ${JSON.stringify(JSON.stringify(targets))}]\n`
      const built = await run(
        ['buildx', 'build', '--progress', 'plain', '--no-cache', ...build.buildArgs, '-'],
        { input: Buffer.from(step) },
      )
      assert.equal(built.code, 0, built.stderr)
      assert.match(built.stderr, /^#\d+ [\d.]+ \[\]$/m, 'no address answered the build step')
    } finally {
      await stopLabBuild(engine, build)
    }
  },
)
