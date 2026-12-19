/**
 * Kovo on the Linux Kovo VM: the stack publishes its dashboard on the guest NIC and forwards it from host
 * 127.0.0.1 (`stack.mjs`), labs read a same-path mirror of the repo copied through the Docker API and get their
 * published ports forwarded (`lab-vm.mjs`), the setup runtime job publishes VM progress (`setup-jobs.mjs`), and the
 * host AppArmor userns gate does not apply to the VM. Hermetic: fake Docker runners, temp dirs, no real VM.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const load = (rel: string): Promise<any> => import(pathToFileURL(join(PKG_DIR, rel)).href)
const labVm = await load('src/lab-vm.mjs')
const stack = await load('src/stack.mjs')
const setupJobs = await load('src/setup-jobs.mjs')
const jobs = await load('src/background-job.mjs')
const setupState = await load('src/setup-state.mjs')

type Res = { code: number; stdout: string; stderr: string }
const ok = (stdout = ''): Res => ({ code: 0, stdout, stderr: '' })

function tempDir(t: TestContext, prefix: string) {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('the repo is mirrored into the VM at the same path through a never-started helper container', async t => {
  const repo = join(tempDir(t, 'kovo-lab-vm-'), 'shop')
  mkdirSync(join(repo, 'src'), { recursive: true })
  writeFileSync(join(repo, 'compose.yml'), 'services: {}\n')
  writeFileSync(join(repo, 'src', 'app.js'), 'console.log(1)\n')
  const parent = resolve(repo, '..')
  const calls: string[][] = []
  let tar: Buffer = Buffer.alloc(0)
  const docker = async (args: string[], options: { input?: Buffer } = {}) => {
    calls.push(args)
    if (args[0] === 'create') return ok('0123456789ab\n')
    if (args[0] === 'cp') tar = options.input ?? Buffer.alloc(0)
    return ok()
  }
  const ctx = { runner: async () => assert.fail('a plain folder needs no git') }
  const result = await labVm.mirrorRepo(ctx, docker, {
    repo,
    image: 'kovo:1',
    uid: 1000,
    gid: 1000,
  })
  assert.deepEqual(result, { kind: 'mirrored', files: 2 })
  const mount = ['--network', 'none', '--user', '0:0', '-v', `${parent}:${parent}`]
  assert.deepEqual(calls, [
    ['run', '--rm', ...mount, '--entrypoint', 'rm', 'kovo:1', '-rf', '--', repo],
    ['create', ...mount, 'kovo:1'],
    ['cp', '-a', '-', `0123456789ab:${parent}`],
    ['rm', '-f', '0123456789ab'],
  ])
  const text = tar.toString('latin1')
  assert.ok(
    text.includes('shop/src/app.js') && text.includes('shop/compose.yml'),
    'entries live under the repo name',
  )

  const failing = async (args: string[]) =>
    args[0] === 'create' ? { code: 1, stdout: '', stderr: 'no such image' } : ok()
  const failed = await labVm.mirrorRepo(ctx, failing, {
    repo,
    image: 'kovo:1',
    uid: 1000,
    gid: 1000,
  })
  assert.equal(failed.kind, 'failed')
  assert.match(failed.reason, /Preparing the copy into the Kovo VM failed: no such image/)
})

test('lab ports on the Kovo VM: guest-NIC binds are forwarded directly, guest-loopback binds through a relay', async () => {
  const inspect = [
    {
      NetworkSettings: {
        Ports: {
          '3000/tcp': [
            { HostIp: '0.0.0.0', HostPort: '3000' },
            { HostIp: '::', HostPort: '3000' },
          ],
          '53/udp': [{ HostIp: '0.0.0.0', HostPort: '5353' }],
          '9229/tcp': null,
        },
      },
    },
    { NetworkSettings: { Ports: { '5432/tcp': [{ HostIp: '127.0.0.1', HostPort: '5432' }] } } },
    { NetworkSettings: { Ports: { '6000/tcp': [{ HostIp: '192.168.5.5', HostPort: '6000' }] } } },
  ]
  const calls: string[][] = []
  const docker = async (args: string[]) => {
    calls.push(args)
    if (args[0] === 'ps' && args[1] === '-aq') return ok('oldrelay\n')
    if (args[0] === 'ps') return ok('aaa\nbbb\nccc\n')
    if (args[0] === 'inspect') return ok(JSON.stringify(inspect))
    if (args[0] === 'rm' || args[0] === 'run') return ok('id\n')
    return assert.fail(args.join(' '))
  }
  const forwards: string[] = []
  const forward = async (f: { hostPort: number; guestPort: number }) => {
    forwards.push(`${f.hostPort}->${f.guestPort}`)
    return { kind: 'ok' }
  }
  const result = await labVm.publishPorts(docker, 'kovo-lab-shop-12345678', forward, 'kovo:1')
  assert.deepEqual(forwards, ['3000->3000', '5432->5432'])
  assert.deepEqual(result.ports.slice(0, 2), [
    { kind: 'forwarded', port: 3000, url: 'http://127.0.0.1:3000' },
    { kind: 'forwarded', port: 5432, url: 'http://127.0.0.1:5432' },
  ])
  assert.equal(result.ports[2].kind, 'not_forwarded')
  assert.match(result.ports[2].reason, /192\.168\.5\.5 in the Kovo VM; bind it to "127\.0\.0\.1"/)

  // The previous boot's relays are replaced; only the loopback port gets a relay, from the guest NIC to its loopback.
  assert.deepEqual(
    calls.find(c => c[0] === 'rm'),
    ['rm', '-f', 'oldrelay'],
  )
  const runs = calls.filter(c => c[0] === 'run')
  assert.equal(runs.length, 1)
  const relay = runs[0]
  assert.deepEqual(relay.slice(-2), ['10.0.2.15', '5432'])
  for (const flag of [
    ['--network', 'host'],
    ['--cap-drop', 'ALL'],
    ['--label', 'sh.kovo.lab-relay=kovo-lab-shop-12345678'],
  ])
    assert.equal(relay[relay.indexOf(flag[0]) + 1], flag[1])
  assert.ok(relay.includes('--read-only') && relay.includes('kovo:1'))
  assert.ok(!relay.includes('--privileged'))

  const relayFails = await labVm.publishPorts(
    async (args: string[]) =>
      args[0] === 'run'
        ? { code: 125, stdout: '', stderr: 'address already in use' }
        : args[0] === 'inspect'
          ? ok(JSON.stringify([inspect[1]]))
          : ok(args[1] === '-aq' ? '' : 'bbb\n'),
    'p',
    forward,
    'kovo:1',
  )
  assert.deepEqual(relayFails.ports, [
    {
      kind: 'not_forwarded',
      port: 5432,
      reason: "Relaying port 5432 from the Kovo VM's 127.0.0.1 failed: address already in use",
    },
  ])

  const down = await labVm.publishPorts(
    async () => ({ code: 1, stdout: '', stderr: 'Cannot connect' }),
    'p',
    forward,
    'kovo:1',
  )
  assert.deepEqual(down, {
    kind: 'failed',
    reason: 'Listing the lab containers failed: Cannot connect',
  })
})

test(
  'the lab relay script pipes a connection on the guest NIC address to the same port on loopback',
  {
    skip:
      process.platform !== 'linux' &&
      'binds 127.0.0.2 as the guest NIC stand-in (Linux loopback is 127/8)',
  },
  async t => {
    const net = await import('node:net')
    const { runInNewContext } = await import('node:vm')
    const backend = net.createServer(c => c.end('pong'))
    await new Promise<void>(r => backend.listen(0, '127.0.0.1', () => r()))
    t.after(() => backend.close())
    const port = String((backend.address() as { port: number }).port)
    let script = ''
    const inspect = [
      { NetworkSettings: { Ports: { '1/tcp': [{ HostIp: '127.0.0.1', HostPort: port }] } } },
    ]
    const docker = async (args: string[]) => {
      if (args[0] === 'run') script = args[args.indexOf('-e') + 1]
      if (args[0] === 'inspect') return ok(JSON.stringify(inspect))
      return ok(args[0] === 'ps' && args[1] === '-q' ? 'aaa\n' : '')
    }
    await labVm.publishPorts(docker, 'p', async () => ({ kind: 'ok' }), 'kovo:1')
    // Run the relay script in-process, with 127.0.0.2 standing in for the guest NIC address.
    let relay: import('node:net').Server | undefined
    const relayNet = { ...net, createServer: (h: any) => (relay = net.createServer(h)) }
    runInNewContext(script, {
      process: { argv: ['node', '127.0.0.2', port], getBuiltinModule: () => relayNet },
      Number,
    })
    t.after(() => relay?.close())
    await new Promise<void>(r => (relay!.listening ? r() : relay!.once('listening', () => r())))
    const reply = await new Promise<string>((resolve, reject) => {
      const c = net.connect(Number(port), '127.0.0.2')
      let data = ''
      c.on('data', d => (data += d))
      c.on('end', () => resolve(data))
      c.on('error', reject)
    })
    assert.equal(reply, 'pong')
  },
)

test('the stack on the Kovo VM binds the guest NIC, uses the guest Docker socket and forwards the dashboard once', async t => {
  const home = tempDir(t, 'kovo-stack-vm-')
  const runs: { cmd: string; args: string[]; env: Record<string, string> }[] = []
  const published: string[] = []
  const runtime = {
    kind: 'ready',
    engine: 'kovo-vm',
    dockerHost: `unix://${home}/run/docker.sock`,
    dockerArgv: (a: string[]) => ['kdocker', ...a],
    composeArgv: (a: string[]) => ['kcompose', ...a],
    publish: async (f: { hostPort: number; guestPort: number }) => {
      published.push(`${f.hostPort}->${f.guestPort}`)
      return { kind: 'ok' }
    },
  }
  const ctx = {
    platform: 'linux',
    homedir: home,
    cwd: home,
    env: { KOVO_HOME: home },
    stackRuntime: runtime,
    runner: async (cmd: string, args: string[], options: { env: Record<string, string> }) => {
      runs.push({ cmd, args, env: options.env })
      return ok()
    },
  }
  const config = stack.resolveStackConfig(ctx, home)
  await stack.compose(ctx, config, ['ps'])
  await stack.compose(ctx, config, ['up', '-d'])
  assert.deepEqual(
    published,
    [`${config.port}->${config.port}`],
    'one idempotent forward per stack config',
  )
  for (const run of runs) {
    assert.equal(run.cmd, 'kcompose')
    assert.equal(
      run.env.KOVO_BIND_HOST,
      '0.0.0.0',
      'QEMU forwards to the guest NIC, never its loopback',
    )
    assert.equal(
      run.env.KOVO_DOCKER_SOCK,
      '/var/run/docker.sock',
      'docker-proxy mounts the guest socket',
    )
    assert.equal(run.env.DOCKER_HOST, runtime.dockerHost)
  }
  assert.equal(config.origin, `http://127.0.0.1:${config.port}`, 'the host still opens loopback')

  const blocked = {
    ...runtime,
    publish: async () => ({ kind: 'failed', reason: 'Could not set up host forwarding rule' }),
  }
  const fresh = stack.resolveStackConfig(ctx, home)
  await assert.rejects(
    stack.compose({ ...ctx, stackRuntime: blocked }, fresh, ['ps']),
    /could not publish its dashboard port/,
  )
})

test('the setup runtime job publishes the Kovo VM progress as its own step label', async t => {
  const home = tempDir(t, 'kovo-runtime-job-')
  const seen: unknown[] = []
  const deps = {
    ...setupJobs.jobDeps,
    runtime: (ctx: { onRuntimeNotice: (e: object) => void }) => ({
      install: async () => {
        ctx.onRuntimeNotice({
          kind: 'progress',
          label: 'downloading the Kovo VM (90 of 180 MB)',
          step: 1,
          total: 3,
        })
        seen.push(jobs.readJob(home, 'runtime').progress)
        ctx.onRuntimeNotice({
          kind: 'progress',
          label: 'booting and provisioning the Kovo VM (first boot)',
          step: 3,
          total: 3,
        })
        seen.push(jobs.readJob(home, 'runtime').progress)
        return { kind: 'ready', engine: 'kovo-vm', composeArgv: () => [], dockerArgv: () => [] }
      },
    }),
  }
  await setupJobs.runJobTask({}, home, 'runtime', { kind: 'runtime' }, deps, 0)
  assert.deepEqual(seen, [
    { label: 'downloading the Kovo VM (90 of 180 MB)', step: 1, total: 3 },
    { label: 'booting and provisioning the Kovo VM (first boot)', step: 3, total: 3 },
  ])
  assert.deepEqual(jobs.readJob(home, 'runtime').result, { kind: 'ready', engine: 'kovo-vm' })
  assert.equal(
    setupJobs.progressText(seen[0]),
    'downloading the Kovo VM (90 of 180 MB) (step 1 of 3)',
  )
})

test('the host AppArmor userns gate does not apply when Chromium runs inside the Kovo VM', t => {
  const home = tempDir(t, 'kovo-userns-vm-')
  const restricted = {
    platform: 'linux',
    readTextFile: (path: string) => {
      if (path.endsWith('apparmor_restrict_unprivileged_userns')) return '1\n'
      throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
    },
  }
  assert.equal(
    stack.checkSandboxUserns(restricted, home).ok,
    false,
    'native Docker: the host gate applies',
  )
  setupState.saveSetupState(
    home,
    setupState.selectRuntime(setupState.initialSetupState(0), 'vm', { kind: 'kvm' }).state,
  )
  const vm = stack.checkSandboxUserns(restricted, home)
  assert.equal(vm.ok, true)
  assert.match(vm.detail, /inside the Kovo VM/)
})
