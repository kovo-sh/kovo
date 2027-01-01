/**
 * `linux-vm.mjs` is the entry point of the Kovo VM on Linux, and its siblings hold the parts: the QEMU process, ssh to the
 * guest, and the guest's Docker. Each part runs here over fakes (no QEMU, no ssh, a temp home), with the exact ssh command
 * lines installed VMs are reached with, and no sibling imports the entry point back.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import * as fsPromises from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'

const vm: any = await import('../packages/cli/src/runtime/linux-vm.mjs' as string)
const qemu: any = await import('../packages/cli/src/runtime/linux-vm-qemu.mjs' as string)
const guest: any = await import('../packages/cli/src/runtime/linux-vm-ssh.mjs' as string)
const docker: any = await import('../packages/cli/src/runtime/linux-vm-docker.mjs' as string)
const RUNTIME = resolve(import.meta.dirname, '../packages/cli/src/runtime')
const PID = '4242'

interface Call {
  cmd: string
  args: string[]
  opts: { env?: Record<string, string>; timeoutMs?: number }
}
const ok = { code: 0, stdout: '', stderr: '' }

/** A temp home whose VM runs as {@link PID}; `answer` is what each command says. */
function computer(t: TestContext, answer: (call: Call) => typeof ok = () => ok) {
  const homedir = mkdtempSync(join(tmpdir(), 'kovo-vm-modules-'))
  t.after(() => rmSync(homedir, { recursive: true, force: true }))
  const p = vm.vmPaths(homedir)
  for (const dir of [p.vm, p.run, p.logs]) mkdirSync(dir, { recursive: true })
  writeFileSync(p.pidfile, `${PID}\n`)
  const calls: Call[] = []
  const slept: number[] = []
  const ctx = {
    homedir,
    exec: (cmd: string, args: string[], opts: Call['opts']) => {
      calls.push({ cmd, args, opts })
      return Promise.resolve(answer({ cmd, args, opts }))
    },
    fs: {
      ...fsPromises,
      readFile: (path: string, encoding: 'utf8') =>
        path === `/proc/${PID}/cmdline`
          ? Promise.resolve(`qemu\0-drive\0if=virtio,file=${p.disk}\0`)
          : fsPromises.readFile(path, encoding),
    },
    sleep: (ms: number) => Promise.resolve(void slept.push(ms)),
    log: () => {},
  }
  return { p, ctx, calls, slept }
}

const sshOptions = (p: Record<string, string>): string[] => [
  ...['-F', '/dev/null', '-i', p.sshKey!, '-p', '2222'],
  ...['-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=5'],
  ...['-o', `UserKnownHostsFile=${p.knownHosts}`, '-o', 'StrictHostKeyChecking=accept-new'],
  ...['-o', 'HostKeyAlias=kovo-vm', '-o', 'LogLevel=INFO'],
]

test('the keypair is made once, in OpenSSH formats, and only its owner reads the private key', async t => {
  const { p, ctx } = computer(t)
  const line: string = await guest.ensureKeypair(ctx, p)
  assert.equal(readFileSync(p.sshPub, 'utf8'), `${line}\n`)
  assert.equal(statSync(p.sshKey).mode & 0o777, 0o600)
  const [type, blob, comment] = line.split(' ')
  assert.deepEqual([type, comment], ['ssh-ed25519', 'kovo-vm'])
  const pem = readFileSync(p.sshKey, 'utf8')
  assert.match(
    pem,
    /^-----BEGIN OPENSSH PRIVATE KEY-----\n[\w+/=\n]+\n-----END OPENSSH PRIVATE KEY-----\n$/,
  )
  const body = Buffer.from(pem.split('\n').slice(1, -2).join(''), 'base64')
  assert.equal(body.subarray(0, 15).toString(), 'openssh-key-v1\0')
  assert.ok(body.includes(Buffer.from(blob!, 'base64')), 'the private file names its public key')
  assert.equal(await guest.ensureKeypair(ctx, p), line)
  assert.equal(readFileSync(p.sshKey, 'utf8'), pem)
})

test('a command in the guest uses only the key and the pinned host key of Kovo', async t => {
  const { p, ctx, calls } = computer(t)
  await guest.ssh(ctx, p, 2222, ['sync'])
  const args = [...sshOptions(p), 'root@127.0.0.1', 'sync']
  assert.deepEqual(calls, [{ cmd: 'ssh', args, opts: { timeoutMs: 30_000 } }])
})

test('the wait for Docker logs in first, then asks Docker, and ends when QEMU does', async t => {
  let refusals = 2
  let version = '29.0.0\n'
  const { p, ctx, calls, slept } = computer(t, ({ args }) => {
    if (refusals-- > 0) return { code: 255, stdout: '', stderr: 'Connection closed\n' }
    return args.at(-1) === 'true' ? ok : { ...ok, stdout: version }
  })
  const budget = { login: 3, docker: 1 }
  assert.deepEqual(await docker.waitForDocker(ctx, p, 2222, budget), { kind: 'ready' })
  const asked = calls.map(call => call.args.at(-1))
  assert.deepEqual(asked, ['true', 'true', 'true', "docker info --format '{{.ServerVersion}}'"])
  assert.deepEqual(slept, [2_000, 2_000])

  // Some docker clients end with 0 and an empty line while no engine runs.
  version = '\n'
  assert.equal((await docker.waitForDocker(ctx, p, 2222, budget)).kind, 'no_docker')

  refusals = 3
  const refused = await docker.waitForDocker(ctx, p, 2222, budget)
  assert.equal(
    docker.notReadyText(refused),
    "The Kovo VM did not accept Kovo's ssh login after 3 attempts (last ssh error: exit 255: Connection closed)",
  )
  rmSync(p.pidfile)
  assert.equal(await qemu.livePid(ctx, p), null)
  assert.equal((await docker.waitForDocker(ctx, p, 2222, budget)).kind, 'died')
})

test('the Docker forward is one ssh master with a private socket, and it is taken down whole', async t => {
  const pc = computer(t, ({ cmd, args }) => {
    if (args.includes('check')) return { ...ok, code: 255 }
    if (cmd === 'sh')
      for (const file of [pc.p.dockerSocket, pc.p.sshControl]) writeFileSync(file, '')
    return ok
  })
  const { p, ctx, calls } = pc
  assert.deepEqual(await docker.ensureDockerForward(ctx, p, 2222), { kind: 'ok' })
  assert.deepEqual(calls.at(-1), {
    cmd: 'sh',
    args: [
      ...['-c', 'exec "$@" </dev/null >/dev/null 2>>"$KOVO_VM_SSH_LOG"', 'sh', 'ssh'],
      ...sshOptions(p),
      ...['-f', '-N', '-M', '-S', p.sshControl, '-o', 'ExitOnForwardFailure=yes'],
      ...['-o', 'StreamLocalBindUnlink=yes', '-o', 'StreamLocalBindMask=0177'],
      ...['-L', `${p.dockerSocket}:/var/run/docker.sock`, 'root@127.0.0.1'],
    ],
    opts: { env: { KOVO_VM_SSH_LOG: p.sshLog }, timeoutMs: 30_000 },
  })
  assert.equal(statSync(p.dockerSocket).mode & 0o777, 0o600)
  await docker.stopDockerForward(ctx, p)
  assert.deepEqual(calls.at(-1)?.args, ['-S', p.sshControl, '-O', 'exit', 'root@127.0.0.1'])
  assert.ok(!existsSync(p.dockerSocket) && !existsSync(p.sshControl))
})

/**
 * QEMU's own socket, which serves one session at a time. `rules`: where it forwards each port of this computer to; `others`: the ports of
 * another program; `said`: every monitor command.
 */
function monitorOf(rules: Map<number, number>, others: Set<number> = new Set()) {
  const said: string[] = []
  const monitor = (line: string): string => {
    said.push(line)
    if (line === 'info usernet') {
      const row = ([from, to]: [number, number]) =>
        `  TCP[HOST_FORWARD]  12       127.0.0.1 ${from}       10.0.2.15 ${to}     0     0\r\n`
      const head =
        '  Protocol[State]    FD  Source Address  Port   Dest. Address  Port RecvQ SendQ\r\n'
      return `Hub -1 (net0):\r\n${head}${[...rules].map(row).join('')}`
    }
    const [, command, from, to] =
      /^hostfwd_(add|remove) net0 tcp:127\.0\.0\.1:(\d+)(?:-:(\d+))?$/.exec(line)!
    const port = Number(from)
    if (command === 'remove')
      return `host forwarding rule for tcp:127.0.0.1:${port} ${rules.delete(port) ? 'removed' : 'not found'}\r\n`
    if (rules.has(port) || others.has(port))
      return `could not set up host forwarding rule 'tcp:127.0.0.1:${port}-:${to}'\r\n`
    rules.set(port, Number(to))
    return ''
  }
  let last: Promise<void> = Promise.resolve()
  const connectUnix = async () => {
    const before = last
    let end = () => {}
    last = new Promise(resolve => (end = resolve))
    await before
    const on: Record<string, (chunk: string) => void> = {}
    const say = (message: unknown) => setImmediate(() => on.data?.(`${JSON.stringify(message)}\n`))
    say({ QMP: {} })
    const write = (text: string) => {
      const { execute, id, arguments: asked } = JSON.parse(text)
      const state = execute === 'query-status' ? { status: 'running' } : {}
      say({
        id,
        return: execute === 'human-monitor-command' ? monitor(asked['command-line']) : state,
      })
    }
    return {
      write,
      on: (event: string, cb: (chunk: string) => void) => (on[event] = cb),
      destroy: () => end(),
    }
  }
  return { said, connectUnix }
}

/** The VM runs, and Kovo has written down these forwards of it. */
function forwarding(t: TestContext, forwards: object[], qemu: ReturnType<typeof monitorOf>) {
  const { p, ctx } = computer(t)
  writeFileSync(p.disk, '')
  writeFileSync(p.runState, JSON.stringify({ sshPort: 2222, accel: 'kvm', forwards }))
  return {
    ctx: { ...ctx, net: { connectUnix: qemu.connectUnix } },
    p,
    recorded: () => JSON.parse(readFileSync(p.runState, 'utf8')).forwards,
  }
}
const DASHBOARD = { hostPort: 8000, guestPort: 8000 }

test("two of Kovo's processes that forward the same port at the same time both have it, and a third one's stays on record", async t => {
  const rules = new Map<number, number>()
  const qemu = monitorOf(rules)
  const { ctx, p, recorded } = forwarding(t, [], qemu)
  // Each has read that there is no rule before one of them makes it.
  const wanted = [DASHBOARD, DASHBOARD, { hostPort: 3000, guestPort: 3000 }]
  let reads = 0
  let allRead = () => {}
  const all = new Promise<void>(resolve => (allRead = resolve))
  const readFile = async (path: string, encoding: 'utf8') => {
    const text = await ctx.fs.readFile(path, encoding)
    if (path === p.runState && ++reads <= wanted.length) {
      if (reads === wanted.length) allRead()
      await all
    }
    return text
  }
  const both = { ...ctx, fs: { ...ctx.fs, readFile } }
  const done = await Promise.all(wanted.map(forward => vm.forwardPort(both, forward)))
  assert.deepEqual(done, [{ kind: 'ok' }, { kind: 'ok' }, { kind: 'ok' }])
  const byPort = (a: typeof DASHBOARD, b: typeof DASHBOARD) => b.hostPort - a.hostPort
  assert.deepEqual(recorded().sort(byPort), [DASHBOARD, wanted[2]])
  assert.deepEqual(
    qemu.said.filter(line => line.includes('remove')),
    [],
    'nobody takes the rule of the other',
  )
})

test('a rule that QEMU has already is no error when it is the wanted one, and any other port is taken and stays as it is', async t => {
  // Killed between the rule and the record of it.
  const lost = forwarding(t, [], monitorOf(new Map([[8000, 8000]])))
  assert.deepEqual(await vm.forwardPort(lost.ctx, DASHBOARD), { kind: 'ok' })
  assert.deepEqual(lost.recorded(), [DASHBOARD])

  // A rule of Kovo's that leads elsewhere stays, above all its own way into the VM: QEMU starts with it, and nobody wrote it down.
  const rules = new Map([[2222, 22]])
  const ssh = forwarding(t, [], monitorOf(rules))
  const refused = await vm.forwardPort(ssh.ctx, { hostPort: 2222, guestPort: 2222 })
  assert.equal(refused.kind, 'taken')
  assert.match(refused.reason, /^port forward 2222->2222: could not set up host forwarding rule /)
  assert.deepEqual([[...rules], ssh.recorded()], [[[2222, 22]], []])

  const taken = forwarding(t, [], monitorOf(new Map([[3000, 3000]]), new Set([8000])))
  const { kind, reason } = await vm.forwardPort(taken.ctx, DASHBOARD)
  assert.equal(kind, 'taken')
  assert.match(reason, /could not set up host forwarding rule 'tcp:127\.0\.0\.1:8000-:8000'/)
  assert.deepEqual(taken.recorded(), [])
})

test('the entry point hands out the very functions of its siblings, and none imports it back', () => {
  for (const name of ['cloudInitSeed', 'GUEST_NET_ID', 'livePid', 'qemuArgs'])
    assert.equal(vm[name], qemu[name], name)
  assert.equal(vm.generateSshKeypair, guest.generateSshKeypair)
  for (const file of ['linux-vm-qemu.mjs', 'linux-vm-ssh.mjs', 'linux-vm-docker.mjs'])
    assert.doesNotMatch(
      readFileSync(join(RUNTIME, file), 'utf8'),
      /^\s*(?:import|export|\}).*\/linux-vm\.mjs/m,
    )
})
