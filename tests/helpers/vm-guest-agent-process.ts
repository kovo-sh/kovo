/**
 * The guest's own `agent.py` as a process of this host, and the sealed frames of its protocol. The build context comes
 * from the real recipe through a `docker` shim. What needs root or a guest is scripted: the RNG ioctls, entering a network
 * namespace and the witness `tmpfs` mount (each recorded), and fixed ports are free ones. The network namespace of a
 * process is a file of `state/netns` named by its pid, so that a host without `/proc` can play the guest too.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { connect } from 'node:net'
import type { Socket } from 'node:net'
import { join } from 'node:path'
import { createInterface } from 'node:readline'
import type { TestContext } from 'node:test'
import { vmGuestMac } from '../../src/server/runtime/lab/vm/vm-guest-agent.ts'
import {
  VmGuestFrameReader,
  encodeVmGuestFrame,
} from '../../src/server/runtime/lab/vm/vm-guest-frame.ts'
import { provisionVmGuestImage } from '../../src/server/runtime/lab/vm/vm-guest-image.ts'
import { startForTest } from './spawn-async.ts'

const AGENT_HARNESS = String.raw`
import errno, fcntl, json, os, socketserver, subprocess, sys
context, state, io_timeout = sys.argv[1:]
def note(name, value):
    with open(state + "/" + name, "a") as f: f.write(json.dumps(value) + "\n")
def ioctl(fd, request, arg=b""):
    if os.path.exists(state + "/refuse"): raise PermissionError("ioctl refused")
    note("ioctls", [fd.name, request, arg.hex()])
fcntl.ioctl = ioctl
os.CLONE_NEWNET = 0x40000000
os.setns = lambda fd, kind: note("setns", [os.fstat(fd).st_ino, kind])
subprocess.run = lambda argv, check: note("mounts", argv)
activate = socketserver.TCPServer.server_activate
def announce(self):
    activate(self); print(self.RequestHandlerClass.__name__, self.server_address[1], flush=True)
socketserver.TCPServer.server_activate = announce
open(state + "/docker.sock", "w").close()
source = open(context + "/agent.py").read()
for old, new in [
    ("/agent.key", context + "/agent.key"), ("/var/run/docker.sock", state + "/docker.sock"), ("/run/kovo-witness", state + "/witness"),
    ("/proc/%d/ns/net", state + "/netns/%d"),
    ('"0.0.0.0", 7000', '"127.0.0.1", 0'), ('"0.0.0.0", 8080', '"127.0.0.1", 0'), ('"127.0.0.1", 27204', '"127.0.0.1", 0'),
    ("IO_TIMEOUT = 60\n", "IO_TIMEOUT = " + io_timeout + "\n"),
]:
    assert old in source, old
    source = source.replace(old, new)
exec(compile(source, "agent.py", "exec"), {"__name__": "agent"})
`

export interface GuestAgentProcess {
  readonly target: { readonly hostPort: number; readonly key: Buffer }
  /** The agent's witness directory. */
  readonly witnessDir: string
  readonly state: string
  /** Every line the scripted edge `name` noted. */
  readonly noted: (name: string) => unknown[]
  /** The port of the next listener of `handler` the agent opens. */
  readonly listening: (handler: string) => Promise<number>
}

/** Run the `agent.py` of the build context `context`. */
export async function startGuestAgent(
  t: TestContext,
  input: {
    readonly context: string
    readonly key: Buffer
    readonly home: string
    readonly env: NodeJS.ProcessEnv
    readonly ioTimeoutSec?: number
  },
): Promise<GuestAgentProcess> {
  const { context, key, home, env, ioTimeoutSec = 30 } = input
  const state = join(home, 'state')
  mkdirSync(join(state, 'netns'), { recursive: true })
  writeFileSync(join(state, 'netns', String(process.pid)), '')
  const argv = ['-c', AGENT_HARNESS, context, state, String(ioTimeoutSec)]
  const { child, output } = startForTest(t, 'python3', argv, { cwd: home, env })
  assert.ok(child.stdout)
  const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]()
  const listening = async (handler: string): Promise<number> => {
    for (;;) {
      const { value, done } = await lines.next()
      if (done === true) return assert.fail(`no ${handler} listens: ${output()}`)
      const [name, port] = String(value).split(' ')
      if (name === handler) return Number(port)
    }
  }
  const hostPort = await listening('Agent')
  const noted = (name: string): unknown[] =>
    readFileSync(join(state, name), 'utf8')
      .trimEnd()
      .split('\n')
      .map(line => JSON.parse(line) as unknown)
  return { target: { hostPort, key }, witnessDir: join(state, 'witness'), state, noted, listening }
}

/** The aarch64 agent, whose generation id is the one the host sends, built by its recipe through a `docker` shim. */
export async function aarch64GuestAgent(
  t: TestContext,
  base: string,
  ioTimeoutSec?: number,
): Promise<GuestAgentProcess> {
  const home = mkdtempSync(join(base, 'vm-guest-agent-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const context = join(home, 'context')
  mkdirSync(join(home, 'bin'))
  const shim =
    '#!/bin/sh\nset -e\nfor context; do :; done\nout="${4#type=local,dest=}"\nmkdir -p "$out"\n' +
    `cp -r "$context" '${context}'\nfor file in guest.qcow2 vmlinuz initrd; do echo > "$out/$file"; done\n`
  writeFileSync(join(home, 'bin', 'docker'), shim, { mode: 0o755 })
  const env = { ...process.env, HOME: home, PATH: `${join(home, 'bin')}:${process.env.PATH}` }
  const { agentKey } = await provisionVmGuestImage({
    ...{ kovoHome: join(home, '.kovo'), env, signal: t.signal, arch: 'aarch64' },
  })
  return startGuestAgent(t, {
    ...{ context, key: agentKey, home, env },
    ...(ioTimeoutSec === undefined ? {} : { ioTimeoutSec }),
  })
}

/** The frames that arrive on `socket`, whatever their size. */
export const framesOf = (socket: Socket): VmGuestFrameReader =>
  new VmGuestFrameReader(socket, { maxFrameBytes: 2 ** 31, idleTimeoutMs: 20_000 })

/** One sealed frame of `body`; `parts` are what its MAC binds before it. */
export const sealedFrame = (
  key: Buffer,
  direction: 'request' | 'reply',
  parts: readonly string[],
  body: string,
): Buffer =>
  encodeVmGuestFrame(
    Buffer.from(vmGuestMac(key, direction, [...parts, body]), 'hex'),
    Buffer.from(body),
  )

/** The MAC (hex) and body of a sealed frame. */
export const openFrame = (frame: Buffer): { readonly mac: string; readonly body: string } => ({
  mac: frame.toString('hex', 0, 32),
  body: frame.toString('utf8', 32),
})

/** Send one sealed operation, as the host does; `null` when the guest drops the connection without a reply. */
export async function sendToGuest(port: number, key: Buffer, operation: object): Promise<unknown> {
  const socket = connect({ host: '127.0.0.1', port })
  socket.on('error', () => socket.destroy())
  try {
    const frames = framesOf(socket)
    const { challenge } = JSON.parse(String(await frames.next())) as { challenge: string }
    const body = JSON.stringify({ ...operation, nonce: 'ab'.repeat(32) })
    socket.write(sealedFrame(key, 'request', [challenge], body))
    const reply = await frames.next().catch((err: unknown) => {
      assert.match(String(err), /closed before its reply/)
      return null
    })
    return reply === null ? null : JSON.parse(openFrame(reply).body)
  } finally {
    socket.destroy()
  }
}
