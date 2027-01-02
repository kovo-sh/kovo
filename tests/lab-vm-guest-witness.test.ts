/**
 * The control protocol of a VM guest, over its own `agent.py` as a local process and the real host client (`$0`, no KVM;
 * `helpers/vm-guest-agent-process.ts` names the scripted edges): frames longer than an HTTP header, a peer that goes
 * silent, and a stream that may. The same transport in a real guest: `lab-vm-snapshot-loopback.test.ts`.
 */
import assert from 'node:assert/strict'
import { rmSync } from 'node:fs'
import { connect } from 'node:net'
import type { Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { VM_GUEST_REQUEST_MAX_BYTES } from '../src/server/core/budgets/run-safety-budgets-lab.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import {
  forwardVmGuestDockerSocket,
  readVmGuestGenerationId,
  sendVmGuestGeneration,
} from '../src/server/runtime/lab/vm/vm-guest-agent.ts'
import {
  VmGuestFrameReader,
  encodeVmGuestFrame,
} from '../src/server/runtime/lab/vm/vm-guest-frame.ts'
import { kvmGuestShape } from '../src/server/runtime/lab/vm/vm-machine-spec.ts'
import { fromTest } from './helpers/disposable.ts'
import { aarch64GuestAgent } from './helpers/vm-guest-agent-process.ts'

const CLONE = '1d2e3f40-5162-4738-894a-5b6c7d8e9fa0'
const ARM = kvmGuestShape('aarch64', { cpus: 1, memoryMiB: 512 })

/** The first bytes the peer of a loopback pair reads, or its failure. */
async function readerOf(t: TestContext, idleTimeoutMs: number, onPeer: (peer: Socket) => void) {
  const server = await listenDisposableStream(fromTest(t), onPeer, {})
  assert.ok(server.kind === 'tcp')
  const socket = connect({ host: '127.0.0.1', port: server.port })
  t.after(() => socket.destroy())
  socket.on('error', () => socket.destroy())
  return new VmGuestFrameReader(socket, { maxFrameBytes: 1 << 20, idleTimeoutMs })
}

describe('frames of the control protocol', () => {
  test('a frame is whole however it is split, and what follows it is handed back', async t => {
    const long = Buffer.alloc(300_000, 'x')
    const reader = await readerOf(t, 5_000, peer => {
      const sent = Buffer.concat([
        encodeVmGuestFrame(long),
        encodeVmGuestFrame(),
        Buffer.from('raw'),
      ])
      peer.write(sent.subarray(0, 2))
      setTimeout(() => peer.write(sent.subarray(2)), 20)
    })
    assert.ok((await reader.next()).equals(long))
    assert.equal((await reader.next()).length, 0)
    assert.equal(reader.release().toString(), 'raw')
  })

  test('a length over the limit is refused with nothing read for it, and a silent peer ends', async t => {
    const length = Buffer.from([0x7f, 0xff, 0xff, 0xff])
    const huge = await readerOf(t, 5_000, peer => void peer.write(length))
    await assert.rejects(huge.next(), /a frame of 2147483647 bytes, over 1048576/)
    const silent = await readerOf(t, 100, peer => void peer.write(length.subarray(0, 3)))
    await assert.rejects(silent.next(), /nothing arrived for 100 ms/)
  })

  test('the guest drops a silent, an oversized and an unsealed request, and serves the next', async t => {
    const { target } = await aarch64GuestAgent(t, tmpdir(), 0.3)
    /** Resolves once the guest closed. */
    const dropped = (bytes: Buffer) =>
      new Promise<void>((resolve, reject) => {
        const socket = connect({ host: '127.0.0.1', port: target.hostPort }, () =>
          socket.write(bytes),
        )
        socket.setTimeout(4_000, () => socket.destroy(new Error('the guest never closed')))
        socket.on('error', err =>
          (err as { code?: string }).code === 'ECONNRESET' ? 0 : reject(err),
        )
        socket.on('close', () => resolve()).resume()
      })
    const over = Buffer.alloc(4)
    over.writeUInt32BE(VM_GUEST_REQUEST_MAX_BYTES + 1)
    for (const bytes of [
      Buffer.alloc(0),
      Buffer.from([0, 0, 0, 99, 1]),
      over,
      encodeVmGuestFrame(Buffer.alloc(32), Buffer.from('{"op":"clock_read"}')),
    ])
      await dropped(bytes)
    await sendVmGuestGeneration(target, ARM, CLONE, t.signal)
    assert.equal(await readVmGuestGenerationId(target, t.signal), CLONE)
  })

  test('an accepted docker stream may stay silent longer than a request may', async t => {
    const { target, state } = await aarch64GuestAgent(t, tmpdir(), 0.2)
    const engineSocket = join(state, 'docker.sock')
    rmSync(engineSocket)
    const answerLate = (socket: Socket) =>
      void socket.on('data', () => setTimeout(() => socket.end('late'), 700))
    await listenDisposableStream(fromTest(t), answerLate, { socketPath: engineSocket })
    const socketPath = join(state, 'host.sock')
    await forwardVmGuestDockerSocket(fromTest(t), {
      ...{ target, socketPath, signal: t.signal, onRefused: err => assert.fail(String(err)) },
    })
    const answer = await new Promise<string>((resolve, reject) => {
      let got = ''
      const client = connect({ path: socketPath }, () => client.write('ask'))
      client.on('data', data => (got += data.toString()))
      client.on('error', reject).on('close', () => resolve(got))
    })
    assert.equal(answer, 'late')
  })
})
