/**
 * The witness of a VM clone, over the guest's own `agent.py` as a local process and the real host client (`$0`, no KVM;
 * `helpers/vm-guest-agent-process.ts` names the scripted edges): frames longer than an HTTP header, a peer that goes
 * silent, what a fence reads and what it refuses to read, truncation that no later fence clears, and state that never
 * outlives the generation it was armed under. The same transport in a real guest: `lab-vm-snapshot-loopback.test.ts`.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  linkSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { connect } from 'node:net'
import type { Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import {
  VM_GUEST_REQUEST_MAX_BYTES,
  VM_GUEST_WITNESS_BYTES,
  VM_GUEST_WITNESS_MAX_ENTRIES,
} from '../src/server/core/budgets/run-safety-budgets-lab.ts'
import type { ForkWitnessPort } from '../src/server/core/ports/guest-witness-ports.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import { witnessMountsOn } from '../src/server/runtime/lab/lab-fork-witness-mount.ts'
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
import { openVmGuestWitness } from '../src/server/runtime/lab/vm/vm-guest-witness.ts'
import { assertNever } from '../src/shared/run-status.ts'
import { fromTest } from './helpers/disposable.ts'
import { HEALTHY, runOver, scripted } from './helpers/scripted-qemu.ts'
import { aarch64GuestAgent } from './helpers/vm-guest-agent-process.ts'

const TEMPLATE = '7c1f3a52-9d0e-4b6a-8f21-0a1b2c3d4e5f'
const CLONE = '1d2e3f40-5162-4738-894a-5b6c7d8e9fa0'
const ARM = kvmGuestShape('aarch64', { cpus: 1, memoryMiB: 512 })

/** The agent of a clone whose generation is {@link CLONE}, and the host's witness of it. */
async function clone(t: TestContext) {
  const agent = await aarch64GuestAgent(t, tmpdir())
  const { target, witnessDir } = agent
  await sendVmGuestGeneration(target, ARM, CLONE, t.signal)
  const opened = (generationId: string, lifetime = t.signal) =>
    openVmGuestWitness({ agent: target, generationId, netnsPids: [process.pid], lifetime })
  const { witness, plant } = opened(CLONE)
  const fence = (subDir: string, sinceSeq = 0) => witness.fence(subDir, sinceSeq, t.signal)
  const drop = (subDir: string, name: string, bytes: string | Buffer) =>
    writeFileSync(join(witnessDir, subDir, name), bytes)
  return {
    ...agent,
    opened,
    witness,
    plant,
    fence,
    drop,
    arm: (d: string) => witness.arm(d, t.signal),
  }
}

const complete = (
  dropEntries: { name: string; bytesUtf8: string }[],
  loopbackRequests: { target: string; bodyUtf8: string }[] = [],
) => ({ kind: 'complete', dropEntries, loopbackRequests })
const truncated = (reason: string) => ({ kind: 'truncated', reason })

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

describe('what a fence reads', () => {
  test('drops arrive once each, a changed one again, whatever their size', async t => {
    const { arm, fence, drop, witnessDir } = await clone(t)
    await arm('w1')
    assert.equal(statSync(join(witnessDir, 'w1')).mode & 0o777, 0o777, 'any container user drops')
    assert.deepEqual(await fence('w1'), { nextSeq: 0, capture: complete([]) })
    // JSON's worst: six bytes on the wire for each of these.
    const big = '\u0001'.repeat(1 << 20)
    drop('w1', 'a', 'é\n')
    drop('w1', 'b', big)
    const first = await fence('w1')
    const both = complete([
      { name: 'a', bytesUtf8: 'é\n' },
      { name: 'b', bytesUtf8: big },
    ])
    assert.deepEqual(first, { nextSeq: 2, capture: both })
    assert.deepEqual(await fence('w1', 2), { nextSeq: 2, capture: complete([]) })
    drop('w1', 'a', 'changed')
    const changed = complete([{ name: 'a', bytesUtf8: 'changed' }])
    assert.deepEqual(await fence('w1', 2), { nextSeq: 3, capture: changed })
    assert.deepEqual(await fence('w1', 2), { nextSeq: 3, capture: changed }, 'asked again')
  })

  test('the listener answers 204 and keeps the raw target and body, for every armed directory', async t => {
    const { arm, fence, listening, noted, state } = await clone(t)
    await arm('w1')
    const port = await listening('WitnessSink')
    await arm('w2')
    const [entered, ...again] = noted('setns')
    const network = statSync(join(state, 'netns', String(process.pid))).ino
    const CLONE_NEWNET = 0x40000000
    assert.deepEqual([entered, again], [[network, CLONE_NEWNET], []], 'one listener a network')
    const ask = (head: string, body = '') =>
      new Promise<string>((resolve, reject) => {
        let got = ''
        const socket = connect({ host: '127.0.0.1', port }, () =>
          socket.write(`${head} HTTP/1.1\r\nHost: x\r\n${body}`),
        )
        socket.on('data', data => (got += data.toString()))
        socket.on('error', reject).on('close', () => resolve(got))
      })
    const answers = [
      await ask('GET //a/../b?q=%00&r=1', '\r\n'),
      await ask('PROPFIND /c', 'Content-Length: 4\r\n\r\n\u0001é='),
      await ask(
        'POST /d',
        'Transfer-Encoding: chunked\r\n\r\n3;x=y\r\nabc\r\n2\r\nde\r\n0\r\n\r\n',
      ),
    ]
    for (const answer of answers) assert.match(answer, /^HTTP\/1\.0 204 /)
    const requests = [
      { target: '//a/../b?q=%00&r=1', bodyUtf8: '' },
      { target: '/c', bodyUtf8: '\u0001é=' },
      { target: '/d', bodyUtf8: 'abcde' },
    ]
    for (const subDir of ['w1', 'w2'])
      assert.deepEqual(await fence(subDir), { nextSeq: 3, capture: complete([], requests) })
    // A body that never came whole is not left out quietly.
    const cut = connect({ host: '127.0.0.1', port }, () =>
      cut.end('POST /e HTTP/1.1\r\nContent-Length: 9\r\n\r\nabc'),
    )
    await new Promise(resolve => cut.resume().on('close', resolve))
    assert.deepEqual((await fence('w1', 3)).capture, truncated('fence_failed'))
  })
})

describe('what a fence refuses stays refused', () => {
  const outside = join(import.meta.dirname, 'lab-vm-guest-witness.test.ts')
  for (const [what, reason, plant] of [
    ['a symlink', 'non_regular', (dir: string) => symlinkSync(outside, join(dir, 'x'))],
    ['a FIFO', 'non_regular', (dir: string) => void execFileSync('mkfifo', [join(dir, 'x')])],
    ['a directory', 'non_regular', (dir: string) => mkdirSync(join(dir, 'x'))],
    ['no UTF-8', 'non_utf8', (dir: string) => writeFileSync(join(dir, 'x'), Buffer.from([0xff]))],
    [
      'more bytes than the tmpfs has',
      'oversized',
      (dir: string) => writeFileSync(join(dir, 'x'), Buffer.alloc(VM_GUEST_WITNESS_BYTES + 1)),
    ],
  ] as const)
    test(`${what} is ${reason}, and gone it still is`, async t => {
      const { arm, fence, drop, witnessDir, opened } = await clone(t)
      await arm('w1')
      drop('w1', 'before', 'seen')
      plant(join(witnessDir, 'w1'))
      assert.deepEqual(await fence('w1'), { nextSeq: 0, capture: truncated(reason) })
      rmSync(join(witnessDir, 'w1', 'x'), { recursive: true })
      assert.deepEqual((await fence('w1')).capture, truncated(reason))
      // The guest's own latch, not only the host's.
      const other = await opened(CLONE).witness.fence('w1', 0, t.signal)
      assert.deepEqual(other.capture, truncated(reason))
    })

  test('another directory in place of the armed one is never read', async t => {
    const { arm, fence, witnessDir } = await clone(t)
    await arm('w1')
    renameSync(join(witnessDir, 'w1'), join(witnessDir, 'moved'))
    mkdirSync(join(witnessDir, 'w1'))
    assert.deepEqual((await fence('w1')).capture, truncated('non_regular'))
  })

  test('the entry ceiling is reached by one drop too many, and never left', async t => {
    const { arm, fence, drop, witnessDir } = await clone(t)
    await arm('w1')
    await arm('w2')
    drop('w1', 'f', 'x')
    for (let at = 1; at < VM_GUEST_WITNESS_MAX_ENTRIES; at += 1)
      linkSync(join(witnessDir, 'w1', 'f'), join(witnessDir, 'w1', `f${at}`))
    const full = await fence('w1')
    assert.equal(full.nextSeq, VM_GUEST_WITNESS_MAX_ENTRIES)
    assert.equal(full.capture.kind, 'complete', 'the ceiling itself still fits')
    // Counted over all fences: the drops before are gone from the directory, not from the ledger.
    rmSync(join(witnessDir, 'w1', 'f1'))
    drop('w1', 'late', 'y')
    const over = { nextSeq: full.nextSeq, capture: truncated('entry_ceiling') }
    assert.deepEqual(await fence('w1', full.nextSeq), over)
    rmSync(join(witnessDir, 'w1', 'late'))
    assert.deepEqual(await fence('w1', full.nextSeq), over)
    assert.deepEqual((await fence('w2')).capture, complete([]), 'its neighbour is untouched')
  })

  test('a fence the guest never answered is truncated on the host for good; an abort is an abort', async t => {
    const { arm, fence, drop, witness } = await clone(t)
    assert.deepEqual((await fence('w1')).capture, truncated('fence_failed'), 'never armed')
    await arm('w1')
    drop('w1', 'a', 'x')
    assert.deepEqual((await fence('w1')).capture, truncated('fence_failed'))
    const reason = new Error('round over')
    await assert.rejects(witness.fence('w2', 0, AbortSignal.abort(reason)), reason)
  })
})

test('nothing armed before the restore is read after it, and a stale generation is refused', async t => {
  const { target, opened, drop, fence, arm, witnessDir } = await clone(t)
  await sendVmGuestGeneration(target, ARM, TEMPLATE, t.signal)
  const template = opened(TEMPLATE).witness
  await template.arm('w1', t.signal)
  drop('w1', 'a', 'of the template')
  assert.equal((await template.fence('w1', 0, t.signal)).nextSeq, 1)
  await assert.rejects(arm('w0'), /closed before its reply/, 'the guest is no clone yet')

  await sendVmGuestGeneration(target, ARM, CLONE, t.signal)
  await assert.rejects(template.arm('w3', t.signal), /closed before its reply/)
  assert.throws(() => statSync(join(witnessDir, 'w3')), /ENOENT/)
  assert.deepEqual((await template.fence('w1', 1, t.signal)).capture, truncated('fence_failed'))
  await arm('w2')
  assert.deepEqual(await fence('w2'), { nextSeq: 0, capture: complete([]) })
  assert.deepEqual((await fence('w1')).capture, truncated('fence_failed'))
})

test('a sentinel is one read-only file, never planted twice or outside the witness directory', async t => {
  const { plant, witnessDir, noted } = await clone(t)
  const sentinel = { name: 'kovo-fs-1', secretName: 'secret-1', secretHex: 'ab12' }
  await plant(sentinel, t.signal)
  const path = join(witnessDir, 'kovo-fs-1', 'secret-1')
  assert.equal(readFileSync(path, 'utf8'), 'ab12')
  assert.equal(statSync(path).mode & 0o777, 0o444)
  assert.equal(statSync(join(witnessDir, 'kovo-fs-1')).mode & 0o777, 0o755)
  for (const refused of [
    sentinel,
    { ...sentinel, name: '../escape' },
    { ...sentinel, name: '..' },
    { ...sentinel, name: 'n2', secretName: 'a/b' },
  ])
    await assert.rejects(plant(refused, t.signal), /closed before its reply/)
  const [argv] = noted('mounts') as [string[]]
  assert.deepEqual(argv.slice(0, 5), [
    ...['mount', '-t', 'tmpfs', '-o'],
    'size=4M,nr_inodes=256,mode=1777,noexec,nosuid,nodev',
  ])
})

test('a clone carries its witness as its sentinel site; an occupied mount point carries none', async t => {
  const portOf = (port: ForkWitnessPort): string => {
    switch (port.kind) {
      case 'bound':
        return port.backend === 'kvm_guest'
          ? `${port.backend} ${port.witnessDir} ${port.witnessUrl}`
          : port.backend
      case 'unavailable':
        return port.reason
      default:
        return assertNever(port)
    }
  }
  const { input, signal } = await scripted(t, HEALTHY)
  const { run, target } = runOver(input)
  const out = await run.clone(target, signal)
  assert.ok(out.kind === 'launched', out.kind)
  const { universe, lifetime } = out.lease
  t.after(() => lifetime.close())
  const { fsSentinel } = universe
  assert.ok(fsSentinel.kind === 'guest_witness')
  const bound = 'kvm_guest /run/kovo-witness http://127.0.0.1:27204'
  assert.equal(portOf(fsSentinel.witness), bound)
  await lifetime.close()
  await assert.rejects(fsSentinel.witness.arm('w1', signal), 'it ends with its clone')
  await run.close()

  const mount = 'type=bind,source=/run/kovo-witness,target=/run/kovo-witness'
  assert.deepEqual(witnessMountsOn({ kind: 'guest' }, [{ target: '/data' }]), [mount])
  assert.deepEqual(witnessMountsOn({ kind: 'host' }, []), [])
  for (const target of ['/run', '/run/kovo-witness/', '/run/kovo-witness/sub'])
    assert.deepEqual(witnessMountsOn({ kind: 'guest' }, [{ target }]), [], target)
})
