/**
 * The snapshot-fork VM grammar admits exactly what `buildCanonicalVmArgv` emits and refuses every known snapshot or
 * isolation trap; the QMP session allows one migrate; the image-staging grammar stays apart from `sandbox-rule.ts`.
 */
import assert from 'node:assert/strict'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import type { Socket } from 'node:net'
import { connect } from 'node:net'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import { assertImageStageArgv } from '../src/server/runtime/lab/sandbox-rule-image-stage.ts'
import {
  SandboxRuleVmViolation,
  assertSandboxRuleVmArgv,
  vmFileMigrationUri,
} from '../src/server/runtime/lab/sandbox-rule-vm.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { openCorrelatedQmpSession } from '../src/server/runtime/lab/vm/qmp-session.ts'
import type {
  QmpLiveSession,
  QmpPostMigrateSession,
} from '../src/server/runtime/lab/vm/qmp-session.ts'
import { buildCanonicalVmArgv } from '../src/server/runtime/lab/vm/vm-machine-spec.ts'
import type { VmMachineSpec } from '../src/server/runtime/lab/vm/vm-machine-spec.ts'
import { fromTest } from './helpers/disposable.ts'

const RUN = '/data/runs/app-a'
const ROOT = '/data/vm/root'
const SPEC: VmMachineSpec = {
  mode: 'restore',
  shape: { cpus: 2, memoryMiB: 2048 },
  firmwareDir: `${ROOT}/usr/share/qemu`,
  ramFile: `${RUN}/ram`,
  ramWrites: 'private',
  overlayDisk: `${RUN}/f1/disk.qcow2`,
  backingDisk: `${RUN}/base.qcow2`,
  qmpSocket: '/run/user/1000/kl-abc/qmp.sock',
  generationId: '7c1f3a52-9d0e-4b6a-8f21-0a1b2c3d4e5f',
  hostForwards: [{ hostPort: 40_123, guestPort: 7000 }],
  guestForwards: [
    { guestIp: '10.0.2.100', guestPort: 8089, socketPath: '/run/user/1000/kl-abc/egress.sock' },
    { guestIp: '10.0.2.100', guestPort: 8092, socketPath: '/run/user/1000/kl-abc/smtp.sock' },
  ],
  socat: {
    argv: [
      `${ROOT}/lib/ld-musl-x86_64.so.1`,
      '--library-path',
      `${ROOT}/lib:${ROOT}/usr/lib`,
      `${ROOT}/usr/bin/socat`,
    ],
    env: {},
  },
}

/** The canonical argv with one exact text replaced (the replacement must hit). */
function argvWith(from: string, to: string): string[] {
  const { argv } = buildCanonicalVmArgv(SPEC)
  const changed = argv.map(arg => arg.replace(from, to))
  assert.notDeepEqual(changed, argv, `"${from}" is not in the canonical argv`)
  return changed
}

function refused(argv: readonly string[], code: string, detail: RegExp): void {
  assert.throws(
    () => assertSandboxRuleVmArgv(argv),
    (err: unknown) => {
      assert.ok(err instanceof SandboxRuleVmViolation, String(err))
      assert.equal(err.code, code, err.message)
      assert.match(err.message, detail)
      return true
    },
  )
}

describe('VM argv grammar', () => {
  test('admits the canonical capture and restore argv, counting each once', t => {
    let admitted = 0
    const count = (): void => void (admitted += 1)
    subscribe('lab.fork.vm_sandbox_rule.admitted', count)
    t.after(() => unsubscribe('lab.fork.vm_sandbox_rule.admitted', count))
    assertSandboxRuleVmArgv(buildCanonicalVmArgv(SPEC).argv)
    assertSandboxRuleVmArgv(buildCanonicalVmArgv({ ...SPEC, mode: 'capture' }).argv)
    assert.equal(admitted, 2)
    refused(['-enable-kvm'], 'flag_not_allowlisted', /-enable-kvm/)
    assert.equal(admitted, 2)
  })

  test('capture and restore differ only in -incoming defer; the digest names the devices alone', () => {
    const restore = buildCanonicalVmArgv(SPEC)
    const capture = buildCanonicalVmArgv({ ...SPEC, mode: 'capture' })
    assert.deepEqual(restore.argv, [...capture.argv, '-incoming', 'defer'])
    const sibling = buildCanonicalVmArgv({
      ...SPEC,
      overlayDisk: `${RUN}/f2/disk.qcow2`,
      generationId: '11111111-2222-4333-8444-555555555555',
      guestForwards: [],
    })
    assert.equal(sibling.topologyDigest, capture.topologyDigest)
    const bigger = buildCanonicalVmArgv({ ...SPEC, shape: { cpus: 4, memoryMiB: 2048 } })
    assert.notEqual(bigger.topologyDigest, capture.topologyDigest)
  })

  test('refuses a read-only, shared or /tmp RAM file', () => {
    refused(
      argvWith('share=off', 'share=off,readonly=on'),
      'flag_not_allowlisted',
      /memory-backend-file: readonly=on/,
    )
    refused(argvWith('share=off', 'share=on'), 'forbidden_value', /share "on"/)
    refused(argvWith(',share=off', ''), 'missing_required', /share/)
    refused(argvWith(`mem-path=${RUN}/ram`, 'mem-path=/tmp/ram'), 'forbidden_value', /\/tmp/)
    refused(argvWith('mem-path=/data/', 'mem-path=/data/../'), 'forbidden_value', /normalised/)
    refused(argvWith('size=2048M', 'size=1024M'), 'forbidden_value', /does not match/)
  })

  test('only a capture may write the RAM file its clones map', () => {
    const written = { ...SPEC, ramWrites: 'to_file' } as const
    assertSandboxRuleVmArgv(buildCanonicalVmArgv({ ...written, mode: 'capture' }).argv)
    refused(buildCanonicalVmArgv(written).argv, 'forbidden_value', /share "on" on a restore/)
  })

  test('refuses balloon, free page reporting and host directory sharing', () => {
    const { argv } = buildCanonicalVmArgv(SPEC)
    const extra = (...args: string[]) => [...argv, ...args]
    refused(extra('-device', 'virtio-balloon-pci'), 'flag_not_allowlisted', /virtio-balloon-pci/)
    refused(
      extra('-device', 'virtio-balloon-pci,free-page-reporting=on'),
      'flag_not_allowlisted',
      /virtio-balloon-pci/,
    )
    refused(
      argvWith('virtio-rng-pci', 'virtio-rng-pci,free-page-reporting=on'),
      'flag_not_allowlisted',
      /free-page-reporting/,
    )
    refused(
      extra('-virtfs', 'local,path=/data,mount_tag=h,security_model=none'),
      'flag_not_allowlisted',
      /-virtfs/,
    )
    refused(extra('-chardev', 'socket,id=c,path=/data/s'), 'flag_not_allowlisted', /-chardev/)
  })

  test('refuses open user networking and non-loopback forwards', () => {
    refused(argvWith(',restrict=on', ''), 'missing_required', /restrict/)
    refused(argvWith('restrict=on', 'restrict=off'), 'forbidden_value', /restrict/)
    for (const bind of ['tcp:0.0.0.0:', 'tcp::', 'tcp:192.168.1.4:', 'udp:127.0.0.1:'])
      refused(argvWith('hostfwd=tcp:127.0.0.1:', `hostfwd=${bind}`), 'forbidden_value', /hostfwd/)
    refused(argvWith('-:7000', '-:70000'), 'malformed', /TCP port/)
    refused(argvWith('restrict=on', 'restrict=on,smb=/data'), 'flag_not_allowlisted', /smb/)
  })

  test('refuses every guestfwd but the per-connection ld-musl socat launcher', () => {
    const launcher = `cmd:${SPEC.socat.argv.join(' ')} - UNIX-CONNECT:/run/user/1000/kl-abc/egress.sock`
    const swap = (target: string) => argvWith(launcher, target)
    refused(swap('tcp:127.0.0.1:9000'), 'forbidden_value', /must be cmd:/)
    refused(swap('chardev:c0'), 'forbidden_value', /must be cmd:/)
    refused(swap('cmd:/usr/bin/socat - UNIX-CONNECT:/data/s'), 'forbidden_value', /launcher/)
    refused(argvWith(' - UNIX-CONNECT:', ' - TCP:'), 'forbidden_value', /launcher/)
    refused(argvWith(' - UNIX-CONNECT:', ' -v - UNIX-CONNECT:'), 'forbidden_value', /launcher/)
    refused(argvWith('/usr/bin/socat', '/usr/bin/sh'), 'forbidden_value', /launcher/)
    refused(argvWith('tcp:10.0.2.100:', 'tcp:10.0.2.2:'), 'forbidden_value', /10\.0\.2\.2/)
    refused(argvWith('tcp:10.0.2.100:', 'tcp:192.0.2.1:'), 'forbidden_value', /192\.0\.2\.1/)
  })

  test('refuses serial drift, a bare disk, software emulation and an eager -incoming', () => {
    const { argv } = buildCanonicalVmArgv(SPEC)
    refused(argvWith('file:/dev/null', 'none'), 'forbidden_value', /serial/)
    refused(argvWith('file:/dev/null', `file:${RUN}/serial.log`), 'forbidden_value', /serial/)
    const at = argv.indexOf('-serial')
    refused([...argv.slice(0, at), ...argv.slice(at + 2)], 'missing_required', /-serial/)
    refused([...argv, '-serial', 'file:/dev/null'], 'repeated', /-serial/)
    refused(
      argvWith(`,backing.file.filename=${SPEC.backingDisk}`, ''),
      'missing_required',
      /backing\.file\.filename/,
    )
    refused(argvWith('kvm', 'tcg'), 'forbidden_value', /accelerator "tcg"/)
    refused(argvWith('defer', 'tcp:0.0.0.0:4444'), 'forbidden_value', /incoming/)
    refused(argvWith(',guid=', ',,guid='), 'malformed', /key=value/)
  })
})

test('refuses a machine that outlives the process that started it', () => {
  const { argv } = buildCanonicalVmArgv(SPEC)
  refused([...argv, '-daemonize'], 'flag_not_allowlisted', /-daemonize/)
  refused([...argv, '-pidfile', `${RUN}/f1/vm.pid`], 'flag_not_allowlisted', /-pidfile/)
  const at = argv.indexOf('-run-with')
  refused([...argv.slice(0, at), ...argv.slice(at + 2)], 'missing_required', /-run-with/)
  for (const other of ['exit-with-parent=off', 'exit-with-parent=on,user=root', 'chroot=/data'])
    refused(argvWith('exit-with-parent=on', other), 'forbidden_value', /run-with/)
})

describe('container grammar stays apart', () => {
  test('sandbox-rule.ts still refuses image staging, which only its own sided grammar admits', () => {
    const save = ['image', 'save', '--output', `${RUN}/app.tar`, 'app-a:latest']
    const load = ['image', 'load', '--input', `${RUN}/app.tar`]
    for (const argv of [save, load])
      assert.throws(() => assertSandboxRuleArgv(argv, 'lab'), /unknown_verb/)
    assertImageStageArgv(save, 'host_engine')
    assertImageStageArgv(load, 'guest_engine')
    assert.throws(() => assertImageStageArgv(load, 'host_engine'), /expected image save/)
    assert.throws(() => assertImageStageArgv(save, 'guest_engine'), /expected image load/)
    assert.throws(() => assertImageStageArgv(save.slice(0, 4), 'host_engine'), /no image/)
    assert.throws(() => assertImageStageArgv([...load, '--quiet'], 'guest_engine'), /unexpected/)
    assert.throws(() => assertImageStageArgv([...save, '--platform'], 'host_engine'), /Unsafe/)
    assert.throws(
      () => assertImageStageArgv(['image', 'load', '--input', '/tmp/a.tar'], 'guest_engine'),
      /\/tmp/,
    )
  })
})

interface Request {
  readonly execute: string
  readonly id: number
  readonly arguments?: Record<string, unknown>
}

/** A QMP server on loopback; `answer` handles everything after the handshake commands. */
async function qmpServer(
  t: TestContext,
  answer: (request: Request, send: (message: unknown) => void) => void,
): Promise<{ stream: Socket; requests: Request[] }> {
  const requests: Request[] = []
  const serve = (socket: Socket): void => {
    const send = (message: unknown): void => void socket.write(`${JSON.stringify(message)}\r\n`)
    socket.on('error', () => socket.destroy())
    send({ QMP: { version: {}, capabilities: [] } })
    let buffer = ''
    socket.on('data', chunk => {
      buffer += chunk.toString('utf8')
      for (let nl = buffer.indexOf('\n'); nl >= 0; nl = buffer.indexOf('\n')) {
        const request = JSON.parse(buffer.slice(0, nl)) as Request
        buffer = buffer.slice(nl + 1)
        requests.push(request)
        const setup = ['qmp_capabilities', 'migrate-set-capabilities'].includes(request.execute)
        if (setup) send({ return: {}, id: request.id })
        else answer(request, send)
      }
    })
  }
  const server = await listenDisposableStream(fromTest(t), serve, {})
  assert.ok(server.kind === 'tcp')
  const stream = connect({ host: '127.0.0.1', port: server.port })
  t.after(() => stream.destroy())
  return { stream, requests }
}

async function live(stream: Socket, replyTimeoutMs = 10_000): Promise<QmpLiveSession> {
  const opened = await openCorrelatedQmpSession(stream, { replyTimeoutMs })
  assert.equal(opened.kind, 'ok', JSON.stringify(opened))
  if (opened.kind !== 'ok') throw new Error('unreachable')
  return opened.session
}

const deadline = () => AbortSignal.timeout(10_000)
const STATE = vmFileMigrationUri(`${RUN}/state`)

describe('QMP typestate', () => {
  test('one migrate per VM: the second is refused before the wire, at compile time and at runtime', async t => {
    let completed = 0
    const count = (): void => void (completed += 1)
    subscribe('lab.vm.qmp_migrate_completed', count)
    t.after(() => unsubscribe('lab.vm.qmp_migrate_completed', count))
    const { stream, requests } = await qmpServer(t, (request, send) => {
      // QEMU may report the end before it answers the command.
      if (request.execute === 'migrate')
        for (const status of ['setup', 'active', 'completed'])
          send({ event: 'MIGRATION', data: { status } })
      send({ return: { status: 'postmigrate' }, id: request.id })
    })
    const session = await live(stream)
    assert.deepEqual(requests[1]?.arguments, {
      capabilities: [
        { capability: 'events', state: true },
        { capability: 'x-ignore-shared', state: true },
      ],
    })
    // @ts-expect-error `migrate` is no live command: only `migrateOnce` starts one
    const raw = await session.execute('migrate', { uri: STATE })
    assert.equal(raw.kind, 'error')
    await assert.rejects(
      session.migrateOnce('exec:cat' as typeof STATE, deadline()),
      SandboxRuleVmViolation,
    )

    const migrated = await session.migrateOnce(STATE, deadline())
    assert.equal(migrated.kind, 'ok', JSON.stringify(migrated))
    if (migrated.kind !== 'ok') return
    const after: QmpPostMigrateSession = migrated.session
    // @ts-expect-error a post-migrate session has no migrate
    assert.equal(after.migrateOnce, undefined)
    const again = await session.migrateOnce(STATE, deadline())
    assert.equal(again.kind, 'error')
    assert.equal((await session.execute('cont', {})).kind, 'error')
    assert.equal((await after.queryStatus()).kind, 'ok')
    assert.equal(requests.filter(r => r.execute === 'migrate').length, 1)
    assert.equal(completed, 1)
  })

  test('a failed migration is an error, never a post-migrate session', async t => {
    const { stream } = await qmpServer(t, (request, send) => {
      send({ return: {}, id: request.id })
      send({ event: 'MIGRATION', data: { status: 'failed' } })
    })
    const result = await (await live(stream)).migrateOnce(STATE, deadline())
    assert.deepEqual(result, { kind: 'error', reason: 'migration failed', poisoned: false })
  })

  test('a timed-out command poisons the session, so its late answer never answers the next one', async t => {
    const { stream, requests } = await qmpServer(t, () => {})
    const session = await live(stream, 100)
    const missed = await session.execute('query-status', {})
    assert.ok(missed.kind === 'error' && missed.poisoned, JSON.stringify(missed))
    const next = await session.execute('cont', {})
    assert.ok(next.kind === 'error' && next.poisoned, JSON.stringify(next))
    assert.equal(requests.filter(r => r.execute === 'cont').length, 0)
  })

  test("a foreign reply id poisons; QEMU's own refusal does not", async t => {
    const { stream } = await qmpServer(t, (request, send) => {
      if (request.execute === 'stop')
        send({ error: { class: 'GenericError', desc: 'no' }, id: request.id })
      else send({ return: {}, id: request.id + 7 })
    })
    const session = await live(stream)
    const declined = await session.execute('stop', {})
    assert.deepEqual(declined, { kind: 'error', reason: 'GenericError: no', poisoned: false })
    const event = session.waitForEvent('RESUME', deadline())
    const foreign = await session.execute('cont', {})
    assert.ok(foreign.kind === 'error' && foreign.poisoned, JSON.stringify(foreign))
    assert.equal((await event).kind, 'error')
  })
})
