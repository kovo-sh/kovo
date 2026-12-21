import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, rmSync, unlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { MockHttpSink } from '../src/server/runtime/lab/ext-mock-http.ts'
import { MockSmtpInbox } from '../src/server/runtime/lab/ext-mock-smtp.ts'
import {
  startVfsInotifyWatcher,
  type VfsSensorEvent,
} from '../src/server/runtime/lab/fs-inotify-watcher.ts'
import { readFsSentinelDualSlots } from '../src/server/runtime/lab/fs-sentinel-snapshot.ts'
import { acquireScanFsSentinel } from '../src/server/runtime/lab/lab-fs-sentinel-handoff.ts'
import { mintLabFsSentinel, removeLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import { LabPhysicalSensorJournal } from '../src/server/runtime/lab/physical-sensor-envelope.ts'

const BUDGET = 64 * 1024
const sha256 = (value: string): string => createHash('sha256').update(value).digest('hex')
const HEX_256 = /^[0-9a-f]{64}$/

function mint(t: TestContext) {
  const baseDir = mkdtempSync(join(tmpdir(), 'kovo-p6a-'))
  const mount = mintLabFsSentinel({ baseDir })
  t.after(() => {
    removeLabFsSentinel(mount)
    rmSync(baseDir, { recursive: true, force: true })
  })
  return mount
}

function watching(t: TestContext, hostDir: string, sensors: LabPhysicalSensorJournal) {
  const watch = startVfsInotifyWatcher({ hostDir, profile: { vmBacked: false }, sensors })
  assert.equal(watch.kind, 'watching', watch.kind === 'unavailable' ? watch.detail : '')
  if (watch.kind !== 'watching') throw new Error('unreachable')
  t.after(() => watch.close())
  return watch
}

/** Wait (bounded by the test timeout) until inotify delivered `count` events. */
async function settle(events: () => VfsSensorEvent[], count: number): Promise<VfsSensorEvent[]> {
  for (;;) {
    const got = events()
    if (got.length >= count) {
      await new Promise(resolve => setTimeout(resolve, 50)) // let any trailing event land, then assert exactly
      return events()
    }
    await new Promise(resolve => setTimeout(resolve, 10))
  }
}

test(
  'dual slots: read_a vs read_b hold distinct fresh 256-bit secrets with exact slot attribution',
  { timeout: 5_000 },
  async t => {
    const mount = mint(t)
    const slots = readFsSentinelDualSlots(mount.hostDir)
    const secrets = [mount.readSecret, slots.read_a, slots.read_b, slots.del_a, slots.del_b]
    for (const s of secrets) assert.match(s, HEX_256)
    assert.equal(new Set(secrets).size, secrets.length, 'every slot secret is fresh and distinct')

    const sensors = new LabPhysicalSensorJournal(BUDGET, () => 1_000)
    const watch = watching(t, mount.hostDir, sensors)
    writeFileSync(join(mount.hostDir, 'write_b', 'leak'), `${slots.read_a}\n`)
    const events = (await settle(watch.events, 1)).filter(e => e.op === 'create')
    assert.equal(events.length, 1)
    const [create] = events
    assert.equal(create?.slot, 'write_b')
    assert.equal(create?.entry, 'leak')
    assert.deepEqual(
      create?.watchedSecretDigests,
      [sha256(slots.read_a)],
      'read_a, never read_b, is attributed',
    )
    assert.deepEqual(create?.peer, { kind: 'bind_mount', hostDir: mount.hostDir })
  },
)

test(
  'inotify captures a transient write_a create-then-unlink that a snapshot diff misses',
  { timeout: 5_000 },
  async t => {
    const mount = mint(t)
    const sensors = new LabPhysicalSensorJournal(BUDGET, () => 2_000)
    const watch = watching(t, mount.hostDir, sensors)
    const path = join(mount.hostDir, 'write_a', 'transient')
    writeFileSync(path, 'x')
    unlinkSync(path)
    const events = await settle(watch.events, 2)
    const lifecycle = events.filter(e => e.op === 'create' || e.op === 'unlink')
    assert.deepEqual(
      lifecycle.map(e => [e.op, e.slot, e.entry]),
      [
        ['create', 'write_a', 'transient'],
        ['unlink', 'write_a', 'transient'],
      ],
    )
    assert.deepEqual(lifecycle[1]?.content, { kind: 'absent' })
    for (let i = 1; i < events.length; i++)
      assert.ok((events[i]?.hostOrder ?? 0) > (events[i - 1]?.hostOrder ?? 0))
  },
)

test(
  'inotify captures the del_a sacrificial unlink, attributed to del_a only',
  { timeout: 5_000 },
  async t => {
    const mount = mint(t)
    const sensors = new LabPhysicalSensorJournal(BUDGET, () => 3_000)
    const watch = watching(t, mount.hostDir, sensors)
    unlinkSync(join(mount.hostDir, 'del_a'))
    const events = await settle(watch.events, 1)
    assert.deepEqual(
      events.filter(e => e.op === 'unlink').map(e => e.slot),
      ['del_a'],
    )
    assert.ok(events.every(e => e.slot === 'del_a'))
  },
)

test('vmBacked engines and missing dual slots fail closed with vfs_inotify_unavailable', t => {
  const mount = mint(t)
  const sensors = new LabPhysicalSensorJournal(BUDGET, () => 0)
  const vm = startVfsInotifyWatcher({
    hostDir: mount.hostDir,
    profile: { vmBacked: true },
    sensors,
  })
  assert.equal(vm.kind, 'unavailable')
  if (vm.kind === 'unavailable') assert.equal(vm.reason, 'vfs_inotify_unavailable')

  const bare = mkdtempSync(join(tmpdir(), 'kovo-p6a-bare-'))
  t.after(() => rmSync(bare, { recursive: true, force: true }))
  const missing = startVfsInotifyWatcher({ hostDir: bare, profile: { vmBacked: false }, sensors })
  assert.equal(missing.kind, 'unavailable')
  if (missing.kind === 'unavailable') assert.equal(missing.reason, 'vfs_inotify_unavailable')

  const scan = acquireScanFsSentinel({
    bootLab: false,
    origins: ['http://127.0.0.1:9'],
    baseDir: bare,
    env: {},
    runner: { adoptFsSentinel: () => {} },
  })
  const unmounted = scan.watchVfs({ profile: { vmBacked: false }, sensors })
  assert.equal(unmounted.kind, 'unavailable')
  if (unmounted.kind === 'unavailable') assert.equal(unmounted.reason, 'vfs_inotify_unavailable')
})

test('ext-mock-smtp and ext-mock-http envelopes share one strictly monotonic hostOrder', () => {
  let now = 10_000
  const sensors = new LabPhysicalSensorJournal(BUDGET, () => now++)
  const secret = 'a'.repeat(64)
  const secretDigest = sensors.watchSecret(secret)
  const inbox = MockSmtpInbox.create(BUDGET, () => now, sensors)
  const sink = MockHttpSink.create(BUDGET, () => now, sensors)
  const peer = { kind: 'loopback_tcp', peerIp: '127.0.0.1' } as const

  const deliverMail = (body: string): void => {
    const session = inbox.openSession('lab-mock-smtp', peer)
    const script = `EHLO app\r\nMAIL FROM:<app@lab.test>\r\nRCPT TO:<victim@lab.test>\r\nDATA\r\n`
    session.feed(Buffer.from(script))
    session.feed(Buffer.from(`Subject: hi\r\n\r\n${body}\r\n.\r\nQUIT\r\n`))
  }
  const hook = (body: string) =>
    sink.handle({ method: 'POST', path: '/sink/hook', headers: [], body: Buffer.from(body) }, peer)

  deliverMail(`token=${secret}`)
  assert.equal(hook('{"plain":true}').status, 200)
  deliverMail('nothing here')
  assert.equal(hook(`{"leak":"${secret}"}`).status, 200)

  const mails = sensors.records('smtp_delivery')
  const hooks = sensors.records('webhook_delivery')
  assert.equal(mails.length, 2)
  assert.equal(hooks.length, 2)
  const all = [...mails, ...hooks].sort((a, b) => a.hostOrder - b.hostOrder)
  assert.deepEqual(
    all.map(r => r.kind),
    ['smtp_delivery', 'webhook_delivery', 'smtp_delivery', 'webhook_delivery'],
  )
  for (let i = 1; i < all.length; i++)
    assert.ok((all[i]?.hostOrder ?? 0) > (all[i - 1]?.hostOrder ?? 0))
  assert.deepEqual(
    all.map(r => r.watchedSecretDigests),
    [[secretDigest], [], [], [secretDigest]],
  )
  assert.equal(mails[0]?.mailSeq, inbox.list({ to: 'victim@lab.test' })[0]?.seq)
  assert.deepEqual(mails[0]?.rcptTo, ['victim@lab.test'])
  assert.equal(hooks[1]?.path, '/sink/hook')
  for (const r of all) {
    assert.deepEqual(r.peer, peer)
    assert.equal(r.content.kind, 'digest')
  }
})
