import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, realpathSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { MockHttpSink } from '../src/server/runtime/lab/ext-mock-http.ts'
import { MockSmtpInbox } from '../src/server/runtime/lab/ext-mock-smtp.ts'
import {
  buildLabFsSentinelMountArgs,
  mintLabFsSentinel,
  removeLabFsSentinel,
} from '../src/server/runtime/lab/oss-onboarder.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'

const BUDGET = 64 * 1024

function mint(t: TestContext) {
  const baseDir = mkdtempSync(join(tmpdir(), 'kovo-p6a-'))
  const mount = mintLabFsSentinel({ baseDir })
  t.after(() => {
    removeLabFsSentinel(mount)
    rmSync(baseDir, { recursive: true, force: true })
  })
  return mount
}

// pmr-e2b327d3180f: mint planted read_a|b / write_a|b / del_a|b slots with fresh secrets that no mount ever exposed to
// the target. Pin the structural invariant: every host-dir entry mint plants is a bind-mount source of the container.
test('every FS sentinel entry mint plants is bind-mounted into the container (no unreachable slots)', t => {
  const mount = mint(t)
  const args = buildLabFsSentinelMountArgs(mount)
  const sources = new Set<string>()
  for (let i = 0; i < args.length; i += 2) {
    assert.equal(args[i], '--mount')
    for (const field of (args[i + 1] ?? '').split(','))
      if (field.startsWith('source=')) sources.add(field.slice('source='.length))
  }
  const planted = readdirSync(mount.hostDir).map(name => realpathSync(join(mount.hostDir, name)))
  assert.deepEqual(
    planted.filter(path => !sources.has(path)),
    [],
    'a planted sentinel entry has no container mount',
  )
  assert.equal(planted.length, sources.size)
})

test('ext-mock-smtp and ext-mock-http envelopes share one strictly monotonic hostOrder', () => {
  let now = 10_000
  const sensors = new LabPhysicalSensorJournal(BUDGET, () => now++, processHostOrderClock())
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

  const mails = sensors.envelopeFor('smtp_delivery').records
  const hooks = sensors.envelopeFor('webhook_delivery').records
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
