/**
 * The orders in which a lab's `kovo-ext` service (`lab-ext-service.ts`) can be asked to lend its records, get them back and
 * stop. The real service runs on loopback; where two events must meet, the operating system's answer to one (a listener that
 * opens or closes) is held until the other came.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import net from 'node:net'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import {
  LAB_EXT_LEASE_SOCKET,
  LAB_EXT_STATE_FILE,
} from '../src/server/runtime/lab/lab-ext-lease.ts'
import { startLabExtService } from '../src/server/runtime/lab/lab-ext-service.ts'
import { labExtFolder } from './helpers/lab-idp-lab.ts'

const GRANTED = '{"kind":"granted"}\n'
const BUSY = '{"kind":"busy"}\n'
const FAKES = ['http.sock', 'oidc.sock', 'smtp.sock']

async function startService(t: TestContext) {
  const { dir, remove } = await labExtFolder()
  const failure = Promise.withResolvers<unknown>()
  const failures: unknown[] = []
  const service = await startLabExtService({
    dir,
    config: { signIn: null },
    tls: null,
    pipes: [{ socket: 'smtp.sock', port: 0 }],
    bind: '127.0.0.1',
    nowMs: Date.now,
    onFailure: err => {
      failures.push(err)
      failure.resolve(err)
    },
    onSaveError: err => failures.push(err),
  })
  const releases: (() => void)[] = []
  t.after(async () => {
    // First: a failed assertion must not leave the service waiting for a held listener.
    for (const release of releases) release()
    await service.close()
    remove()
  })
  const statePath = join(dir, LAB_EXT_STATE_FILE)
  return {
    t,
    releases,
    service,
    statePath,
    failures,
    failed: failure.promise,
    /** The fakes whose sockets are there now. */
    served: () => FAKES.filter(name => existsSync(join(dir, name))),
    /** One lease connection: `said` is the service's answer (`''`: none), `ended` the end of the connection. */
    scan: () => {
      const socket = net.connect({ path: join(dir, LAB_EXT_LEASE_SOCKET) })
      const ended = new Promise<void>(resolve => socket.once('close', () => resolve()))
      const said = new Promise<string>(resolve => {
        socket.once('data', chunk => resolve(String(chunk)))
        socket.once('close', () => resolve(''))
      })
      socket.on('error', () => undefined)
      t.after(() => socket.destroy())
      return { said, ended, giveBack: () => void socket.write('returned\n') }
    },
  }
}

type Lab = Awaited<ReturnType<typeof startService>>

/**
 * Holds every `open` or `close` of a listener whose address `isHeld`: `reached` at the first one, and they go on after
 * `release()`. `seen` has the address of each such call, held or not.
 */
function holdListener(
  { t, releases }: Lab,
  event: 'open' | 'close',
  isHeld: (address: unknown) => boolean,
) {
  const reached = Promise.withResolvers<void>()
  const released = Promise.withResolvers<void>()
  const seen: unknown[] = []
  const method = event === 'open' ? 'listen' : 'close'
  const real = net.Server.prototype[method] as (...args: unknown[]) => net.Server
  t.mock.method(net.Server.prototype, method, function (this: net.Server, ...args: unknown[]) {
    const address = event === 'open' ? (args[0] as net.ListenOptions).path : this.address()
    seen.push(address)
    if (!isHeld(address)) return real.apply(this, args)
    reached.resolve()
    void released.promise.then(() => real.apply(this, args))
    return this
  })
  const release = (): void => released.resolve()
  releases.push(release)
  return { reached: reached.promise, release, seen }
}
const isMail = (address: unknown): boolean => String(address).endsWith('/smtp.sock')
const isTcp = (address: unknown): boolean => typeof address === 'object'

test('given back while still being lent: answered, then served again', async t => {
  const lab = await startService(t)
  const closing = holdListener(lab, 'close', isMail)
  const scan = lab.scan()
  await closing.reached
  scan.giveBack()
  assert.equal(await lab.scan().said, BUSY)
  closing.release()
  assert.equal(await scan.said, GRANTED)
  await scan.ended
  assert.deepEqual(lab.served(), FAKES)
  assert.equal(await lab.scan().said, GRANTED)
  assert.deepEqual(lab.failures, [])
})

test('stopped while lending: nothing is served afterwards', async t => {
  const lab = await startService(t)
  const opened = holdListener(lab, 'open', () => false)
  const closing = holdListener(lab, 'close', isMail)
  const scan = lab.scan()
  await closing.reached
  const stopped = lab.service.close()
  await scan.ended
  closing.release()
  await stopped
  assert.deepEqual(lab.served(), [])
  assert.deepEqual(opened.seen, [])
  assert.deepEqual(lab.failures, [])
})

test('stopped while lent: the records stay as the scan left them', async t => {
  const lab = await startService(t)
  const scan = lab.scan()
  assert.equal(await scan.said, GRANTED)
  writeFileSync(lab.statePath, 'written by the scan')
  await lab.service.close()
  await scan.ended
  assert.equal(readFileSync(lab.statePath, 'utf8'), 'written by the scan')
  assert.deepEqual(lab.served(), [])
  assert.deepEqual(lab.failures, [])
})

test('stopped, twice, while taking the records back: what then starts is closed again', async t => {
  const lab = await startService(t)
  const scan = lab.scan()
  assert.equal(await scan.said, GRANTED)
  const opening = holdListener(lab, 'open', isMail)
  scan.giveBack()
  await opening.reached
  const stopped = Promise.all([lab.service.close(), lab.service.close()])
  await scan.ended
  opening.release()
  await stopped
  assert.equal(opening.seen.length, FAKES.length)
  assert.deepEqual(lab.served(), [])
  assert.deepEqual(lab.failures, [])
})

test('asked while stopping: still lent one at a time, never served again', async t => {
  const lab = await startService(t)
  const opened = holdListener(lab, 'open', () => false)
  // Holds the front's TCP listeners open: the stop has begun, and the lease socket still answers.
  const front = holdListener(lab, 'close', isTcp)
  const stopped = lab.service.close()
  await front.reached
  const first = lab.scan()
  assert.equal(await first.said, GRANTED)
  assert.equal(await lab.scan().said, BUSY)
  first.giveBack()
  await first.ended
  assert.deepEqual(lab.served(), [])
  const second = lab.scan()
  assert.equal(await second.said, GRANTED)
  assert.equal(await lab.scan().said, BUSY)
  front.release()
  await stopped
  await second.ended
  assert.deepEqual(lab.served(), [])
  assert.deepEqual(opened.seen, [])
  assert.deepEqual(lab.failures, [])
})

/** The records cannot be saved, so they cannot be lent; afterwards the file is as it was before. */
async function failedLending(lab: Lab) {
  const records = readFileSync(lab.statePath)
  rmSync(lab.statePath)
  mkdirSync(lab.statePath)
  const scan = lab.scan()
  await lab.failed
  assert.equal(await lab.scan().said, BUSY)
  rmSync(lab.statePath, { recursive: true })
  return { scan, records }
}

test('a failed lending is not answered; when that scan gives up, the records are served again', async t => {
  const lab = await startService(t)
  const { scan, records } = await failedLending(lab)
  writeFileSync(lab.statePath, records, { mode: 0o600 })
  scan.giveBack()
  await scan.ended
  assert.equal(await scan.said, '')
  assert.deepEqual(lab.served(), FAKES)
  assert.equal(await lab.scan().said, GRANTED)
  assert.equal(lab.failures.length, 1)
})

test('stopped after a failed lending: the stop saves the records once more', async t => {
  const lab = await startService(t)
  const { records } = await failedLending(lab)
  await lab.service.close()
  assert.deepEqual(JSON.parse(readFileSync(lab.statePath, 'utf8')), JSON.parse(String(records)))
  assert.deepEqual(lab.served(), [])
  assert.equal(lab.failures.length, 1)
})

test('records that cannot be loaded back: reported, busy for every later scan, and the stop still ends', async t => {
  const lab = await startService(t)
  const scan = lab.scan()
  assert.equal(await scan.said, GRANTED)
  writeFileSync(lab.statePath, 'not json')
  scan.giveBack()
  await lab.failed
  assert.equal(await lab.scan().said, BUSY)
  await lab.service.close()
  await scan.ended
  assert.equal(readFileSync(lab.statePath, 'utf8'), 'not json')
  assert.deepEqual(lab.served(), [])
  assert.equal(lab.failures.length, 1)
})
