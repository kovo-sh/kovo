/**
 * The order of saving, closing and giving up the state file of one `LabExternalServicesHost`, over real sockets and files.
 *
 * A save takes its snapshot and only then writes, over several event-loop turns. Two requests in one TCP chunk are both
 * served before the first of those turns, so the second is a change during the write. The host reads its clock while it
 * serves a request: a `setImmediate` from there runs after that request started a save and before the save can end.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  watch,
  writeFileSync,
} from 'node:fs'
import { connect } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { setImmediate as turn, setTimeout as delay } from 'node:timers/promises'
import { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import type { LabIdpConfig } from '../src/server/runtime/lab/lab-idp-config.ts'

const SIGN_IN_HOST = 'accounts.google.com'
const SIGN_IN: LabIdpConfig = {
  providers: [
    {
      kind: 'google',
      client: {
        ...{ clientId: 'app-a', clientSecret: 'app-a-secret' },
        redirectUris: ['http://app-a.test/callback'],
      },
    },
  ],
  accounts: [
    {
      ...{ email: 'one@lab.test', password: 'made-up', name: 'One' },
      ...{ roles: [], groups: [], hd: null },
    },
  ],
  claimNames: { roles: 'roles', groups: 'groups' },
}

const unexpected = (err: unknown): never => assert.fail(String(err))

/** Counts the saves in `dir` by the one temporary file each of them writes. */
function saveCounter(t: TestContext, dir: string) {
  const names = new Set<string>()
  const watcher = watch(dir, (_event, name) => void names.add(String(name)))
  t.after(() => watcher.close())
  let marks = 0
  /** The saves since the last call. Events come in order, so those before the marker file have all arrived with it. */
  return async (): Promise<number> => {
    const mark = `mark-${++marks}`
    writeFileSync(join(dir, mark), '')
    while (!names.has(mark)) await delay(2, undefined, { signal: t.signal })
    rmSync(join(dir, mark))
    const count = [...names].filter(name => name.endsWith('.tmp')).length
    names.clear()
    return count
  }
}

async function open(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'osx-'))
  const records = join(dir, 'records')
  mkdirSync(records)
  const statePath = join(records, 'state.json')
  const saves = saveCounter(t, records)
  let onServed: () => void = () => {}
  const host = await LabExternalServicesHost.create(
    { issuer: 'http://mock-idp:8080', tokenLifetimeSec: 300, captureBudgetBytes: 64 * 1024 },
    {
      ...{ statePath, socketDir: dir, loopback: 'enabled' },
      nowMs: () => {
        onServed()
        return Date.now()
      },
    },
  )
  // A test that fails halfway must not leave listeners that keep the process alive.
  t.after(async () => {
    await host.close()
    rmSync(dir, { recursive: true, force: true })
  })
  assert.equal(await saves(), 1, 'create saves once')
  const saved = (): number => {
    const state = JSON.parse(readFileSync(statePath, 'utf8')) as {
      http: { journal: { entries: unknown[] } }
    }
    return state.http.journal.entries.length
  }
  const endpoints = await host.start()
  return {
    ...{ host, saves, saved, statePath, records, endpoints },
    /** Runs `event` while the host serves request `nth`, before the change that request makes. */
    whileServing: (nth: number, event: () => void): void => {
      onServed = () => {
        if (host.http.exchanges(null).length !== nth) return
        onServed = () => {}
        event()
      }
    },
    /** Runs `event` while the save that the next request starts is being written. */
    duringSave: <T>(event: () => T): Promise<T> =>
      new Promise(resolve => {
        onServed = () => {
          onServed = () => {}
          setImmediate(() => resolve(event()))
        }
      }),
    /** `count` requests in one chunk: the host serves all of them before any file operation ends. */
    change: (count: number): Promise<void> =>
      new Promise(resolve => {
        const socket = connect(endpoints.http.loopback?.port ?? 0, '127.0.0.1')
        const request = 'POST /sink/hook HTTP/1.1\r\nhost: x\r\ncontent-length: 2\r\n\r\n{}'
        let answers = ''
        socket.on('data', chunk => {
          answers += String(chunk)
          if (answers.split('HTTP/1.1 ').length > count) socket.destroy()
        })
        // The host may close the connection before it answers.
        socket.on('error', () => undefined)
        socket.on('close', () => resolve())
        socket.write(request.repeat(count))
      }),
  }
}

async function until(t: TestContext, done: () => boolean): Promise<void> {
  while (!done()) await delay(2, undefined, { signal: t.signal })
  // The host moves on a few microtasks after the file is in place.
  await turn()
}

test('a change during a save is saved after it, by one more save', async t => {
  const lab = await open(t)
  lab.host.persistOnChange(unexpected)
  await lab.change(3)
  await until(t, () => lab.saved() === 3)
  assert.equal(await lab.saves(), 2)
  await lab.change(1)
  await until(t, () => lab.saved() === 4)
  assert.equal(await lab.saves(), 1)
  await lab.host.close()
})

test('a save that fails is reported, and the change that came during it is still saved', async t => {
  const lab = await open(t)
  const errors: unknown[] = []
  lab.host.persistOnChange(err => {
    errors.push(err)
    mkdirSync(lab.records)
  })
  rmSync(lab.records, { recursive: true })
  await lab.change(2)
  await until(t, () => existsSync(lab.statePath))
  assert.equal(errors.length, 1)
  assert.equal(lab.saved(), 2)
  await lab.host.close()
})

test('close during a save lets it and the one queued behind it end, then saves once more', async t => {
  const lab = await open(t)
  lab.host.persistOnChange(unexpected)
  const closed = lab.duringSave(() => lab.host.close())
  await lab.change(2)
  await closed
  assert.deepEqual(readdirSync(lab.records), ['state.json'])
  assert.deepEqual([await lab.saves(), lab.saved()], [3, 2])
})

test('disown during a save: that save still lands, the one queued behind it never starts', async t => {
  const lab = await open(t)
  lab.host.persistOnChange(unexpected)
  const closed = lab.duringSave(() => {
    lab.host.disown()
    return lab.host.close()
  })
  await lab.change(2)
  await closed
  // `close` waited for the save: no temporary file is left, and the file holds the first request only.
  assert.deepEqual(readdirSync(lab.records), ['state.json'])
  assert.deepEqual([await lab.saves(), lab.saved()], [1, 1])
})

test('disown after a new persistOnChange came during a save: the queued save never starts either', async t => {
  const lab = await open(t)
  lab.host.persistOnChange(unexpected)
  const closed = lab.duringSave(() => {
    lab.host.persistOnChange(unexpected)
    lab.host.disown()
    return lab.host.close()
  })
  await lab.change(2)
  await closed
  assert.deepEqual([await lab.saves(), lab.saved()], [1, 1])
})

test('disown while start is binding: start still binds every socket', async t => {
  const lab = await open(t)
  await lab.host.close()
  const started = lab.host.start()
  lab.host.disown()
  const endpoints = await started
  assert.deepEqual(
    Object.values(endpoints).map(({ socketPath }) => existsSync(socketPath)),
    [true, true, true],
  )
})

test('disown right after close began: nothing is saved', async t => {
  const lab = await open(t)
  await lab.change(1)
  const closed = lab.host.close()
  lab.host.disown()
  await closed
  assert.deepEqual([await lab.saves(), lab.saved()], [0, 0])
})

test('after disown the host still answers, and neither a change nor persistOnChange nor close saves', async t => {
  const lab = await open(t)
  lab.host.persistOnChange(unexpected)
  lab.host.disown()
  await lab.change(1)
  lab.host.persistOnChange(unexpected)
  await lab.change(1)
  assert.equal(lab.host.http.exchanges(null).length, 2)
  await lab.host.persist()
  await lab.host.close()
  assert.deepEqual([await lab.saves(), lab.saved()], [0, 0])
})

test('a second persistOnChange during a save: changes until that save ends wait for the next change', async t => {
  const lab = await open(t)
  lab.host.persistOnChange(unexpected)
  // The second request comes during the save that the first one started.
  lab.whileServing(2, () => lab.host.persistOnChange(unexpected))
  await lab.change(2)
  await until(t, () => lab.saved() === 1)
  assert.equal(await lab.saves(), 1)
  await lab.change(1)
  await until(t, () => lab.saved() === 3)
  assert.equal(await lab.saves(), 1)
  await lab.host.close()
})

test('sign-in set during a save changes neither the save nor what follows it', async t => {
  const lab = await open(t)
  lab.host.persistOnChange(unexpected)
  const applied = lab.duringSave(() => lab.host.applySignIn(SIGN_IN))
  await lab.change(2)
  await applied
  await until(t, () => lab.saved() === 2)
  assert.equal(await lab.saves(), 2)
  assert.ok('signIn' in JSON.parse(readFileSync(lab.statePath, 'utf8')))
  await lab.host.close()
})

test('sign-in set after disown is served and not saved', async t => {
  const lab = await open(t)
  const discovery = async (): Promise<string> => {
    const socket = connect(lab.endpoints.oidc.loopback?.port ?? 0, '127.0.0.1')
    socket.end(
      `GET /.well-known/openid-configuration HTTP/1.1\r\nhost: ${SIGN_IN_HOST}\r\nconnection: close\r\n\r\n`,
    )
    return String(Buffer.concat(await socket.toArray()))
  }
  lab.host.disown()
  assert.ok(!(await discovery()).includes(`https://${SIGN_IN_HOST}`))
  lab.host.applySignIn(SIGN_IN)
  assert.ok((await discovery()).includes(`https://${SIGN_IN_HOST}`))
  await lab.host.close()
  assert.ok(!('signIn' in JSON.parse(readFileSync(lab.statePath, 'utf8'))))
})
