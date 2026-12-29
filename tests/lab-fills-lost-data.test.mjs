/**
 * A lab whose store lost its data in a restart is filled again by the lab's seed, and Kovo says when a store keeps none:
 *   - a store that keeps its data in the memory of its program has no volume and no file of its own, so a start since the seed left
 *     it empty; files of its own are still there after a restart, and nobody can tell a database in them from a log;
 *   - a seed never runs again into data that is still there, and what Kovo did not do is said, with the command that does it;
 *   - the ready message names such a store, and `kovo persona test` names the lost data before it speaks of passwords.
 * The real boot, restore and persona commands run over a fake engine and a loopback server: no Docker, no network.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { labProjectName } from '../packages/cli/src/lab-boot.mjs'
import {
  databaseGap,
  databaseNote,
  labDataPlaces,
  parseLabDatabase,
} from '../packages/cli/src/lab-database.mjs'
import { oneShotsToRefill, ONE_SHOT_LABEL } from '../packages/cli/src/lab-oneshot.mjs'
import { readLabRecord, writeLabRecord } from '../packages/cli/src/lab-record.mjs'
import { cmdPersonaTest } from '../packages/cli/src/persona.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import * as wire from '../packages/cli/src/wire.mjs'
import { isLabDataStore } from '../src/domain/lab-vendor-routes.ts'
import { bootedLab, LABELLED, needs, NET, VOLUME, WAITED_ON } from './helpers/one-time-lab.mjs'

/** What a container has on disk: nothing, or files of its own. */
const NOTHING = { Mounts: [], diff: [] }
const files = (...diff) => ({ Mounts: [], diff })
const OWN_FILES = files('C /srv', 'A /srv/db.json')
const SEED_AGAIN = /`kovo lab boot --force --json`/
const warned = (result, code) => result.warnings.filter(w => w.code === code).map(w => w.message)
const seedRuns = ({ runs }) => runs.filter(name => name === 'seed').length

for (const [what, services] of [
  ['the app waits for', WAITED_ON],
  ['nobody waits for', LABELLED],
]) {
  test(`data in the program's memory is filled again after a restart by a seed ${what}`, async t => {
    const lab = await bootedLab(t, services, { db: NOTHING, web: NOTHING })
    for (let restart = 0; restart < 2; restart++) {
      lab.reboot()
      const result = await lab.restore()
      assert.equal(result.kind, 'ready', JSON.stringify(result))
      assert.equal(seedRuns(lab.state), 1)
      assert.equal(warned(result, 'lab_data_refilled').length, 1)
      assert.deepEqual(warned(result, 'lab_data_not_refilled'), [])
      assert.equal((await lab.live()).kind, 'live', 'filled once, not on every look')
    }
  })

  test(`so is data in memory that Docker's own restart emptied, with a seed ${what}`, async t => {
    const lab = await bootedLab(t, services, { db: NOTHING, web: NOTHING })
    lab.restarted('db', 'web')
    assert.equal((await lab.live()).kind, 'down', 'the app answers, but its data is gone')
    assert.equal((await lab.restore()).kind, 'ready')
    assert.deepEqual(lab.state.runs, ['seed'])
  })

  test(`data in the container's own files is there after a restart, so a seed ${what} does not run`, async t => {
    const lab = await bootedLab(t, services, { db: OWN_FILES, web: NOTHING })
    lab.reboot()
    const result = await lab.restore()
    assert.equal(result.kind, 'ready', JSON.stringify(result))
    assert.equal(seedRuns(lab.state), 0)
    assert.deepEqual(warned(result, 'lab_data_refilled'), [])
    const [said, ...more] = warned(result, 'lab_data_not_refilled')
    assert.deepEqual(more, [])
    assert.match(said, /^db was started again .* cannot tell whether its data is still there/)
    assert.match(said, SEED_AGAIN)
    assert.equal((await lab.live()).kind, 'live')
  })

  test(`data in a volume needs no seed and no word, with a seed ${what}`, async t => {
    for (const Mounts of [[VOLUME], [{ Type: 'bind', RW: true, Destination: '/data' }]]) {
      const lab = await bootedLab(t, services, {
        db: { Mounts, diff: ['A /db.pid'] },
        web: NOTHING,
      })
      lab.reboot()
      const result = await lab.restore()
      assert.equal(result.kind, 'ready', JSON.stringify(result))
      assert.deepEqual([seedRuns(lab.state), result.warnings], [0, []])
    }
  })
}

/** What Kovo decides for `services` once `restarted` were started after the seed `seed` ended. */
async function decide(services, disk, restarted, { made = {}, diffFails = false } = {}) {
  const at = second => new Date(Date.UTC(2026, 0, 1) + second * 1000).toISOString()
  const isSeed = name => name.startsWith('seed')
  const engine = {
    docker: async args => {
      const cmd = args.join(' ')
      const names = Object.keys(services)
      const said = lines => ({ code: 0, stdout: lines.join('\n'), stderr: '' })
      if (args[0] === 'ps') return said(names)
      if (args[0] === 'diff')
        return diffFails ? { code: 1, stdout: '', stderr: 'no' } : said(disk[args[1]]?.diff ?? [])
      if (cmd.includes('.Mounts'))
        return said(
          names.map(name =>
            JSON.stringify([name, at(made[name] ?? 0), name, disk[name]?.Mounts ?? [VOLUME]]),
          ),
        )
      return said(
        names.map(name => {
          const start = isSeed(name) ? 10 : restarted.includes(name) ? 20 : 5
          return `${name} ${isSeed(name) ? 'exited' : 'running'} 0 ${at(start)} ${at(isSeed(name) ? 11 : 0)}`
        }),
      )
    },
  }
  const { kind, services: again, doubts } = await oneShotsToRefill(engine, 'app-a', { services })
  assert.equal(kind, 'known')
  return { again, doubts }
}
const STORE = { image: 'store', ...NET }
const seedOf = (label, ...stores) => ({
  image: 'app-a',
  labels: { [ONE_SHOT_LABEL]: label },
  depends_on: Object.fromEntries(stores.map(name => [name, { condition: 'service_healthy' }])),
})
const NONE = { again: [], doubts: [] }

test('only files that may hold data count as files of the container', async () => {
  const services = {
    db: { ...STORE, tmpfs: ['/run/db'], configs: [{ source: 'conf', target: '/etc/db.conf' }] },
    seed: seedOf('true', 'db'),
  }
  const trust = { Type: 'volume', RW: false, Destination: '/usr/share/trust' }
  const noData = [
    ...['C /etc', 'A /etc/db.conf', 'D /etc/motd', 'C /usr', 'C /usr/share', 'A /usr/share/trust'],
    ...['C /usr/sbin', 'A /usr/sbin/docker-init'],
    ...['C /tmp', 'A /tmp/hsperf', 'A /tmp/hsperf/61', 'C /var', 'C /var/log', 'A /var/log/db.log'],
  ]
  const empty = { Mounts: [trust], diff: noData }
  assert.deepEqual(await decide(services, { db: empty }, ['db']), { again: ['seed'], doubts: [] })
  assert.deepEqual(await decide(services, { db: empty }, []), NONE, 'it was not started since')
  // What the real Firestore emulator writes: a log, which looks like a journal of a database.
  const log = {
    ...empty,
    diff: [...noData, 'C /root', 'A /root/logs', 'A /root/logs/09.30.41.log'],
  }
  const doubts = [{ kind: 'cannot_tell', service: 'db' }]
  assert.deepEqual(await decide(services, { db: log }, ['db']), { again: [], doubts })
  assert.deepEqual(await decide(services, { db: empty }, ['db'], { diffFails: true }), {
    ...{ again: [], doubts },
  })
  assert.deepEqual(
    await decide(services, { db: log }, ['db'], { made: { db: 15 } }),
    { again: ['seed'], doubts: [] },
    'a container made after the seed ended has none of its files',
  )
})

test('a seed that also fills data that is still there does not run again, and another one does', async () => {
  const services = {
    ...{ db: STORE, users: STORE, docs: STORE },
    'seed-both': seedOf('true', 'db', 'users'),
    'seed-docs': seedOf('true', 'docs'),
  }
  const disk = { users: NOTHING, docs: NOTHING }
  assert.deepEqual(await decide(services, disk, ['db', 'users', 'docs']), {
    again: ['seed-docs'],
    doubts: [{ kind: 'part_left', service: 'users', left: ['db'] }],
  })
  // Both keep their data in memory, and only one of them was started again.
  const both = { users: NOTHING, docs: NOTHING, db: NOTHING }
  assert.deepEqual(await decide(services, both, ['users']), {
    again: [],
    doubts: [{ kind: 'part_left', service: 'users', left: ['db'] }],
  })
  assert.deepEqual(await decide(services, both, ['users', 'db']), {
    again: ['seed-both'],
    doubts: [],
  })
})

test('the lab says in a warning what it did not fill, and why', async t => {
  const users = { image: 'users:1', ...NET }
  const depends_on = {
    ...needs('db', 'service_healthy').depends_on,
    ...needs('users', 'service_healthy').depends_on,
  }
  const services = { ...WAITED_ON, users, seed: { ...WAITED_ON.seed, depends_on } }
  const lab = await bootedLab(t, services, { users: NOTHING, web: NOTHING })
  assert.match(
    databaseNote(lab.ready.database),
    /users keeps its data nowhere on disk, .*does not run it again by itself/,
  )
  lab.reboot()
  const result = await lab.restore()
  assert.equal(seedRuns(lab.state), 0)
  const [said] = warned(result, 'lab_data_not_refilled')
  assert.match(said, /^users keeps its data nowhere on disk, .*also fills db, where data is left/)
  assert.match(said, SEED_AGAIN)
})

test('a seed marked `once` never runs again, and a store that no seed fills asks for none', async () => {
  const disk = { db: NOTHING, mail: NOTHING, web: NOTHING }
  const once = { db: STORE, seed: seedOf('once', 'db') }
  assert.deepEqual(await decide(once, disk, ['db']), NONE)
  const unfilled = { db: STORE, mail: STORE, seed: seedOf('true', 'db') }
  assert.deepEqual(await decide(unfilled, disk, ['mail']), NONE)
  assert.deepEqual(await decide({ db: STORE, web: STORE }, disk, ['db', 'web']), NONE)
})

test('an app in front of its database is no store, however the lab file names the database', async () => {
  const disk = { web: NOTHING }
  for (const web of [
    needs('db', 'service_healthy'),
    { environment: { DATABASE_URL: 'postgres://app@db:5432/app' } },
    { environment: { DB_HOST: 'db' } },
  ]) {
    const services = { db: STORE, web: { ...STORE, ...web }, seed: seedOf('true', 'web') }
    assert.deepEqual(await decide(services, disk, ['db', 'web']), NONE, JSON.stringify(web))
    // The database itself is in memory: then the seed fills it through the app, and the name of its user means nothing.
    const db = { ...STORE, environment: { POSTGRES_USER: 'web' } }
    if (web.depends_on !== undefined)
      assert.deepEqual(await decide({ ...services, db }, { ...disk, db: NOTHING }, ['db', 'web']), {
        ...{ again: ['seed'], doubts: [] },
      })
  }
})

test('the ready message names a store that a restart empties, and what happens then', async t => {
  const said = async (services, disk) => {
    const { ready, home, repo } = await bootedLab(t, services, disk)
    const { database } = ready
    assert.deepEqual(
      readLabRecord(home, labProjectName(repo)).database,
      database,
      'the record keeps it',
    )
    assert.ok(labDataPlaces(database).every(isLabDataStore), JSON.stringify(database))
    return { database, note: databaseNote(database) }
  }
  const memory = await said(WAITED_ON, { db: NOTHING, web: NOTHING })
  assert.equal(memory.database.kind, 'forgetful')
  assert.deepEqual(memory.database.places, ['db (postgres:16)'])
  assert.match(memory.note, /The lab's data is in db \(postgres:16\)\./)
  assert.match(
    memory.note,
    /db keeps its data nowhere on disk, so a restart empties it, and Kovo then fills it again/,
  )
  assert.doesNotMatch(memory.note, /web keeps/)

  const tmpfs = { ...WAITED_ON, db: { ...WAITED_ON.db, tmpfs: ['/data'] } }
  assert.match(
    (await said(tmpfs, { db: NOTHING })).note,
    /nowhere on disk, .* Kovo then fills it again/,
  )
  const { seed: _none, ...unseeded } = { ...tmpfs, web: LABELLED.web }
  assert.match(
    (await said(unseeded, { db: NOTHING })).note,
    /nowhere on disk, so a restart empties it\.$/,
  )

  const own = await said(WAITED_ON, { db: OWN_FILES })
  assert.match(
    own.note,
    /db has no volume, so Kovo cannot tell whether its data outlives a restart\./,
  )
  assert.match(own.note, SEED_AGAIN)

  const kept = await said(WAITED_ON, {})
  assert.equal(kept.database.kind, 'found')
  assert.equal(kept.note, " The lab's data is in db (postgres:16).")
})

test('a store built from the repo is named by its service, also in the report of a scan', () => {
  const stores = [{ service: 'firebase', keeps: 'memory', refill: 'by_kovo' }]
  const database = { kind: 'forgetful', places: [], stores, copies: 'none' }
  assert.deepEqual(parseLabDatabase(database), database)
  assert.match(databaseGap(database), /^The lab's data is in firebase\. Kovo makes no private copy/)
  for (const broken of [{ stores: [] }, { stores: [{ service: 'x' }] }, { stores: undefined }])
    assert.deepEqual(parseLabDatabase({ ...database, ...broken }), { kind: 'unread' })
})

const PROJECT = '11111111-1111-4111-8111-111111111111'
const ORIGIN = 'http://app-a-web:3000'

/** What the server's browser saw when the app turned an account away. */
const REFUSED = {
  step: 'password',
  url: `${ORIGIN}/login`,
  httpStatus: 200,
  cause: { kind: 'credentials_refused' },
}

/** `kovo persona test` in the lab's folder; `outcomes`: by handle, how the account did before and does now. */
async function personaTest(
  t,
  outcomes,
  { tested = Object.keys(outcomes), lab = true, signIn = REFUSED } = {},
) {
  const names = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const now = Object.fromEntries(
    Object.entries(outcomes).map(([handle, [before]]) => [handle, before]),
  )
  const row = handle => ({
    ...{ id: `id-${handle}`, handle, roleLabel: 'member', tenantRef: handle, privilege: 'member' },
    ...{ authKind: 'login', originAllowlist: [ORIGIN] },
    loginConfig: { adapter: 'browser_session', email: `${handle}@app-a.test` },
    signInCheck: now[handle] && { outcome: now[handle], path: '/', checkedAt: 1, accountKeys: [] },
  })
  const server = createServer(async (req, res) => {
    let text = ''
    for await (const chunk of req) text += chunk
    const name = names.get(new URL(req.url, 'http://x').pathname.split('/').at(-1))
    let result = { personas: Object.keys(outcomes).map(row) }
    if (name === 'testPersonaAuthAction') {
      const handle = wire.decodePayload(JSON.parse(text)).data.personaId.slice(3)
      const outcome = (now[handle] = outcomes[handle][1])
      // The server opens the check page only after a sign-in that worked.
      const page =
        outcome === 'ok'
          ? { path: '/', status: 200, signIn: null }
          : { path: null, status: null, signIn }
      result = { origin: ORIGIN, ...page, outcome, ok: outcome === 'ok', authHint: '' }
    }
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify(wire.encodePayload({ result }).t))
  })
  await new Promise(done => server.listen(0, '127.0.0.1', done))
  const home = mkdtempSync(join(tmpdir(), 'kovo-lost-accounts-'))
  t.after(() => {
    rmSync(home, { recursive: true, force: true })
    server.closeAllConnections()
    return new Promise(done => server.close(done))
  })
  const repo = join(home, 'app-a')
  mkdirSync(repo)
  const stores = [{ service: 'firestore', keeps: 'unsure', refill: 'by_command' }]
  const database = { kind: 'forgetful', places: [], stores, copies: 'none' }
  const record = { projectId: PROJECT, origin: ORIGIN, restore: null, hostPorts: [], database }
  if (lab) writeLabRecord(home, labProjectName(repo), record)
  let stdout = ''
  const io = { stdout: text => (stdout += text), stderr: () => {} }
  const ctx = createContext({ env: {}, homedir: home, cwd: repo, sleep: async () => {}, ...io })
  const url = `http://127.0.0.1:${server.address().port}`
  await cmdPersonaTest(
    ctx,
    { dir: home, url, token: 'a'.repeat(64), project: PROJECT, json: true },
    tested,
  )
  const { data, remediation } = JSON.parse(stdout)
  return { message: data.message, fixes: remediation, repo }
}
const LOST =
  /^No test account of the lab signs in any more, although .* did before\. .* lost its test data/

test('when every account that worked is refused, the lost data is named before a password or a CAPTCHA', async t => {
  for (const now of ['rejected', 'blocked']) {
    const outcomes = { ada: ['ok', now], bob: ['ok', now] }
    const { message, fixes, repo } = await personaTest(t, outcomes)
    assert.match(message, LOST)
    assert.match(message, /although ada, bob did before.*\(firestore has no volume\)/)
    assert.ok(message.search(/seed/) < message.search(/CAPTCHA|secret is wrong/), message)
    assert.match(message, /CAPTCHA|secret is wrong/, 'the other causes stay')
    assert.match(fixes[0].command, /^kovo lab boot --force --json --repo /)
    assert.ok(fixes[0].command.includes(repo), fixes[0].command)
  }
  const last = await personaTest(
    t,
    { ada: ['rejected', 'rejected'], bob: ['ok', 'rejected'] },
    { tested: ['bob'] },
  )
  assert.match(last.message, LOST, 'the last account that worked is refused too')
})

test('nothing is said of lost data when an account still works, none ever did, or something else failed', async t => {
  const refused = { ada: ['ok', 'rejected'], bob: ['ok', 'rejected'] }
  for (const [outcomes, options] of [
    [{ ada: ['ok', 'rejected'], bob: ['ok', 'ok'] }],
    [refused, { tested: ['ada'] }],
    [{ ada: [null, 'rejected'], bob: ['rejected', 'rejected'] }],
    [refused, { lab: false }],
    [{ ada: ['ok', 'rate_limited'], bob: ['ok', 'rate_limited'] }],
    [
      refused,
      { signIn: { step: 'open_sign_in', cause: { kind: 'page_unanswered', pageLoad: 'failed' } } },
    ],
  ]) {
    const { message } = await personaTest(t, outcomes, options)
    assert.doesNotMatch(message, /lost its test data/, JSON.stringify([outcomes, options]))
  }
})
