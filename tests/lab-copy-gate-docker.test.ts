/**
 * The lab copy gate against a real engine: a lab with Postgres, and everything the gate refuses. Its siblings:
 * `lab-copy-gate-mysql-docker.test.ts` and `lab-copy-gate-sqlite-docker.test.ts`; the set-up they share, and how a run
 * takes its things away: `helpers/lab-copy-gate-rig.ts`.
 *
 * Gate: only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or image fails.
 *
 * @landing-docker-images node:24-bookworm-slim postgres:16-alpine redis:7-alpine
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { after, before, describe, test } from 'node:test'
import type { LabCopyAnswer } from '../src/domain/lab-copies.ts'
import {
  Rig,
  docker,
  expectKind,
  inspect,
  live,
  named,
  refusesWhileLocked,
  skip,
  whileNoCheckpoint,
  wholeRound,
  stateNow,
} from './helpers/lab-copy-gate-rig.ts'
import type { LabShape } from './helpers/lab-copy-gate-rig.ts'

const { FIREBASE_SERVICE } = await import('../packages/cli/src/lab-firebase-names.mjs' as string)
const { removeCopyPieces } = await import('../packages/cli/src/lab-copy-leftovers.mjs' as string)

const POSTGRES = 'postgres:16-alpine'
const REDIS = 'redis:7-alpine'

const POSTGRES_LAB: LabShape = {
  db: {
    image: POSTGRES,
    args: [
      ...['--env', 'POSTGRES_USER=app', '--env', 'POSTGRES_PASSWORD=lab'],
      ...['--env', 'POSTGRES_DB=app', '--env', 'POSTGRES_HOST_AUTH_METHOD=trust'],
    ],
  },
  app: ['--user', '1000:1000', '--env', 'DB=postgres'],
}

describe('the lab copy gate with Postgres', { skip }, () => {
  let rig: Rig
  before(async () => {
    rig = await Rig.open([POSTGRES, REDIS])
  })
  after(() => rig?.close())

  const freezeOf = (lab: string): Promise<LabCopyAnswer> => rig.ask({ kind: 'freeze', lab })
  const kind = async (answer: Promise<LabCopyAnswer>): Promise<string> => (await answer).kind

  const gateHere = (...how: Parameters<Rig['gateHere']>) => rig.gateHere(...how)

  test('an app with Postgres: copied, changed, read and removed', async t => {
    const app = [...POSTGRES_LAB.app, '--env', 'CACHE=/tmp/own.db']
    const lab = await rig.startLab('pg', { ...POSTGRES_LAB, app })
    await refusesWhileLocked(t, rig, lab)
    // Damaged on purpose, as the fixture of a package: no data of the app, so it refuses nothing and is named.
    const [fixture, damaged] = ['/tmp/fixture.db', `'SQLite format 3\\0' + 'x'.repeat(4080)`]
    const write = `require('node:fs').writeFileSync(process.argv[1], ${damaged})`
    await docker('exec', lab.app, 'node', '-e', write, fixture)
    await wholeRound(t, rig, {
      ...{ lab, uid: 1000, database: 'app', port: 5432, leftOut: [fixture] },
      also: async (copied, _rows, read) => {
        // The app of a copy may keep a file of its own beside its server, where its settings say.
        const js = `new (require('node:sqlite').DatabaseSync)('/tmp/own.db').exec('CREATE TABLE seen (id); INSERT INTO seen VALUES (7)')`
        await docker('exec', `${copied}-app`, 'node', '-e', js)
        const own = (await read()).find(db => db.name === '/tmp/own.db')
        assert.deepEqual(own?.tables[0]?.rows, [['7']])
      },
    })
  })

  test('refusals of a lab with Postgres leave it running and leave nothing behind', async () => {
    const lab = await rig.startLab('refused', POSTGRES_LAB)
    const db = lab.db ?? ''
    const redis = await rig.container('redis', ['--network', lab.network, REDIS])
    assert.equal(await kind(freezeOf(rig.record('redis', lab.app, [db, redis]))), 'other_service')
    assert.equal(await kind(freezeOf(rig.record('only-redis', lab.app, [redis]))), 'other_service')
    await docker('rm', '--force', '--volumes', redis)

    // Kovo's own sign-in service, as compose labels it: beside an app with a database, and beside one without.
    const label = ['--label', `com.docker.compose.service=${FIREBASE_SERVICE}`]
    const firebase = await rig.idle('firebase', label)
    for (const [name, services] of [
      ['firebase', [db, firebase]],
      ['only-firebase', [firebase]],
    ] as const) {
      const refusal = expectKind(
        await freezeOf(rig.record(name, lab.app, services)),
        'other_service',
      )
      assert.match(refusal.reason, /Kovo's Firebase sign-in service, which Kovo cannot copy yet/)
    }
    await docker('rm', '--force', firebase)
    assert.deepEqual(await live(lab), { uid: 1000, balance: '100' })

    const extra = { kind: 'freeze', lab: lab.name, image: 'evil' }
    assert.equal(await kind(rig.ask(extra)), 'malformed_request')
    assert.equal(await kind(freezeOf(`${rig.tag}-nobody`)), 'lab_not_recorded')

    // On a machine with one byte left: before the lab stands still, and before a copy starts.
    let memory = 1
    const states: Promise<string>[] = []
    const small = gateHere(
      ...(['small', readFileSync(rig.recordFile, 'utf8'), () => memory, () => Infinity] as const),
      () => void states.push(stateNow(lab.app)),
    )
    assert.equal(await kind(small({ kind: 'freeze', lab: lab.name })), 'too_little_memory')
    assert.equal(states.length, 1, 'its turn, and no pause')
    memory = Infinity
    const { frozen } = expectKind(await small({ kind: 'freeze', lab: lab.name }), 'frozen')
    assert.equal(states.length, 4, 'its turn, the lab stands still, the lab goes on')
    assert.equal(await states[3], 'running')
    memory = 1
    assert.equal(await kind(small({ kind: 'copy', frozen })), 'too_little_memory')
    expectKind(await small({ kind: 'remove', what: { kind: 'frozen', frozen } }), 'removed')
    assert.deepEqual(await named(frozen), [])

    // On one with a full disk, before the lab stands still and before a copy starts.
    let free = 1
    const full = gateHere(
      ...(['full', readFileSync(rig.recordFile, 'utf8'), () => Infinity, () => free] as const),
    )
    assert.equal(await kind(full({ kind: 'freeze', lab: lab.name })), 'too_little_disk')
    free = Infinity
    const kept = expectKind(await full({ kind: 'freeze', lab: lab.name }), 'frozen').frozen
    free = 1
    assert.equal(await kind(full({ kind: 'copy', frozen: kept })), 'too_little_disk')
    expectKind(await full({ kind: 'remove', what: { kind: 'frozen', frozen: kept } }), 'removed')

    // Another container starts to write to the data while it is copied.
    const [{ Name: volume = '' } = {}] = JSON.parse(await inspect(db, '{{json .Mounts}}')) as {
      Name?: string
    }[]
    const { shared, writer } = await whileNoCheckpoint(db, async () => {
      const freezing = freezeOf(lab.name)
      await rig.becomes(lab.app, 'paused', freezing)
      const started = await rig.idle('writer', ['--volume', `${volume}:/data`])
      return { shared: freezing, writer: started }
    })
    assert.equal(await kind(shared), 'shared_with_another_container')
    await docker('rm', '--force', writer)

    // The same name, but other containers: the lab was started anew.
    const old = expectKind(await freezeOf(lab.name), 'frozen').frozen
    const copy = expectKind(await rig.ask({ kind: 'copy', frozen: old }), 'copied').copy
    rig.amend(lab.name, recorded => ({ ...recorded, kovo: [] }))
    assert.equal(await kind(rig.ask({ kind: 'copy', frozen: old })), 'unknown_frozen')
    assert.equal(await kind(rig.ask({ kind: 'read', copy })), 'unknown_copy')

    // Postgres empties such a table when it starts after a crash: the copy would start healthy and hold less.
    const sql = "CREATE UNLOGGED TABLE cache AS SELECT 'kept only while it runs' AS body"
    await docker('exec', db, 'psql', '--username=app', '--command', sql)
    const lost = expectKind(await freezeOf(lab.name), 'frozen')
    assert.equal(await kind(rig.ask({ kind: 'copy', frozen: lost.frozen })), 'copy_differs')
    const all = { kind: 'remove', what: { kind: 'lab', lab: lab.name } }
    expectKind(await rig.ask(all), 'removed')
    assert.deepEqual(rig.journal(lab.name, [lab.app, db]), { paused: [], made: [] })
    assert.deepEqual(await live(lab), { uid: 1000, balance: '100' })
    await rig.drop(lab.name, lab.containers, lab.network)
  })

  test('a copy whose database is stopped, paused or gone is told from an engine that fails', async () => {
    const lab = await rig.startLab('dead', POSTGRES_LAB)
    const { frozen } = expectKind(await freezeOf(lab.name), 'frozen')
    const { copy } = expectKind(await rig.ask({ kind: 'copy', frozen }), 'copied')
    const database = `kovo-copy-${copy}-database`
    for (const how of [['pause'], ['kill'], ['rm', '--force']]) {
      await docker(...how, database)
      assert.equal(await kind(rig.ask({ kind: 'read', copy })), 'database_not_answering', how[0])
    }
    await rig.drop(lab.name, lab.containers, lab.network)
  })

  test('what a gate leaves that is gone with its journal is found and removed by the command', async () => {
    const lab = await rig.startLab('lost', POSTGRES_LAB)
    // Its journal is one nobody reads again, as when its volume is lost.
    const lost = gateHere('lost', readFileSync(rig.recordFile, 'utf8'), () => Infinity)
    const { frozen } = expectKind(await lost({ kind: 'freeze', lab: lab.name }), 'frozen')
    const { copy } = expectKind(await lost({ kind: 'copy', frozen }), 'copied')
    // Sorted: Docker lists containers that started in the same second in no fixed order.
    const left = async () => [...(await named(frozen)), ...(await named(copy))].sort()
    const before = await left()
    for (const suffix of ['data0', 'keeper', 'app', 'database'])
      assert.ok(before.includes(`kovo-copy-${frozen}-${suffix}`), before.join())
    for (const suffix of ['data0', 'net', 'egress', 'app', 'database'])
      assert.ok(before.includes(`kovo-copy-${copy}-${suffix}`), before.join())

    const run = (args: string[]) =>
      docker(...args).then(
        stdout => ({ code: 0, stdout, stderr: '' }),
        (err: unknown) => ({ code: 1, stdout: '', stderr: String(err) }),
      )
    const remove = (of: string) => removeCopyPieces(run, async (one: string) => one === of)
    assert.deepEqual(await remove(`${lab.name}-other`), { kind: 'done' })
    assert.deepEqual(await left(), before, 'the pieces of another lab stay')
    assert.deepEqual(await remove(lab.name), { kind: 'done' })
    assert.deepEqual(await left(), [])
    assert.deepEqual(await live(lab), { uid: 1000, balance: '100' })
    await rig.drop(lab.name, lab.containers, lab.network)
  })

  test('refusals of what a lab says or mounts', async () => {
    const kindOf = async (name: string, args: string[], services: string[] = []) => {
      const app = await rig.idle(name, args)
      const lab = rig.record(name, app, services)
      const answer = await freezeOf(lab)
      assert.deepEqual(rig.journal(lab).made, [])
      await rig.drop(lab, [app, ...services])
      return answer.kind
    }
    const inMemory = await rig.container('memdb', [
      ...['--network', rig.gate, '--tmpfs', '/var/lib/postgresql/data'],
      ...['--env', 'POSTGRES_PASSWORD=lab', POSTGRES],
    ])
    // Over TCP, which the server its set-up runs for itself does not listen on.
    const up = ['exec', inMemory, 'pg_isready', '--quiet', '--host=127.0.0.1']
    await rig.comes('Postgres in memory', [inMemory], () =>
      docker(...up).then(
        () => true,
        () => false,
      ),
    )
    assert.equal(await kindOf('mem', [], [inMemory]), 'data_in_memory')
    assert.equal(await kindOf('nothing', []), 'no_database_on_disk')
    const sqlite = (file: string): string =>
      `new (require('node:sqlite').DatabaseSync)('${file}').exec('CREATE TABLE a (b); CREATE INDEX c ON a (b); INSERT INTO a VALUES (1)')`
    // An app that was cut off in the middle of a write without a journal: the index knows a row its table has not.
    const broken = ['--volume', `${rig.tag}-broken:/data`]
    const app = await rig.idle('broken', broken)
    const js = `${sqlite('/data/app.db')}
      const fd = require('node:fs').openSync('/data/app.db', 'r+')
      require('node:fs').writeSync(fd, Buffer.alloc(2), 0, 2, 4096 + 3)`
    await docker('exec', app, 'node', '-e', js)
    const brokenLab = rig.record('broken', app)
    assert.equal(await kind(freezeOf(brokenLab)), 'data_unsafe_to_copy')
    assert.deepEqual(rig.journal(brokenLab, [app]), { paused: [], made: [] })
    await rig.drop(brokenLab, [app])
    const noJournal = await rig.idle('memjournal', [
      '--env',
      'DB=file:/a.db?_pragma=journal_mode(MEMORY)',
    ])
    await docker('exec', noJournal, 'node', '-e', sqlite('/a.db'))
    const noJournalLab = rig.record('memjournal', noJournal)
    assert.equal(await kind(freezeOf(noJournalLab)), 'data_unsafe_to_copy')
    await rig.drop(noJournalLab, [noJournal])

    // A sparse file takes no room now, and all of it once it is copied.
    const sparse = await rig.idle('sparse', ['--volume', `${rig.tag}-sparse:/data`])
    const hole =
      "require('node:fs').writeFileSync('/data/x', ''); require('node:fs').truncateSync('/data/x', 2 ** 40)"
    await docker('exec', sparse, 'node', '-e', hole)
    const sparseLab = rig.record('sparse', sparse)
    const half = gateHere(
      ...(['half', readFileSync(rig.recordFile, 'utf8'), () => Infinity, () => 2 ** 39] as const),
    )
    assert.equal(await kind(half({ kind: 'freeze', lab: sparseLab })), 'too_little_disk')
    await rig.drop(sparseLab, [sparse])

    const alias = '$(touch /tmp/owned);--privileged'
    assert.equal(await kindOf('hostile', ['--network-alias', alias]), 'unsafe_name')
    assert.equal(
      await kindOf('bind', ['--volume', `${rig.root}/record:/data`]),
      'data_on_host_path',
    )
    assert.equal(await kindOf('cap', ['--cap-add', 'NET_ADMIN']), 'setting_not_copied')
    const stopped = await rig.idle('stopped')
    const plain = rig.record('stopped', stopped)
    await docker('kill', stopped)
    assert.equal(await kind(freezeOf(plain)), 'lab_not_running')

    // A container named by anything but its full id spoils the whole record, whatever else is in it.
    const labOf = (lab: string, container: string) => ({
      ...{ lab, app: { container, port: 3000 }, services: [], kovo: [] },
    })
    const labs = [labOf('good', stopped), labOf('injected', '../../images/x?force=1')]
    const spoilt = gateHere('spoilt', JSON.stringify({ version: 1, labs }), () => Infinity)
    for (const { lab } of labs)
      assert.equal(await kind(spoilt({ kind: 'freeze', lab })), 'record_unreadable')
  })
})
