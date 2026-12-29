/**
 * The lab copy gate against a real engine: a lab with SQLite, and everything that is cut off in the middle — a caller, a
 * copy that never gets ready, the gate itself, and a run of these tests (`lab-copy-gate-docker.test.ts` has the rest).
 *
 * Gate: only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or image fails.
 *
 * @landing-docker-images node:24-bookworm-slim
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { chmodSync, rmdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { spawnDisposable } from './helpers/disposable.ts'
import {
  Rig,
  docker,
  expectKind,
  live,
  named,
  skip,
  stateNow,
  wholeRound,
} from './helpers/lab-copy-gate-rig.ts'
import { ownSortOrder } from './helpers/own-sort-order.ts'

const SQLITE = ['--env', 'DB=sqlite', '--env', 'FILE=/data/app.db', '--env', 'OWN=/root/own.db']

/** A run of these tests that is killed while its gate is dead and its lab stands still: the worst it can leave. */
const RUN_TO_KILL = `
import { Rig, docker } from ${JSON.stringify(join(import.meta.dirname, 'helpers/lab-copy-gate-rig.ts'))}
// Not killed, but left alone: it ends with the test that started it.
process.stdin.resume().on('end', () => process.exit(1))
const rig = await Rig.open([])
const volume = rig.tag + '-data'
const app = await rig.idle('app', ['--volume', volume + ':/data'])
await docker('exec', app, 'node', '-e', "require('node:fs').writeFileSync('/data/big', Buffer.alloc(1.5 * 2 ** 30))")
const request = rig.ask({ kind: 'freeze', lab: rig.record('lab', app) }).catch(() => null)
await rig.becomes(app, 'paused', request)
await docker('kill', '--signal', 'KILL', rig.gate)
const [{ owner }] = rig.journal(rig.tag + '-lab').made
console.log(JSON.stringify({ tag: rig.tag, root: rig.root, app, owner }))
`

describe('the lab copy gate with SQLite, and what is cut off', { skip }, () => {
  let rig: Rig
  before(async () => {
    rig = await Rig.open([])
  })
  after(() => rig?.close())

  test('an app that runs as root with SQLite: copied, changed, read and removed', async t => {
    const seed = join(rig.root, 'seed.txt')
    writeFileSync(seed, 'from the repo')
    chmodSync(seed, 0o644)
    const volumes = ['--volume', `${rig.tag}-sqlite:/data`, '--volume', `${seed}:/etc/seed.txt:ro`]
    volumes.push('--tmpfs', '/cache')
    const lab = await rig.startLab('sqlite', { db: null, app: [...volumes, ...SQLITE] })
    const [app, cities] = ['/data/app.db', '/data/cities.db']
    await docker('exec', lab.app, 'node', '-e', ownSortOrder(cities))
    const round = { lab, uid: 0, database: app, port: null, startsEmpty: ['/cache'] }
    await wholeRound(t, rig, {
      ...{ ...round, notChecked: [cities] },
      also: async (copied, rows, read) => {
        assert.deepEqual(rows.map(db => db.name).sort(), [app, cities, '/root/own.db'])
        const sorted = rows.find(db => db.name === cities)?.tables[0]?.rows
        assert.deepEqual(
          sorted,
          [['Aachen'], ['bonn']],
          'nobody could check it, and it is all there',
        )
        const notes = rows.find(db => db.name === '/root/own.db')?.tables[0]?.rows
        const both = [
          ['1', 'own'],
          ['2', 'own'],
        ]
        assert.deepEqual(notes, both, 'it started on the files the first start left')
        const seeded = await docker('exec', `${copied}-app`, 'cat', '/etc/seed.txt')
        assert.equal(seeded, 'from the repo')
        // A copy goes its own way: one database comes, another goes.
        const js = `new (require('node:sqlite').DatabaseSync)('/data/tenant-2.db').exec('CREATE TABLE t (a)')
          for (const side of ['', '-wal', '-shm', '-journal']) require('node:fs').rmSync('/root/own.db' + side, { force: true })`
        await docker('exec', `${copied}-app`, 'node', '-e', js)
        const now = (await read()).map(db => db.name)
        assert.deepEqual(now.sort(), [app, cities, '/data/tenant-2.db'])
      },
    })
  })

  test('a copy whose app never answers: its caller may hang up, and hears when the app stops', async () => {
    const volume = ['--volume', `${rig.tag}-silent:/data`]
    const lab = await rig.startLab('silent', {
      ...{ db: null, app: [...volume, ...SQLITE, '--env', 'SILENT_AGAIN=1'] },
    })
    const { frozen } = expectKind(await rig.ask({ kind: 'freeze', lab: lab.name }), 'frozen')
    const ofLab = (): string[] => rig.journal(lab.name).made.map(({ name }) => name)
    const kept = ofLab()
    /** The app of the copy that `request` starts, once it runs. */
    const appOfCopy = async (request: Promise<unknown>): Promise<string> => {
      let over = false
      const end = (): void => void (over = true)
      request.then(end, end)
      for (;;) {
        const app = ofLab().find(name => name.endsWith('-app') && !kept.includes(name))
        const [id = ''] =
          app === undefined ? [] : (await docker('ps', '-q', '--filter', `name=${app}`)).split('\n')
        if (id !== '' && (await stateNow(id)) === 'running') return id
        assert.ok(!over, 'the request is over, and no app of a copy ever ran')
        await delay(50)
      }
    }

    const cutOff = rig.ask({ kind: 'copy', frozen }, '/tmp/hang-up-copy').then(
      answer => JSON.stringify(answer),
      () => 'hung up',
    )
    await appOfCopy(cutOff)
    await docker('exec', rig.server, 'touch', '/tmp/hang-up-copy')
    assert.equal(await cutOff, 'hung up')
    await rig.turnsOver()
    assert.deepEqual(ofLab(), kept, 'nothing of the copy is left')

    const stopped = rig.ask({ kind: 'copy', frozen })
    await docker('kill', await appOfCopy(stopped))
    expectKind(await stopped, 'copy_did_not_start')
    assert.deepEqual(ofLab(), kept, 'only the frozen data is left')
    assert.deepEqual(await live(lab), { uid: 0, balance: '100' })
    await rig.drop(lab.name, lab.containers, lab.network)
  })

  test('a lost caller and a killed gate both let the lab go on', async t => {
    const app = await rig.idle('big', ['--volume', `${rig.tag}-big:/data`])
    const fill = "require('node:fs').writeFileSync('/data/big', Buffer.alloc(1.5 * 2 ** 30))"
    await docker('exec', app, 'node', '-e', fill)
    const lab = rig.record('big', app)

    const cutOff = rig.ask({ kind: 'freeze', lab }, '/tmp/hang-up').then(
      answer => JSON.stringify(answer),
      () => 'hung up',
    )
    await rig.becomes(app, 'paused', cutOff)
    await docker('exec', rig.server, 'touch', '/tmp/hang-up')
    assert.equal(await cutOff, 'hung up')
    t.diagnostic(`runs again ${await rig.becomes(app, 'running')} ms after the caller was gone`)
    await rig.turnsOver()
    assert.deepEqual(rig.journal(lab, [app]), { paused: [], made: [] })

    const lost = rig.ask({ kind: 'freeze', lab }).catch(() => null)
    await rig.becomes(app, 'paused', lost)
    await docker('kill', '--signal', 'KILL', rig.gate)
    await lost
    assert.equal(await stateNow(app), 'paused', 'nobody lets it go on while the gate is dead')
    const left = rig.journal(lab, [app])
    assert.ok(left.made.length > 0 && left.paused.includes(app))
    await docker('start', rig.gate)
    t.diagnostic(`runs again ${await rig.becomes(app, 'running')} ms after the gate started again`)
    await rig.listening(2)
    assert.deepEqual(await named(left.made[0]?.owner ?? ''), [])
    assert.deepEqual(rig.journal(lab, [app]), { paused: [], made: [] })
    await rig.drop(lab, [app])
  })

  test('a killed run of these tests leaves nothing, and touches nothing of this one', async t => {
    const own = await named(rig.tag)
    const program = ['--input-type=module', '-e', RUN_TO_KILL]
    const { child: run } = spawnDisposable(t, process.execPath, program, {
      stdio: ['pipe', 'pipe', 'inherit'],
    })
    assert.ok(run.stdout !== null)
    const [said] = (await Promise.race([once(run.stdout, 'data'), once(run, 'close')])) as unknown[]
    assert.ok(Buffer.isBuffer(said), `the run to kill ended by itself: ${String(said)}`)
    const { tag, root, app, owner } = JSON.parse(String(said)) as Record<string, string>
    assert.equal(await stateNow(app ?? ''), 'paused')
    run.kill('SIGKILL')
    // The engine removes the reaper once it ended, also when it could not do its work: then the things are still there.
    while ((await named(`${tag}-reaper`)).length > 0) await delay(100)
    assert.deepEqual([...(await named(tag ?? '')), ...(await named(owner ?? ''))], [])
    // Refused unless the reaper emptied it.
    rmdirSync(root ?? '')
    assert.deepEqual(await named(rig.tag), own)
  })
})
