/**
 * The lab copy gate meets the memory limit of its container (`LAB_COPY_GATE_MEMORY_BYTES`), on a real engine: at each step of
 * its work the gate alone is ended, the lab goes on, nothing the gate made is left, and the gate that runs next says why.
 * What the server and the report make of that: `installed-lab-copies.test.ts`, `installed-lab-copies-lost-gate-docker.test.ts`.
 *
 * Gate: only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or image fails.
 *
 * @landing-docker-images node:24-bookworm-slim postgres:16-alpine
 */
import assert from 'node:assert/strict'
import { after, before, describe, test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import {
  Rig,
  docker,
  expectKind,
  inspect,
  live,
  named,
  skip,
  stateNow,
  whileNoCheckpoint,
} from './helpers/lab-copy-gate-rig.ts'
import type { Lab } from './helpers/lab-copy-gate-rig.ts'

const POSTGRES = 'postgres:16-alpine'
/** Bytes no engine can pack, so an image of them takes seconds. */
const FILL = `for (let i = 0; i < 6; i++)
  require('node:fs').appendFileSync('/tmp/big', require('node:crypto').randomBytes(1e8))`

/** Counts the bytes of a copy's rows, which are more than one text can hold. */
const COUNTED = `fetch('http://gate:7070/', { method: 'POST', body: JSON.stringify({ kind: 'read', copy: process.argv[1] }) })
  .then(async answer => {
    let [size, last] = [0, '']
    for await (const piece of answer.body) {
      size += piece.length
      last = (last + Buffer.from(piece).toString('latin1')).slice(-100)
    }
    if (!last.endsWith('\\n{"kind":"rows","everyDatabase":true}')) throw new Error(last)
    console.log(size)
  })`

describe('the lab copy gate at the limit of its memory', { skip }, () => {
  let rig: Rig
  let lab: Lab
  let starts = 1
  before(async () => {
    rig = await Rig.open([POSTGRES])
    const args = ['POSTGRES_USER=app', 'POSTGRES_DB=app', 'POSTGRES_HOST_AUTH_METHOD=trust']
    lab = await rig.startLab('memory', {
      db: { image: POSTGRES, args: args.flatMap(one => ['--env', one]) },
      app: ['--env', 'DB=postgres'],
    })
  })
  after(() => rig?.close())

  const freeze = () => rig.ask({ kind: 'freeze', lab: lab.name })
  const made = (): string[] => rig.journal(lab.name).made.map(({ name }) => name)

  /** The name ending in `suffix` that the gate gives while `request` is open, to something not in `had`. */
  async function comes(
    suffix: string,
    request: Promise<unknown>,
    had: readonly string[] = [],
  ): Promise<string> {
    let over = false
    const end = (): void => void (over = true)
    request.then(end, end)
    for (;;) {
      const found = made().find(name => name.endsWith(suffix) && !had.includes(name))
      if (found !== undefined) return found
      assert.ok(!over, `the request is over and made no ${suffix}`)
      await delay(5)
    }
  }

  /** Stops the server in `database` as soon as it runs: it answers nobody, and the gate waits for its answer. */
  async function falls(database: string, request: Promise<unknown>): Promise<void> {
    let over = false
    const end = (): void => void (over = true)
    request.then(end, end)
    for (;;) {
      const stopped = docker('kill', '--signal', 'STOP', database)
      if (await stopped.then(Boolean, () => false)) return
      assert.ok(!over, `the request is over and ${database} never ran`)
    }
  }

  /** Runs `meets`, in which the gate meets its limit, and looks at what is left. */
  async function endsAlone(meets: () => Promise<unknown>): Promise<void> {
    const ran = (): Promise<string[]> =>
      Promise.all([...lab.containers, rig.server].map(id => inspect(id, '{{.State.StartedAt}}')))
    const before = await ran()
    const owners = new Set<string>()
    await meets()
    for (const { owner } of rig.journal(lab.name).made) owners.add(owner)
    starts += 1
    await rig.listening(starts)
    for (const id of lab.containers) assert.equal(await stateNow(id), 'running')
    assert.deepEqual(await ran(), before, 'nothing but the gate was ended')
    assert.deepEqual(rig.journal(lab.name, lab.containers), { paused: [], made: [] })
    for (const owner of owners) assert.deepEqual(await named(owner), [])
    const why = expectKind(await rig.ask({ kind: 'lost', lab: lab.name }), 'out_of_memory')
    assert.equal(
      why.reason,
      'The helper that makes private copies of a lab ran out of its memory (512 MB) while it worked on this lab.',
    )
    assert.equal((await live(lab)).balance, '100')
  }

  test('before the pause', () =>
    endsAlone(async () => {
      const db = lab.db ?? ''
      await docker('kill', '--signal', 'STOP', db)
      const cut = freeze().catch(() => null)
      await rig.atWork(lab.name)
      assert.deepEqual(rig.journal(lab.name, lab.containers).paused, [])
      await rig.starve()
      assert.equal(await cut, null)
      await docker('kill', '--signal', 'CONT', db)
    }))

  test('in the pause', () =>
    whileNoCheckpoint(lab.db ?? '', () =>
      endsAlone(async () => {
        const cut = freeze().catch(() => null)
        await rig.becomes(lab.app, 'paused', cut)
        await rig.starve()
        assert.equal(await cut, null)
      }),
    ))

  test('while it writes', async () => {
    await docker('exec', lab.app, 'node', '-e', FILL)
    await endsAlone(async () => {
      const cut = freeze().catch(() => null)
      await comes('-app', cut)
      assert.equal(await stateNow(lab.app), 'paused')
      await rig.starve()
      assert.equal(await cut, null)
    })
    await docker('exec', lab.app, 'rm', '/tmp/big')
  })

  test('while a copy starts', async () => {
    const { frozen } = expectKind(await freeze(), 'frozen')
    const had = made()
    await endsAlone(async () => {
      const cut = rig.ask({ kind: 'copy', frozen }).catch(() => null)
      await falls(await comes('-database', cut, had), cut)
      await rig.starve()
      assert.equal(await cut, null)
    })
    expectKind(await rig.ask({ kind: 'copy', frozen }), 'unknown_frozen')
  })

  test('over one very large value, by itself: it can be counted, copied and read, and one twice as large cannot', async t => {
    const sql = (text: string): Promise<string> =>
      docker('exec', lab.db ?? '', 'psql', '--username=app', '--quiet', '--command', text)
    const mib = 128
    await sql(`CREATE TABLE large AS SELECT 1 AS id, repeat('long', ${mib * 2 ** 18}) AS body`)
    const { frozen } = expectKind(await freeze(), 'frozen')
    const { copy } = expectKind(await rig.ask({ kind: 'copy', frozen }), 'copied')
    t.diagnostic(`${mib} MiB in one value: at most ${await peakMiB()} MiB until the copy runs`)
    // The value goes through the gate piece by piece.
    const counted = await docker('exec', rig.server, 'node', '-e', COUNTED, copy)
    assert.ok(Number(counted) > mib * 2 ** 20, counted)
    assert.equal(await inspect(rig.gate, '{{.RestartCount}}'), String(starts - 1))
    t.diagnostic(`and at most ${await peakMiB()} MiB until it was read`)
    await sql('INSERT INTO large SELECT 2, body || body FROM large')
    await endsAlone(() => rig.runsOut(() => assert.rejects(freeze(), 'the gate ended')))
    await sql('DROP TABLE large')
    // The same gate then copies the lab as ever.
    const next = expectKind(await freeze(), 'frozen')
    const made = expectKind(await rig.ask({ kind: 'copy', frozen: next.frozen }), 'copied')
    expectKind(await rig.ask({ kind: 'read', copy: made.copy }), 'rows')
    expectKind(await rig.ask({ kind: 'lost', lab: lab.name }), 'not_known')
  })

  const peakMiB = async (): Promise<number> =>
    Math.round(
      Number(await docker('exec', rig.gate, 'cat', '/sys/fs/cgroup/memory.peak')) / 2 ** 20,
    )
})
