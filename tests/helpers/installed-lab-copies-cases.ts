/**
 * The cases of an installed lab's private copies from end to end, on a real engine: a small shop as `kovo lab boot` would start
 * it, the lab copy gate, and Kovo's server modules in a container of their own that reaches both (`installed-lab-driver.ts`).
 * A gate makes its copies one after the other, and most of a case is the wait for them. So every group has a gate of its own and
 * a test file of its own, `tests/installed-lab-copies-*docker.test.ts`: the landing lane runs those on several workers at once,
 * and one worker with all of them ran into the lane's time limit.
 *
 * Gate: only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or image fails.
 */
import assert from 'node:assert/strict'
import { mkdirSync, readdirSync, realpathSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { LAB_COPY_GATE_ENV } from '../../src/server/runtime/lab/lab-fork-adapter-installed.ts'
import { startDriver } from './installed-lab-client.ts'
import type { Server } from './installed-lab-client.ts'
import { NODE, Rig, docker, inspect, named, skip } from './lab-copy-gate-rig.ts'
import type { Lab, LabShape } from './lab-copy-gate-rig.ts'

const POSTGRES = 'postgres:16-alpine'
const MYSQL = 'mysql:8.4.2'
const REPO = join(import.meta.dirname, '../..')

const DATABASES: Readonly<Record<'postgres' | 'mysql', LabShape['db'] & {}>> = {
  postgres: {
    image: POSTGRES,
    args: [
      ...['--env', 'POSTGRES_USER=app', '--env', 'POSTGRES_PASSWORD=lab'],
      ...['--env', 'POSTGRES_DB=app', '--env', 'POSTGRES_HOST_AUTH_METHOD=trust'],
    ],
  },
  mysql: {
    image: MYSQL,
    args: [
      ...['--env', 'MYSQL_ALLOW_EMPTY_PASSWORD=yes', '--env', 'MYSQL_DATABASE=app'],
      ...['--env', 'MYSQL_USER=app', '--env', 'MYSQL_PASSWORD=lab', '--env', 'MYSQL_ROOT_HOST=%'],
    ],
  },
}

/** One group of cases, under the switch all of them share. */
export const installedLab = (group: string, cases: () => void): void => {
  describe(`an installed lab with its gate and the server: ${group}`, { skip }, cases)
}

/** The gate of one group of cases, and what they start beside it. */
function besideAGate() {
  let rig: Rig
  before(async () => {
    rig = await Rig.open([POSTGRES, MYSQL])
  })
  after(() => rig?.close())

  /** A shop under the names `kovo lab boot` gives it. */
  async function shop(name: string, db: keyof typeof DATABASES, env: readonly string[]) {
    const folder = `${name}-${rig.tag.slice(-8)}`
    const app = `${folder}-web`
    const settings = env.flatMap(one => ['--env', one])
    const lab = await rig.startLab(
      name,
      {
        db: DATABASES[db],
        app: ['--user', '1000:1000', '--env', `DB=${db}`, ...settings],
      },
      { lab: `kovo-lab-${folder}`, app },
    )
    return { lab, origin: `http://${app}:3000` }
  }

  /** The server's side, on the networks an installation gives it: the lab's, the gate's and the copies'. */
  function server(
    t: TestContext,
    lab: Lab,
    origin: string,
    gate = 'http://gate:7070',
    kept: { readonly name: string; readonly stateDir: string } | null = null,
  ): Server {
    const { uid, gid } = statSync(REPO)
    const modules = realpathSync(join(REPO, 'node_modules'))
    const drawn = `${rig.tag}-kovo-${origin.length}-${Math.random().toString(16).slice(2, 10)}`
    const name = kept?.name ?? drawn
    const state = ['--volume', `${kept?.stateDir}:/state`, '--env', 'DRIVER_STATE_DIR=/state']
    return startDriver(t, [
      ...['run', '--rm', '--interactive', '--name', name, '--pull=never', '--init'],
      ...['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true'],
      ...['--user', `${uid}:${gid}`, '--read-only', '--tmpfs', '/tmp:mode=1777,exec'],
      ...[lab.network, rig.gate, rig.reachNetwork].flatMap(net => ['--network', net]),
      ...['--volume', `${REPO}:/kovo:ro`, '--volume', `${modules}:${modules}:ro`],
      ...['--env', 'HOME=/tmp', '--env', 'KOVO_ALLOW_LOCAL_LAB=1'],
      ...(kept === null ? [] : state),
      ...['--env', `${LAB_COPY_GATE_ENV}=${gate}`, '--workdir', '/kovo', NODE],
      ...['node', '/kovo/tests/helpers/installed-lab-driver.ts', origin],
    ])
  }

  const wallets = async (
    lab: Lab,
    db: keyof typeof DATABASES,
    which: 'all' | 'spent from' = 'all',
  ): Promise<string> => {
    const sql = `SELECT count(*) FROM wallet${which === 'all' ? '' : ' WHERE balance < 20'}`
    return db === 'postgres'
      ? docker('exec', lab.db ?? '', 'psql', '--username=app', '-tAc', sql)
      : docker('exec', lab.db ?? '', 'mysql', '-uroot', '-N', '-e', sql, 'app')
  }
  /** The run is over: nothing is left of its copies, and the lab runs as before. */
  async function over(lab: Lab, kovo: Server): Promise<void> {
    assert.deepEqual(await kovo.end(), [], 'the server needs nothing of an engine')
    assert.deepEqual(rig.journal(lab.name, lab.containers), { paused: [], made: [] })
    assert.equal(await inspect(lab.app, '{{.State.Status}} {{.RestartCount}}'), 'running 0')
    await rig.drop(lab.name, lab.containers, lab.network)
  }

  return { theRig: () => rig, shop, server, wallets, over }
}

export function orders(db: keyof typeof DATABASES): void {
  const { shop, server, wallets, over } = besideAGate()
  test(`${db}: orders at once are confirmed on copies, and never for the repaired twin`, async t => {
    for (const kind of ['racy', 'repaired'] as const) {
      const { lab, origin } = await shop(`${kind}-${db}`, db, [`SHOP=${kind}`])
      const kovo = server(t, lab, origin)
      const ready = await kovo.ready()
      assert.deepEqual([ready.scope, ready.kind, ready.refusals], ['installed_lab', 'forkable', []])
      const from = performance.now()
      const out = await kovo.prove()
      t.diagnostic(`${kind}, ${db}: ${out.copies.length} copies, ${performance.now() - from} ms`)
      assert.equal(out.confirmed, kind === 'racy', out.detail)
      if (kind === 'repaired') assert.equal(out.reason, 'burst_conserved', out.detail)
      assert.ok(out.copies.length >= 2 && new Set(out.copies).size === out.copies.length)
      assert.deepEqual(out.refusals, [])
      assert.equal(await wallets(lab, db), '0', 'the lab itself took no order')
      const both = ({ page, lab }: { page: string; lab: string }): unknown[] =>
        [page, lab].map(body => (JSON.parse(body) as { balance: unknown }).balance)
      assert.deepEqual(both(await kovo.page()), ['90', '100'])
      await over(lab, kovo)
      for (const copy of out.copies) assert.deepEqual(await named(copy), [])
    }
  })
}

export function withoutCopies(): void {
  const { theRig, shop, server, wallets, over } = besideAGate()
  test('without a gate, and with one that refuses, the run is the one it is today', async t => {
    const runs = [
      { name: 'none', gate: '', env: [], scope: 'no_lab', says: [] },
      {
        ...{ name: 'other', gate: undefined, env: ['ANOTHER_AGAIN=1'], scope: 'installed_lab' },
        says: ['The app of a copy answered / differently from the original.'],
      },
      {
        ...{ name: 'extra', gate: undefined, env: [], scope: 'installed_lab' },
        says: ['The lab runs something beside one app and one database that Kovo can copy.'],
      },
    ]
    const outcomes: unknown[] = []
    for (const { name, gate, env, scope, says } of runs) {
      const { lab, origin } = await shop(name, 'postgres', ['SHOP=racy', ...env])
      const idle = await theRig().idle(`${name}-idle`)
      if (name === 'extra')
        theRig().amend(lab.name, one => ({ ...one, services: [...one.services, idle] }))
      const kovo = server(t, lab, origin, gate)
      const ready = await kovo.ready()
      assert.deepEqual(
        [ready.scope, ready.kind, ready.standingReason, ready.refusals],
        [scope, 'permanently_unforkable', 'run_has_no_lab', says],
      )
      const out = await kovo.prove()
      assert.deepEqual(out.copies, [])
      assert.notEqual(await wallets(lab, 'postgres'), '0', 'the proof ran on the lab itself')
      outcomes.push([out.confirmed, out.reason])
      assert.deepEqual([...new Set(out.refusals)], says)
      await over(lab, kovo)
      await docker('rm', '--force', idle)
    }
    const today = [false, 'intervening_mutations_not_excluded']
    assert.deepEqual(outcomes, [today, today, today])
  })
}

export function serverDies(): void {
  const { theRig, shop, server, over } = besideAGate()
  test('a server that is killed leaves no copies after the next start, and one that runs on keeps its own', async t => {
    const rig = theRig()
    const stateDir = join(rig.root, 'server-state')
    mkdirSync(stateDir)
    const named = (name: string) => ({ name: `${rig.tag}-kovo-${name}`, stateDir })
    const [lost, kept] = [
      await shop('lost', 'postgres', ['SHOP=racy']),
      await shop('kept', 'postgres', ['SHOP=repaired']),
    ]
    const madeOf = ({ lab }: typeof lost) => rig.journal(lab.name).made.map(({ name }) => name)
    const first = server(t, lost.lab, lost.origin, undefined, named('first'))
    const other = server(t, kept.lab, kept.origin, undefined, named('other'))
    assert.equal((await first.ready()).kind, 'forkable')
    const before = await other.ready()
    const others = madeOf(kept)
    await docker('kill', '--signal', 'KILL', named('first').name)
    await rig.turnsOver()
    const left = madeOf(lost)
    for (const part of ['-keeper', '-app', '-database', '-net'])
      assert.ok(
        left.some(name => name.endsWith(part)),
        `${part} is there after the server is gone`,
      )

    const next = server(t, lost.lab, lost.origin, undefined, named('next'))
    await next.start()
    await rig.comes('the end of what the dead server left', [rig.gate], async () => {
      return madeOf(lost).length === 0
    })
    assert.deepEqual(madeOf(kept), others, 'what a server that runs holds stays')
    assert.equal((await other.ready()).s0Epoch, before.s0Epoch)
    const out = await next.prove()
    assert.equal(out.confirmed, true, out.detail)
    assert.equal((await other.prove()).reason, 'burst_conserved')
    await over(lost.lab, next)
    await over(kept.lab, other)
    assert.deepEqual(readdirSync(join(stateDir, 'lab-copies')), [])
  })
}

export function gateDies(): void {
  const { theRig, shop, server, wallets, over } = besideAGate()
  test('a gate that runs out of memory in the middle of a proof: nothing false, the run goes on on the lab and hears why', async t => {
    const { lab, origin } = await shop('starved', 'postgres', ['SHOP=repaired'])
    const kovo = server(t, lab, origin)
    assert.equal((await kovo.ready()).kind, 'forkable')
    const copy = kovo.nextCopy()
    const cut = kovo.prove()
    const lost = await copy
    // The pool makes the next copy while the proof has this one.
    await theRig().atWork(lab.name)
    await theRig().starve()
    const out = await cut
    assert.equal(out.confirmed, false, out.detail)
    const again = await kovo.prove()
    assert.deepEqual([again.confirmed, again.copies], [false, []], again.detail)
    const says = [...new Set([...out.refusals, ...again.refusals])]
    assert.ok(
      says.some(why => why.includes('ran out of its memory (512 MB)')),
      says.join(),
    )
    assert.deepEqual(await named(lost), [], 'the gate took its copies away when it started')
    // The later proof began on the lab. It is one of a race, which only copies can show, so it sent no order there.
    const after = await kovo.ready()
    assert.deepEqual(
      [after.kind, after.standingReason],
      ['permanently_unforkable', 'run_has_no_lab'],
    )
    assert.match(again.detail, /no private copies of the lab any more/)
    assert.equal(await wallets(lab, 'postgres', 'spent from'), '0', 'the lab itself took no order')
    await over(lab, kovo)
  })

  test('a gate that dies in the middle of a proof: nothing false, and the next proof is on a new freeze', async t => {
    for (const kind of ['repaired', 'racy'] as const) {
      const { lab, origin } = await shop(`dies-${kind}`, 'postgres', [`SHOP=${kind}`])
      const kovo = server(t, lab, origin)
      const before = await kovo.ready()
      const copy = kovo.nextCopy()
      const cut = kovo.prove()
      const lost = await copy
      await docker('restart', '--time', '0', theRig().gate)
      const out = await cut
      await theRig().listening(kind === 'repaired' ? 3 : 4)
      if (kind === 'repaired') assert.equal(out.confirmed, false, out.detail)
      assert.deepEqual(await named(lost), [], 'the gate took its copies away when it started')

      const again = await kovo.prove()
      assert.equal(again.confirmed, kind === 'racy', again.detail)
      const after = await kovo.ready()
      assert.equal(after.kind, 'forkable')
      assert.notEqual(after.s0Epoch, before.s0Epoch)
      assert.equal(
        await wallets(lab, 'postgres'),
        '0',
        'a lab with copies is never proved on itself',
      )
      await over(lab, kovo)
    }
  })
}
