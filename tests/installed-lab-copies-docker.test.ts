/**
 * Private copies of an installed lab from end to end, on a real engine: a small shop as `kovo lab boot` would start it, the
 * lab copy gate, and Kovo's server modules in a container of their own that reaches both (`helpers/installed-lab-driver.ts`).
 * Orders at once overspend a wallet of the racy shop, and that is confirmed on copies; its repaired twin never is. The lab
 * itself takes no order. Without a gate, with a copy that answers in other words or one that is refused, the run is the one
 * it is today; when the gate dies in the middle, nothing false comes out and the lab is frozen again.
 *
 * Gate: only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or image fails.
 *
 * @landing-docker-images node:24-bookworm-slim postgres:16-alpine mysql:8.4.2
 */
import assert from 'node:assert/strict'
import { realpathSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { createInterface } from 'node:readline'
import { after, before, describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { LAB_COPY_GATE_ENV } from '../src/server/runtime/lab/lab-fork-adapter-installed.ts'
import { spawnDisposable } from './helpers/disposable.ts'
import { NODE, Rig, docker, inspect, named, skip } from './helpers/lab-copy-gate-rig.ts'
import type { Lab, LabShape } from './helpers/lab-copy-gate-rig.ts'

const POSTGRES = 'postgres:16-alpine'
const MYSQL = 'mysql:8.4.2'
const REPO = join(import.meta.dirname, '..')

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

interface Proved {
  readonly confirmed: boolean
  readonly reason: string | null
  readonly detail: string
  readonly copies: readonly string[]
  readonly refusals: readonly string[]
}
interface Ready {
  readonly scope: string
  readonly kind: string
  readonly refusals: readonly string[]
  readonly standingReason?: string
  readonly s0Epoch?: string
}

interface Server {
  ready(): Promise<Ready>
  prove(): Promise<Proved>
  /** Spends ten in a copy through a page's proxy: what the page shows, and the lab itself. */
  page(): Promise<{ readonly page: string; readonly lab: string }>
  /** Settles with the next copy the run gets. */
  nextCopy(): Promise<string>
  /** The run ends; answers what the server asked of an engine. */
  end(): Promise<readonly string[]>
}

describe('an installed lab with its gate and the server', { skip }, () => {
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
  function server(t: TestContext, lab: Lab, origin: string, gate = 'http://gate:7070'): Server {
    const { uid, gid } = statSync(REPO)
    const modules = realpathSync(join(REPO, 'node_modules'))
    const name = `${rig.tag}-kovo-${origin.length}-${Math.random().toString(16).slice(2, 10)}`
    const { child } = spawnDisposable(
      t,
      'docker',
      [
        ...['run', '--rm', '--interactive', '--name', name, '--pull=never', '--init'],
        ...['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true'],
        ...['--user', `${uid}:${gid}`, '--read-only', '--tmpfs', '/tmp:mode=1777,exec'],
        ...[lab.network, rig.gate, rig.reachNetwork].flatMap(net => ['--network', net]),
        ...['--volume', `${REPO}:/kovo:ro`, '--volume', `${modules}:${modules}:ro`],
        ...['--env', 'HOME=/tmp', '--env', 'KOVO_ALLOW_LOCAL_LAB=1'],
        ...['--env', `${LAB_COPY_GATE_ENV}=${gate}`, '--workdir', '/kovo', NODE],
        ...['node', '/kovo/tests/helpers/installed-lab-driver.ts', origin],
      ],
      { stdio: ['pipe', 'pipe', 'inherit'] },
    )
    const { stdin, stdout } = child
    assert.ok(stdin !== null && stdout !== null)
    type Line = { readonly answer?: unknown; readonly forked?: string }
    const waiting = new Set<(line: Line | null) => boolean>()
    const hear = (line: Line | null): void => {
      for (const wants of waiting) if (wants(line)) waiting.delete(wants)
    }
    createInterface({ input: stdout })
      .on('line', line => {
        if (line.startsWith('{"answer"') || line.startsWith('{"forked"')) hear(JSON.parse(line))
        else t.diagnostic(line)
      })
      .on('close', () => hear(null))
    const next = <T>(of: (line: Line) => T | undefined): Promise<T> =>
      new Promise((resolve, reject) => {
        waiting.add(line => {
          if (line === null) {
            reject(new Error('the server ended by itself'))
            return true
          }
          const found = of(line)
          if (found !== undefined) resolve(found)
          return found !== undefined
        })
      })
    const ask = async <T>(word: string): Promise<T> => {
      const answer = next(line => ('answer' in line ? (line.answer as T) : undefined))
      stdin.write(`${word}\n`)
      return answer
    }
    return {
      ready: () => ask('ready'),
      prove: () => ask('prove'),
      page: () => ask('page'),
      nextCopy: () => next(line => line.forked),
      end: async () => (await ask<{ engine: readonly string[] }>('end')).engine,
    }
  }

  const wallets = async (lab: Lab, db: keyof typeof DATABASES): Promise<string> => {
    const sql = 'SELECT count(*) FROM wallet'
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

  for (const db of ['postgres', 'mysql'] as const)
    test(`${db}: orders at once are confirmed on copies, and never for the repaired twin`, async t => {
      for (const kind of ['racy', 'repaired'] as const) {
        const { lab, origin } = await shop(`${kind}-${db}`, db, [`SHOP=${kind}`])
        const kovo = server(t, lab, origin)
        const ready = await kovo.ready()
        assert.deepEqual(
          [ready.scope, ready.kind, ready.refusals],
          ['installed_lab', 'forkable', []],
        )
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
      const idle = await rig.idle(`${name}-idle`)
      if (name === 'extra')
        rig.amend(lab.name, one => ({ ...one, services: [...one.services, idle] }))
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

  test('a gate that dies in the middle of a proof: nothing false, and the next proof is on a new freeze', async t => {
    for (const kind of ['repaired', 'racy'] as const) {
      const { lab, origin } = await shop(`dies-${kind}`, 'postgres', [`SHOP=${kind}`])
      const kovo = server(t, lab, origin)
      const before = await kovo.ready()
      const copy = kovo.nextCopy()
      const cut = kovo.prove()
      const lost = await copy
      await docker('restart', '--time', '0', rig.gate)
      const out = await cut
      await rig.listening(kind === 'repaired' ? 2 : 3)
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
})
