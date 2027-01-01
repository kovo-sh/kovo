/**
 * A copy with more rows than the lab copy gate has memory for is read whole, on a real engine: the gate stays within its limit
 * and runs on, and the server holds a digest of each row and no more (`helpers/lab-copy-reader.ts`).
 *
 * Gate: only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or image fails.
 *
 * @landing-docker-images node:24-bookworm-slim postgres:16-alpine
 */
import assert from 'node:assert/strict'
import { realpathSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { NODE, Rig, docker, inspect, skip } from './helpers/lab-copy-gate-rig.ts'

const POSTGRES = 'postgres:16-alpine'
const REPO = join(import.meta.dirname, '..')
/** How many rows, and how long each one's text is. */
const SIZES = [
  { rows: 100_000, bytes: 1_000 },
  { rows: 1_000_000, bytes: 100 },
] as const

interface Said {
  readonly what: string
  readonly ms: number
  readonly heapMiB: number
  readonly rssMiB: number
  readonly keptMiB: number
  readonly out: { readonly rows?: number; readonly changed?: readonly { readonly table: string }[] }
}

describe('a copy with more rows than fit', { skip }, () => {
  let rig: Rig
  before(async () => {
    rig = await Rig.open([POSTGRES])
  })
  after(() => rig?.close())

  /** What the server's side says of one copy of the lab at `origin`. */
  async function readBy(t: TestContext, origin: string, lab: string, networks: readonly string[]) {
    const { uid, gid } = statSync(REPO)
    const modules = realpathSync(join(REPO, 'node_modules'))
    const out = await docker(
      ...['run', '--rm', '--name', `${rig.tag}-reader`, '--pull=never', '--init'],
      ...['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true'],
      ...['--user', `${uid}:${gid}`, ...networks.flatMap(net => ['--network', net])],
      ...['--volume', `${REPO}:/kovo:ro`, '--volume', `${modules}:${modules}:ro`],
      ...['--env', 'HOME=/tmp', '--env', 'KOVO_ALLOW_LOCAL_LAB=1', '--workdir', '/kovo', NODE],
      ...['node', '--expose-gc', '/kovo/tests/helpers/lab-copy-reader.ts'],
      ...[origin, lab, 'http://gate:7070', 'large', '77777'],
    )
    const said = out.split('\n').filter(line => line.startsWith('{"what"'))
    for (const line of said) t.diagnostic(line)
    return said.map(line => JSON.parse(line) as Said)
  }

  for (const { rows, bytes } of SIZES)
    test(`${rows} rows of ${bytes} bytes`, async t => {
      const app = `large-${rows}-${rig.tag.slice(-8)}-web`
      const args = ['POSTGRES_USER=app', 'POSTGRES_DB=app', 'POSTGRES_HOST_AUTH_METHOD=trust']
      const lab = await rig.startLab(
        `large-${rows}`,
        {
          db: { image: POSTGRES, args: args.flatMap(one => ['--env', one]) },
          app: ['--env', 'DB=postgres'],
        },
        { lab: `${rig.tag}-large-${rows}`, app },
      )
      // Each text is another one, and none has the key of a row in it.
      const text = `translate(substr(repeat(md5(at::text), ${Math.ceil(bytes / 32)}), 1, ${bytes}), '0123456789', 'ghijklmnop')`
      const fill =
        `CREATE TABLE large (id integer PRIMARY KEY, body text NOT NULL); ` +
        `INSERT INTO large SELECT at, ${text} FROM generate_series(1, ${rows}) AS at`
      await docker('exec', lab.db ?? '', 'psql', '--username=app', '--quiet', '--command', fill)

      const networks = [lab.network, rig.gate, rig.reachNetwork]
      const said = await readBy(t, `http://${app}:3000`, lab.name, networks)
      const peak = await docker('exec', rig.gate, 'cat', '/sys/fs/cgroup/memory.peak')
      t.diagnostic(`the gate: at most ${Math.round(Number(peak) / 2 ** 20)} MiB`)
      assert.equal(await inspect(rig.gate, '{{.State.Status}} {{.RestartCount}}'), 'running 0')

      const of = (what: string): Said =>
        said.find(one => one.what === what) ?? assert.fail(`nothing said of ${what}`)
      assert.ok((of('every row, before').out.rows ?? 0) > rows)
      const { changed } = of('what changed').out
      assert.deepEqual(
        changed?.map(({ table }) => table),
        ['account'],
        'the one row the app changed',
      )
      assert.equal(of('one row by its key').out.rows, 1)
      assert.equal(of('every row that a key names').out.rows, 1)
      assert.ok(of('done'))
      await rig.drop(lab.name, lab.containers, lab.network)
    })
})
