/**
 * The lab copy gate (`src/server/runtime/lab-copy-gate/`) against a real engine, set up as an installation would: the
 * gate is a container of its own with the engine's socket, the server is a container that shares one network with the gate
 * and one with the copies, and a lab is an app, its database and Kovo's own two containers on a closed network.
 *
 * Gate: only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or image fails. Lab containers drop every
 * capability their image can start without, take no new privileges, and sit on an `--internal` bridge (SANDBOX-RULE).
 *
 * @landing-docker-images node:24-bookworm-slim postgres:16-alpine mysql:8.4.2 mariadb:11.4 redis:7-alpine
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { promisify } from 'node:util'
import type { LabCopyAnswer, LabCopyDatabase } from '../src/domain/lab-copies.ts'
import { LabCopyGate } from '../src/server/runtime/lab-copy-gate/gate.ts'

const REQUIRE_DOCKER = process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
const skip = REQUIRE_DOCKER ? false : 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run'
const NODE = 'node:24-bookworm-slim'
const POSTGRES = 'postgres:16-alpine'
const MYSQL = 'mysql:8.4.2'
const MARIADB = 'mariadb:11.4'
const REDIS = 'redis:7-alpine'
const EGRESS_PROGRAM = join(import.meta.dirname, '../packages/cli/assets/lab-egress/gate.mjs')
const SOCKET = process.env.KOVO_DOCKER_SOCK ?? '/var/run/docker.sock'

const execFileAsync = promisify(execFile)
const docker = async (...args: string[]): Promise<string> =>
  (await execFileAsync('docker', args, { maxBuffer: 1 << 28 })).stdout.trim()
/** Both streams of a container's log. */
const logs = async (name: string): Promise<string> => {
  const { stdout, stderr } = await execFileAsync('docker', ['logs', name], { maxBuffer: 1 << 28 })
  return stdout + stderr
}

/**
 * The app of every lab: an account whose balance `POST /spend` lowers by ten, kept in the database `DB` names. It speaks
 * just enough of each server's own protocol to need no package. `GET /reach` tries every way out it is given.
 */
const APP_JS = `
const net = require('node:net'), http = require('node:http'), fs = require('node:fs')
const { DB, FILE, OWN } = process.env
const talk = (port, onData) => new Promise((resolve, reject) => {
  const socket = net.connect(port, 'db')
  let bytes = Buffer.alloc(0)
  const done = (err, value) => { socket.destroy(); err ? reject(err) : resolve(value) }
  socket.on('error', reject).on('close', () => reject(new Error('closed'))).on('data', d => {
    bytes = Buffer.concat([bytes, d])
    bytes = onData(bytes, socket, done)
  })
  if (DB === 'postgres') {
    const text = Buffer.from('user\\0app\\0database\\0app\\0\\0')
    const head = Buffer.alloc(8); head.writeUInt32BE(8 + text.length); head.writeUInt32BE(196608, 4)
    socket.on('connect', () => socket.write(Buffer.concat([head, text])))
  }
})
const postgres = sql => {
  let asked = false, value = null
  return talk(5432, (b, socket, done) => {
    while (b.length >= 5 && b.length >= 1 + b.readUInt32BE(1)) {
      const size = 1 + b.readUInt32BE(1), type = String.fromCharCode(b[0]), body = b.subarray(5, size)
      if (type === 'E') done(new Error(body.toString()))
      if (type === 'D') value = body.subarray(6, 6 + body.readInt32BE(2)).toString()
      if (type === 'Z' && asked) done(null, value)
      if (type === 'Z' && !asked) {
        asked = true
        const q = Buffer.from(sql + '\\0'), h = Buffer.alloc(5)
        h[0] = 81; h.writeUInt32BE(4 + q.length, 1); socket.write(Buffer.concat([h, q]))
      }
      b = b.subarray(size)
    }
    return b
  })
}
const mysql = sql => {
  let step = 'hello', value = null
  const send = (socket, seq, body) => {
    const h = Buffer.alloc(4); h.writeUIntLE(body.length, 0, 3); h[3] = seq
    socket.write(Buffer.concat([h, body]))
  }
  return talk(3306, (b, socket, done) => {
    while (b.length >= 4 && b.length >= 4 + b.readUIntLE(0, 3)) {
      const size = 4 + b.readUIntLE(0, 3), body = b.subarray(4, size)
      if (body[0] === 255) done(new Error(body.toString('latin1')))
      else if (step === 'hello') {
        const head = Buffer.alloc(32); head.writeUInt32LE(0x8 | 0x200 | 0x8000 | 0x80000, 0); head[8] = 45
        send(socket, 1, Buffer.concat([head, Buffer.from('root\\0\\0app\\0')])); step = 'login'
      } else if (step === 'login') {
        if (body[0] === 254) send(socket, b[3] + 1, Buffer.alloc(0))
        else if (body[0] === 0) { send(socket, 0, Buffer.from('\\x03' + sql)); step = 'answer' }
      } else if (step === 'answer') { if (body[0] === 0) done(null, null); else step = 'column' }
      else if (step === 'column') step = 'columnsEnd'
      else if (step === 'columnsEnd') step = 'row'
      else if (step === 'row') { value = body.subarray(1).toString(); done(null, value) }
      b = b.subarray(size)
    }
    return b
  })
}
let sqlite = null
if (DB === 'sqlite') {
  const { DatabaseSync } = require('node:sqlite')
  // The second one lies in the container's own files, not in a volume.
  const own = new DatabaseSync(OWN)
  own.exec("CREATE TABLE IF NOT EXISTS note (id INTEGER PRIMARY KEY, body TEXT); INSERT INTO note (body) VALUES ('own')")
  const db = new DatabaseSync(FILE)
  // Committed rows stay in the write-ahead log: the main file alone holds none of them.
  db.exec('PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0')
  sqlite = async sql => sql.startsWith('SELECT') ? String(Object.values(db.prepare(sql).get())[0]) : db.exec(sql)
}
const run = { postgres, mysql, sqlite }[DB]
const reach = (host, port) => new Promise(resolve => {
  const socket = net.connect({ host, port }, () => { socket.destroy(); resolve(true) })
  socket.on('error', () => resolve(false)).setTimeout(3000, () => { socket.destroy(); resolve(false) })
})
http.createServer(async (req, res) => {
  try {
    const { pathname, searchParams } = new URL(req.url, 'http://app')
    if (pathname === '/reach') {
      const tries = searchParams.getAll('at').map(async at => [at, await reach(...at.split('|'))])
      return res.end(JSON.stringify(Object.fromEntries(await Promise.all(tries))))
    }
    if (req.method === 'POST') await run('UPDATE account SET balance = balance - 10 WHERE id = 1')
    res.end(JSON.stringify({ uid: process.getuid(), balance: await run('SELECT balance FROM account WHERE id = 1') }))
  } catch (err) { res.writeHead(500).end(String(err)) }
}).listen(3000, async () => {
  for (;;) try {
    await run('CREATE TABLE IF NOT EXISTS account (id INTEGER PRIMARY KEY, owner VARCHAR(50), balance INTEGER)')
    await run('DELETE FROM account')
    await run("INSERT INTO account VALUES (1, 'ann', 100)")
    await run("INSERT INTO account VALUES (2, 'bob', NULL)")
    break
  } catch { await new Promise(r => setTimeout(r, 200)) }
  console.log('seeded')
})
`

/** What each test started: containers first, since they hold the rest. */
const containers: string[] = []
const cleanups: (() => Promise<unknown>)[] = []
const tag = `gatetest-${randomBytes(4).toString('hex')}`
let root = ''
let recordFile = ''
const labs: {
  lab: string
  app: { container: string; port: number }
  services: string[]
  kovo: string[]
}[] = []
const writeRecord = (): void => writeFileSync(recordFile, JSON.stringify({ version: 1, labs }))

const HARD = ['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true', '--pull=never']

async function network(name: string): Promise<string> {
  const closed = ['--internal', '--opt', 'com.docker.network.bridge.inhibit_ipv4=true']
  await docker('network', 'create', ...closed, name)
  cleanups.push(() => docker('network', 'rm', name))
  return name
}

async function container(name: string, args: string[]): Promise<string> {
  containers.push(name)
  return docker('run', '--detach', '--name', name, '--pull=never', ...args)
}

interface Lab {
  readonly name: string
  readonly app: string
  readonly db: string | null
  readonly network: string
}

interface LabShape {
  readonly db: { readonly image: string; readonly args: readonly string[] } | null
  readonly app: readonly string[]
  readonly more?: readonly string[]
}

/** Starts a lab, waits until its app has written its rows, and records it. */
async function startLab(name: string, { db, app, more = [] }: LabShape): Promise<Lab> {
  const lab = `${tag}-${name}`
  const net = await network(lab)
  let dbId: string | null = null
  if (db !== null)
    dbId = await container(`${lab}-db`, [
      ...['--network', net, '--network-alias', 'db', '--label', 'com.docker.compose.project=x'],
      ...['--security-opt', 'no-new-privileges:true', ...db.args, db.image],
    ])
  const appId = await container(`${lab}-app`, [
    ...['--network', net, '--network-alias', 'app', ...HARD, '--memory', '512m', ...app],
    ...[NODE, 'node', '-e', APP_JS],
  ])
  const idle = ['--network', net, ...HARD, NODE, 'node', '-e', 'setInterval(() => {}, 1e9)']
  const kovo = [
    await container(`${lab}-egress`, ['--network-alias', 'kovo-egress', ...idle]),
    await container(`${lab}-ext`, ['--network-alias', 'kovo-ext', ...idle]),
  ]
  while (!(await logs(appId)).includes('seeded')) await delay(100)
  labs.push({
    lab,
    app: { container: appId, port: 3000 },
    services: [...(dbId === null ? [] : [dbId]), ...more],
    kovo,
  })
  writeRecord()
  return { name: lab, app: appId, db: dbId, network: net }
}

const server = `${tag}-server`
const gateName = `${tag}-gate`
const reachNetwork = `${tag}-reach`

/** What the server's container gets for one request to the gate; it hangs up when `hangUp` appears in its files. */
async function ask(request: unknown, hangUp = ''): Promise<LabCopyAnswer> {
  const js = `const gone = new AbortController()
    const [body, file] = process.argv.slice(1)
    const watch = file ? setInterval(() => require('node:fs').existsSync(file) && gone.abort(), 5) : 0
    fetch('http://gate:7070/', { method: 'POST', body, signal: gone.signal })
      .then(r => r.text()).then(t => process.stdout.write(t)).finally(() => clearInterval(watch))`
  const out = await docker('exec', server, 'node', '-e', js, JSON.stringify(request), hangUp)
  return JSON.parse(out) as LabCopyAnswer
}

/** An app's answer to the server, over the network the server shares with it. */
async function call(url: string, method = 'GET'): Promise<Record<string, unknown>> {
  const js = `fetch(process.argv[1], { method: process.argv[2] }).then(r => r.text()).then(t => process.stdout.write(t))`
  const out = await docker('exec', server, 'node', '-e', js, url, method)
  return JSON.parse(out) as Record<string, unknown>
}

/** The same, from inside the live app's container. */
async function live(lab: Lab, path = '/', method = 'GET'): Promise<Record<string, unknown>> {
  const js = `fetch('http://127.0.0.1:3000' + process.argv[1], { method: process.argv[2] }).then(r => r.text()).then(t => process.stdout.write(t))`
  const out = await docker('exec', lab.app, 'node', '-e', js, path, method)
  return JSON.parse(out) as Record<string, unknown>
}

function expectKind<K extends LabCopyAnswer['kind']>(
  answer: LabCopyAnswer,
  kind: K,
): Extract<LabCopyAnswer, { kind: K }> {
  assert.equal(answer.kind, kind, JSON.stringify(answer))
  return answer as Extract<LabCopyAnswer, { kind: K }>
}

/** Everything of the engine whose name holds `part`. */
async function named(part: string): Promise<string[]> {
  const filter = ['--filter', `name=${part}`]
  const lists = await Promise.all([
    docker('ps', '--all', '--format', '{{.Names}}', ...filter),
    docker('volume', 'ls', '--format', '{{.Name}}', ...filter),
    docker('network', 'ls', '--format', '{{.Name}}', ...filter),
    docker('image', 'ls', '--format', '{{.Repository}}', '--filter', `reference=*${part}*`),
  ])
  return lists.flatMap(list => list.split('\n')).filter(name => name !== '')
}

const journal = (): { paused: string[]; made: unknown[] } =>
  JSON.parse(readFileSync(join(root, 'state', 'journal.json'), 'utf8')) as {
    paused: string[]
    made: unknown[]
  }

const inspect = (id: string, format: string): Promise<string> =>
  docker('inspect', '--format', format, id)

async function memoryMiB(names: readonly string[]): Promise<number> {
  const out = await docker('stats', '--no-stream', '--format', '{{.MemUsage}}', ...names)
  const units: Readonly<Record<string, number>> = { KiB: 1 / 1024, MiB: 1, GiB: 1024 }
  return out.split('\n').reduce((sum, line) => {
    const used = line.split(' / ')[0] ?? ''
    return sum + Number.parseFloat(used) * (units[used.slice(-3)] ?? 0)
  }, 0)
}

const accountsIn = (databases: readonly LabCopyDatabase[], name: string): unknown => {
  const table = databases.find(db => db.name === name)?.tables.find(t => t.name === 'account')
  // A server lists columns in any order it likes.
  const at = ['id', 'owner', 'balance'].map(column => table?.columns.indexOf(column) ?? -1)
  return (table?.rows ?? []).map(row => at.map(i => row[i])).sort()
}

/**
 * Freeze, two copies, spend in one of them, read both, look for a way out, remove. `also` looks at the first copy: its
 * containers' names start with `own`, and `rows` is what the gate read of it.
 */
async function wholeRound(
  t: TestContext,
  lab: Lab,
  uid: number,
  database: string,
  also: (own: string, rows: readonly LabCopyDatabase[]) => Promise<void> = async () => {},
): Promise<void> {
  const containers = [lab.app, ...(lab.db === null ? [] : [lab.db])]
  const state = (): Promise<string[]> =>
    Promise.all(containers.map(id => inspect(id, '{{json .State.StartedAt}} {{.State.Status}}')))
  const before = await state()
  assert.deepEqual(await live(lab), { uid, balance: '100' })

  let from = performance.now()
  const frozen = expectKind(await ask({ kind: 'freeze', lab: lab.name }), 'frozen')
  const freezeMs = performance.now() - from
  assert.deepEqual(await state(), before, 'the lab runs on, and nothing restarted it')
  // The lab moves on after the freeze; no copy may see it.
  assert.deepEqual(await live(lab, '/', 'POST'), { uid, balance: '90' })

  from = performance.now()
  const one = expectKind(await ask({ kind: 'copy', frozen: frozen.frozen }), 'copied')
  const copyMs = performance.now() - from
  const two = expectKind(await ask({ kind: 'copy', frozen: frozen.frozen }), 'copied')
  const at = ({ reach }: typeof one): string => `http://${reach.host}:${reach.port}/`
  assert.deepEqual(await call(at(one)), { uid, balance: '100' })
  assert.deepEqual(await call(at(one), 'POST'), { uid, balance: '90' })
  assert.deepEqual(await call(at(one), 'POST'), { uid, balance: '80' })

  from = performance.now()
  const rows = expectKind(await ask({ kind: 'read', copy: one.copy }), 'rows').databases
  const readMs = performance.now() - from
  const ann = (balance: string) => [
    ['1', 'ann', balance],
    ['2', 'bob', null],
  ]
  assert.deepEqual(accountsIn(rows, database), ann('80'))
  const others = expectKind(await ask({ kind: 'read', copy: two.copy }), 'rows').databases
  assert.deepEqual(accountsIn(others, database), ann('100'), 'one copy never sees the other')
  assert.deepEqual(await live(lab), { uid, balance: '90' }, 'the lab never sees a copy')

  const own = `kovo-copy-${one.copy}`
  await also(own, rows)

  // No way out: not the internet, the computer, the live lab, the server, the gate or the other copy.
  const address = (id: string, net: string): Promise<string> =>
    inspect(id, `{{(index .NetworkSettings.Networks "${net}").IPAddress}}`)
  const egress = await address(`${own}-egress`, `${own}-net`)
  const outside = [
    ...['1.1.1.1|443', 'example.com|80', 'host.docker.internal|22', `${server}|9999`, 'gate|7070'],
    ...[
      `${await address(lab.app, lab.network)}|3000`,
      `${await address(server, reachNetwork)}|9999`,
    ],
    ...[
      `kovo-copy-${two.copy}-egress|20000`,
      `${await address(`kovo-copy-${two.copy}-egress`, reachNetwork)}|20000`,
    ],
    `${await inspectNetwork('bridge')}|22`,
  ]
  const inside = ['app|3000', `${egress}|20000`]
  if (lab.db !== null) inside.push(`db|${await dbPort(lab.db)}`)
  const query = [...outside, ...inside].map(to => `at=${encodeURIComponent(to)}`).join('&')
  const reached = await call(`${at(one)}reach?${query}`)
  assert.deepEqual(
    outside.filter(to => reached[to] !== false),
    [],
  )
  assert.deepEqual(
    inside.filter(to => reached[to] !== true),
    [],
  )
  for (const part of ['app', 'egress'])
    assert.equal(await inspect(`${own}-${part}`, '{{len .HostConfig.PortBindings}}'), '0')
  const rights =
    '{{.Config.User}}|{{.HostConfig.Memory}}|{{json .HostConfig.SecurityOpt}}|{{.HostConfig.Privileged}}'
  assert.equal(await inspect(`${own}-app`, rights), await inspect(lab.app, rights))

  const parts = ['app', 'egress', ...(lab.db === null ? [] : ['database'])]
  const [copyMiB, labMiB] = await Promise.all([
    memoryMiB(parts.map(part => `${own}-${part}`)),
    memoryMiB(containers),
  ])
  t.diagnostic(
    `${lab.name}: paused ${frozen.pausedMs} ms, freeze ${Math.round(freezeMs)} ms, ` +
      `${(frozen.copiedBytes / 2 ** 20).toFixed(1)} MiB, copy ready in ${Math.round(copyMs)} ms, ` +
      `read ${Math.round(readMs)} ms, a copy uses ${Math.round(copyMiB)} MiB, ` +
      `the lab ${Math.round(labMiB)} MiB`,
  )

  expectKind(await ask({ kind: 'remove', what: { kind: 'copy', copy: one.copy } }), 'removed')
  assert.deepEqual(await named(one.copy), [])
  assert.deepEqual(await call(at(two)), { uid, balance: '100' }, 'the other copy is still there')
  expectKind(await ask({ kind: 'read', copy: one.copy }), 'unknown_copy')
  expectKind(
    await ask({ kind: 'remove', what: { kind: 'frozen', frozen: frozen.frozen } }),
    'removed',
  )
  assert.deepEqual([...(await named(two.copy)), ...(await named(frozen.frozen))], [])
  assert.deepEqual(journal(), { paused: [], made: [] })
  assert.deepEqual(await state(), before)
}

const dbPort = async (db: string): Promise<number> =>
  (await inspect(db, '{{.Config.Image}}')).startsWith('postgres') ? 5432 : 3306

const inspectNetwork = (name: string): Promise<string> =>
  docker('network', 'inspect', '--format', '{{(index .IPAM.Config 0).Gateway}}', name)

const postgresLab = (args: readonly string[] = []): LabShape => ({
  db: {
    image: POSTGRES,
    args: [
      ...[
        '--env',
        'POSTGRES_USER=app',
        '--env',
        'POSTGRES_PASSWORD=lab',
        '--env',
        'POSTGRES_DB=app',
      ],
      ...['--env', 'POSTGRES_HOST_AUTH_METHOD=trust', ...args],
    ],
  },
  app: ['--user', '1000:1000', '--env', 'DB=postgres'],
})
const mysqlLab = (image: string): LabShape => ({
  db: {
    image,
    args: [
      ...['--env', 'MYSQL_ALLOW_EMPTY_PASSWORD=yes', '--env', 'MYSQL_DATABASE=app'],
      ...['--env', 'MYSQL_USER=app', '--env', 'MYSQL_PASSWORD=lab', '--env', 'MYSQL_ROOT_HOST=%'],
    ],
  },
  app: ['--user', '1000:1000', '--env', 'DB=mysql'],
})

describe('the lab copy gate on a real engine', { skip }, () => {
  before(async () => {
    const cache = join(homedir(), '.cache', 'kovo', 'tmp')
    mkdirSync(cache, { recursive: true })
    root = mkdtempSync(join(cache, 'copy-gate-'))
    mkdirSync(join(root, 'record'))
    recordFile = join(root, 'record', 'labs.json')
    writeRecord()
    for (const image of [NODE, POSTGRES, MYSQL, MARIADB, REDIS])
      await docker('image', 'inspect', '--format', 'ok', image)
    const gateNetwork = await network(`${tag}-gate`)
    await network(reachNetwork)
    mkdirSync(join(root, 'state'))
    const { uid, gid } = statSync(root)
    const settings = {
      ...{ host: '0.0.0.0', port: '7070', socketPath: '/engine.sock', reachNetwork },
      ...{ recordFile: '/record/labs.json', stateDir: '/state', helperImage: NODE },
      egressFile: '/egress.mjs',
    }
    writeFileSync(join(root, 'settings.json'), JSON.stringify(settings))
    const src = join(import.meta.dirname, '../src')
    await container(gateName, [
      ...['--network', gateNetwork, '--network-alias', 'gate', ...HARD, '--read-only', '--init'],
      ...['--volume', `${SOCKET}:/engine.sock`, '--volume', `${join(root, 'state')}:/state`],
      // Unprivileged: the gate needs the engine's socket and nothing else of the computer.
      ...['--user', `${uid}:${gid}`, '--group-add', String(statSync(SOCKET).gid)],
      ...['--volume', `${join(root, 'record')}:/record:ro`, '--volume', `${src}:/kovo/src:ro`],
      ...['--volume', `${EGRESS_PROGRAM}:/egress.mjs:ro`],
      ...['--volume', `${join(root, 'settings.json')}:/settings.json:ro`],
      ...['--restart', 'unless-stopped', NODE],
      ...['node', '/kovo/src/server/runtime/lab-copy-gate/main.ts', '/settings.json'],
    ])
    const idle = `require('node:net').createServer().listen(9999)`
    await container(server, [
      '--network',
      gateNetwork,
      '--network',
      reachNetwork,
      ...HARD,
      NODE,
      'node',
      '-e',
      idle,
    ])
    while (!(await logs(gateName)).includes('listening')) {
      const now = await inspect(gateName, '{{.State.Status}} {{.RestartCount}}')
      assert.equal(now, 'running 0', await logs(gateName))
      await delay(100)
    }
  })

  after(async () => {
    // The gate goes last but for what the others hold, so a failed test still shows its log here.
    const failures: unknown[] = []
    for (const { lab } of labs)
      await ask({ kind: 'remove', what: { kind: 'lab', lab } }).catch((err: unknown) =>
        failures.push(err),
      )
    const failed = (err: unknown): unknown => failures.push(err)
    await docker('rm', '-fv', ...containers).catch(failed)
    await Promise.all(cleanups.map(clean => clean().catch(failed)))
    rmSync(root, { recursive: true, force: true })
    assert.deepEqual(failures, [])
  })

  test('an app with Postgres: copied, changed, read and removed', async t => {
    await wholeRound(t, await startLab('pg', postgresLab()), 1000, 'app')
  })

  test('an app with MySQL: copied, changed, read and removed', async t => {
    await wholeRound(t, await startLab('mysql', mysqlLab(MYSQL)), 1000, 'app')
  })

  test('an app with MariaDB: copied, changed, read and removed', async t => {
    await wholeRound(t, await startLab('maria', mysqlLab(MARIADB)), 1000, 'app')
  })

  test('an app that runs as root with SQLite: copied, changed, read and removed', async t => {
    const seed = join(root, 'seed.txt')
    writeFileSync(seed, 'from the repo')
    chmodSync(seed, 0o644)
    const lab = await startLab('sqlite', {
      db: null,
      app: [
        ...['--volume', `${tag}-sqlite:/data`, '--volume', `${seed}:/etc/seed.txt:ro`],
        ...['--env', 'DB=sqlite', '--env', 'FILE=/data/app.db', '--env', 'OWN=/root/own.db'],
      ],
    })
    cleanups.push(() => docker('volume', 'rm', `${tag}-sqlite`))
    await wholeRound(t, lab, 0, '/data/app.db', async (copied, rows) => {
      assert.deepEqual(rows.map(db => db.name).sort(), ['/data/app.db', '/root/own.db'])
      const notes = rows.find(db => db.name === '/root/own.db')?.tables[0]?.rows
      const both = [
        ['1', 'own'],
        ['2', 'own'],
      ]
      assert.deepEqual(notes, both, 'it started on the files the first start left')
      assert.equal(await docker('exec', `${copied}-app`, 'cat', '/etc/seed.txt'), 'from the repo')
    })
  })

  /** A container that does nothing, for refusals that need no app. */
  const idle = (name: string, args: readonly string[] = []): Promise<string> =>
    container(`${tag}-${name}`, [
      ...['--network', `${tag}-gate`, ...HARD, ...args],
      ...[NODE, 'node', '-e', 'setInterval(() => {}, 1e9)'],
    ])
  const record = (lab: string, app: string, services: string[] = []): string => {
    labs.push({ lab: `${tag}-${lab}`, app: { container: app, port: 3000 }, services, kovo: [] })
    writeRecord()
    return `${tag}-${lab}`
  }
  const freezeOf = (lab: string): Promise<LabCopyAnswer> => ask({ kind: 'freeze', lab })

  test('refusals of a lab with Postgres leave it running and leave nothing behind', async () => {
    const lab = await startLab('refused', postgresLab())
    const db = lab.db ?? ''
    const redis = await container(`${tag}-redis`, ['--network', lab.network, REDIS])
    const kind = async (answer: Promise<LabCopyAnswer>): Promise<string> => (await answer).kind
    assert.equal(await kind(freezeOf(record('redis', lab.app, [db, redis]))), 'other_service')
    assert.equal(await kind(freezeOf(record('only-redis', lab.app, [redis]))), 'other_service')

    const extra = { kind: 'freeze', lab: lab.name, image: 'evil' }
    assert.equal(await kind(ask(extra)), 'malformed_request')
    assert.equal(await kind(freezeOf(`${tag}-nobody`)), 'lab_not_recorded')

    // A gate of the same code on a machine with one byte left.
    mkdirSync(join(root, 'small'))
    const small = new LabCopyGate({
      ...{ socketPath: SOCKET, recordFile, stateDir: join(root, 'small'), helperImage: NODE },
      ...{ reachNetwork, egressProgram: readFileSync(EGRESS_PROGRAM, 'utf8') },
      ...{ freeMemory: () => 1, log: () => {} },
    })
    const never = new AbortController().signal
    const smallAsk = (request: unknown) => small.answer(JSON.stringify(request), never)
    const { frozen } = expectKind(await smallAsk({ kind: 'freeze', lab: lab.name }), 'frozen')
    assert.equal(await kind(smallAsk({ kind: 'copy', frozen })), 'too_little_memory')
    expectKind(await smallAsk({ kind: 'remove', what: { kind: 'frozen', frozen } }), 'removed')
    assert.deepEqual(await named(frozen), [])

    // Postgres empties such a table when it starts after a crash: the copy would start healthy and hold less.
    const sql = "CREATE UNLOGGED TABLE cache AS SELECT 'kept only while it runs' AS body"
    await docker('exec', db, 'psql', '--username=app', '--command', sql)
    const lost = expectKind(await freezeOf(lab.name), 'frozen')
    assert.equal(await kind(ask({ kind: 'copy', frozen: lost.frozen })), 'copy_differs')
    expectKind(await ask({ kind: 'remove', what: { kind: 'lab', lab: lab.name } }), 'removed')
    assert.deepEqual(journal(), { paused: [], made: [] })
    assert.deepEqual(await live(lab), { uid: 1000, balance: '100' })
  })

  test('refusals of what a lab says or mounts', async () => {
    const kindOf = async (name: string, args: string[], services: string[] = []) =>
      (await freezeOf(record(name, await idle(name, args), services))).kind
    const inMemory = await container(`${tag}-memdb`, [
      ...['--network', `${tag}-gate`, '--tmpfs', '/var/lib/postgresql/data'],
      ...['--env', 'POSTGRES_PASSWORD=lab', POSTGRES],
    ])
    while (!(await logs(inMemory)).includes('init process complete')) await delay(100)
    assert.equal(await kindOf('mem', [], [inMemory]), 'data_in_memory')
    assert.equal(await kindOf('nothing', []), 'no_database_on_disk')
    const alias = '$(touch /tmp/owned);--privileged'
    assert.equal(await kindOf('hostile', ['--network-alias', alias]), 'unsafe_name')
    assert.equal(await kindOf('bind', ['--volume', `${root}/record:/data`]), 'data_on_host_path')
    assert.equal(await kindOf('cap', ['--cap-add', 'NET_ADMIN']), 'setting_not_copied')
    const plain = record('stopped', await idle('stopped'))
    await docker('kill', `${tag}-stopped`)
    assert.equal((await freezeOf(plain)).kind, 'lab_not_running')

    // A container named by anything but its full id spoils the whole record, whatever else is in it.
    const hostile = record('injected', '../../images/x?force=1')
    assert.equal((await freezeOf(hostile)).kind, 'record_unreadable')
    labs.pop()
    writeRecord()
    assert.deepEqual(journal(), { paused: [], made: [] })
  })

  test('a lost caller and a killed gate both let the lab go on', async t => {
    const volume = `${tag}-big`
    cleanups.push(() => docker('volume', 'rm', '--force', volume))
    const app = await idle('big', ['--volume', `${volume}:/data`])
    const fill = "require('node:fs').writeFileSync('/data/big', Buffer.alloc(1.5 * 2 ** 30))"
    await docker('exec', app, 'node', '-e', fill)
    const lab = record('big', app)
    const status = (): Promise<string> => inspect(app, '{{.State.Status}}')
    const becomes = async (wanted: string): Promise<number> => {
      const from = performance.now()
      while ((await status()) !== wanted) await delay(10)
      return Math.round(performance.now() - from)
    }

    const cutOff = ask({ kind: 'freeze', lab }, '/tmp/hang-up').then(
      () => 'answered',
      () => 'hung up',
    )
    await becomes('paused')
    await docker('exec', server, 'touch', '/tmp/hang-up')
    assert.equal(await cutOff, 'hung up')
    t.diagnostic(`runs again ${await becomes('running')} ms after the caller was gone`)
    while (journal().made.length > 0) await delay(50)

    const lost = freezeOf(lab).catch(() => null)
    await becomes('paused')
    await docker('kill', '--signal', 'KILL', gateName)
    await lost
    assert.equal(await status(), 'paused', 'nobody lets it go on while the gate is dead')
    const left = journal()
    assert.ok(left.made.length > 0 && left.paused.includes(app))
    await docker('start', gateName)
    t.diagnostic(`runs again ${await becomes('running')} ms after the gate started again`)
    while (journal().made.length > 0) await delay(50)
    const [{ owner }] = left.made as [{ owner: string }]
    assert.deepEqual(await named(owner), [])
    assert.deepEqual(journal(), { paused: [], made: [] })
  })
})
