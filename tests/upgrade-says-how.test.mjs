/**
 * `kovo upgrade` moves the server to the version of the CLI that runs it. When the server has that version already, it does not
 * say "upgraded": it says which version runs, and names the one command that gets a newer Kovo for the way this one was installed.
 *
 * And an update can be taken back: every start of a new server looks at the database first, a failed one names what gets the user
 * back, and `kovo upgrade --back` does it. The look and the way back are the server's own, on a real database in a temp dir.
 *
 * Each case runs a copy of the CLI, stamped with a version, from the folder where that way of installing puts it. Docker is a
 * fake, homes are temp dirs, and a request to anything but the local server fails the test.
 */
import assert from 'node:assert/strict'
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { inspect } from 'node:util'
import {
  changeStoreForm,
  goBack,
  lookAtStore,
} from '../src/server/storage/store-before-migration.ts'
import {
  openSqliteDatabase,
  SchemaDowngradeError,
  STORE_SCHEMA_VERSION,
} from '../src/server/storage/store-session.ts'
import { Store } from '../src/server/store.ts'

const CLI = join(import.meta.dirname, '..', 'packages', 'cli')
const RAW = 'https://raw.githubusercontent.com/kovo-sh/kovo'
const [RELEASE, RC] = ['0.0.7', '0.0.7-rc.1']
const URL_HERE = 'http://127.0.0.1:8000'
const PLACED = '.kovo/cli'
const GLOBAL = 'lib/node_modules/@kovo-sh/cli'
const NPX = '_npx/0a1b/node_modules/@kovo-sh/cli'

/**
 * A computer with Kovo `version` in `folder`; `installRef`: from an installer older than the server pin, at that git ref. `onto`: another
 * version on that same computer, for the same Kovo home and Docker. `forms`: of the database, where a version has not the one of now.
 */
async function computer(
  t,
  { folder, version, platform = 'linux', installRef = null, onto = null, forms = {} },
) {
  const homedir = onto?.homedir ?? mkdtempSync(join(tmpdir(), 'kovo-upgrade-says-'))
  if (onto === null) t.after(() => rmSync(homedir, { recursive: true, force: true }))
  const form = () => forms[version] ?? STORE_SCHEMA_VERSION
  const cli = join(homedir, folder)
  cpSync(CLI, cli, { recursive: true })
  const manifest = join(cli, 'package.json')
  const stamped = { ...JSON.parse(readFileSync(manifest, 'utf8')), version }
  writeFileSync(manifest, JSON.stringify(stamped))
  if (installRef !== null) writeFileSync(join(cli, 'install.json'), `{"ref":"${installRef}"}`)
  const load = name => import(pathToFileURL(join(cli, 'src', name)).href)
  const { cmdUpgrade } = await load('stack-upgrade.mjs')
  const { materializeStack, startStack, writeState } = await load('stack.mjs')
  const { unfinishedStart } = await load('stack-back.mjs')
  const { createContext, readState, CliError } = await load('util.mjs')
  const home = join(homedir, 'stack')
  materializeStack(home)

  const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
  // `data`: the folder with the database, which the new server changes when it starts, unless `changes` is false.
  const docker = onto?.docker ?? {
    upFails: false,
    serverUp: false,
    starts: 0,
    stops: 0,
    sick: false,
    data: null,
    changes: true,
    room: Infinity,
    onStart: () => {},
    /** What a start of the server writes to its log; null: nothing, and it does not end by itself. */
    says: null,
    /** How many seconds after `up` it says that. */
    after: 0,
    /** The container's starts, each with its log, as Docker keeps them. */
    log: [],
    asked: [],
    /** Does the server's container run? One that is off changes nothing any more. */
    on: false,
    stopFails: false,
    /** Docker does not say how the server's container is, or runs no program on the database. */
    silent: false,
    lookFails: false,
    /** Docker's own port is open while the container runs, and hangs up when nobody listens in it. */
    hangsUp: false,
    /** How often Docker started the server again by itself since the last `up`. */
    restarts: 0,
    /** For each look at the database: did the server's container run then? */
    looks: [],
    /** What the server does when the command stops it, before it ends. */
    onStop: () => {},
  }
  const stop = () => {
    if (docker.stopFails)
      return { code: 1, stdout: '', stderr: 'tried to kill it, but got no exit' }
    docker.onStop()
    docker.on = false
    return ok()
  }
  /** What the server's own program answers, in a container of the new image. */
  const onDatabase = action => {
    if (action === 'back') return goBack(docker.data)
    docker.looks.push(docker.on)
    return lookAtStore(docker.data, form(), () => docker.room, serveState)
  }
  /** Where the server has its start link once it listens. */
  const serveState = join(homedir, 'serve-state')
  const changeDatabase = () => {
    if (form() === STORE_SCHEMA_VERSION) return new Store(docker.data).close()
    const path = join(docker.data, 'kovo.sqlite')
    const client = openSqliteDatabase(path)
    changeStoreForm(client, path, [{ version: form(), name: 'x', up() {} }])
    client.close()
  }
  let waited = 0
  const isAtWork = () => docker.on && docker.after === Infinity
  const runner = async (_command, args) => {
    const last = docker.log.at(-1)
    if (args.includes('{{json .State}}')) {
      if (last === undefined || docker.silent)
        return { code: 1, stdout: '', stderr: 'No such container' }
      const ended = last.says !== null && waited >= last.endsAt
      return ok(
        JSON.stringify({ Running: docker.on, Restarting: docker.on && ended, StartedAt: last.at }),
      )
    }
    if (args.includes('{{json .RestartCount}}')) return ok(`${docker.restarts}\n`)
    if (args[0] === 'logs') {
      const since = args[args.indexOf('--since') + 1]
      const [out, err] = ['stdout', 'stderr'].map(stream =>
        docker.log.flatMap(({ at, says }) => (at >= since ? [says?.[stream] ?? ''] : [])).join(''),
      )
      docker.asked.push(since)
      return { code: 0, stdout: out, stderr: err }
    }
    if (args[0] === 'stop') {
      docker.stopped = args.slice(1)
      return stop()
    }
    if (args[0] === 'version')
      return ok(JSON.stringify({ Server: { Version: '29.0.0', ApiVersion: '1.52' } }))
    if (args[0] === 'compose' && args.includes('version')) return ok('v2.40.0\n')
    if (args[0] === 'ps') return ok(docker.serverUp || isAtWork() ? 'kovoid\n' : '')
    if (args.includes('ps')) return ok('kovoid\n')
    if (args[0] === 'inspect') {
      // An image says the version of its tag, and the container the one of the image the stack files name.
      const tag = /:(v[^:]+)$/.exec(args.at(-1))?.[1] ?? readState(home).tag
      return ok(JSON.stringify({ 'org.opencontainers.image.version': tag }))
    }
    if (args.includes('run') && docker.lookFails) return { code: 1, stdout: '', stderr: 'no space' }
    if (args.includes('run') && docker.data !== null)
      return ok(`${JSON.stringify(onDatabase(args.at(-1)))}\n`)
    if (args.includes('stop')) {
      docker.stops += 1
      return stop()
    }
    if (args.includes('up')) {
      if (docker.upFails) return { code: 1, stdout: '', stderr: 'no space' }
      // Compose leaves a container alone that runs already.
      if (isAtWork()) return ok()
      docker.on = true
      docker.restarts = 0
      docker.onStart()
      if (docker.data !== null && docker.changes) changeDatabase()
      docker.serverUp = !docker.sick
      if (docker.serverUp) {
        mkdirSync(serveState, { recursive: true })
        writeFileSync(join(serveState, `link-${docker.starts}`), '')
      }
      docker.starts += 1
      const at = `2026-12-31T00:00:${String(docker.log.length).padStart(2, '0')}.5Z`
      docker.log.push({ at, says: docker.says, endsAt: waited + docker.after * 1000 })
    }
    return ok()
  }
  /** `flags.dir` undefined: the Kovo home comes from KOVO_HOME, as the usual one. */
  const upgrade = async (flags = {}, overrides = {}) => {
    let stdout = ''
    let stderr = ''
    waited = 0
    docker.serverUp = overrides.serverUp ?? false
    const ctx = createContext({
      ...{ homedir, platform, env: { KOVO_HOME: home }, runner },
      now: () => Date.now() + waited,
      sleep: async ms => {
        waited += ms
        await overrides.onWait?.(waited)
      },
      request: async url => {
        assert.ok(String(url).startsWith(URL_HERE), `asked ${url}`)
        const code = docker.on && docker.hangsUp ? 'ECONNRESET' : 'ECONNREFUSED'
        if (!docker.serverUp) throw Object.assign(new Error(code), { code })
        return { status: 200, headers: {}, text: 'ok' }
      },
      readTextFile: path => {
        throw Object.assign(new Error(`ENOENT: ${path}`), { code: 'ENOENT' })
      },
      stdout: text => (stdout += text),
      stderr: text => (stderr += text),
    })
    if (overrides.onDatabaseWork) ctx.onDatabaseWork = overrides.onDatabaseWork
    const argv = prefix => args => [...prefix, ...args]
    ctx.stackRuntime = {
      ...{ kind: 'ready', engine: 'docker', dockerHost: null },
      ...{ dockerArgv: argv(['docker']), composeArgv: argv(['docker', 'compose']) },
    }
    if (overrides.status) return unfinishedStart(ctx, home, 'kovo setup --json')
    if (overrides.up) {
      const error = await startStack(ctx, { dir: home, json: true }).then(
        () => null,
        e => e,
      )
      assert.ok(error === null || error instanceof CliError, error?.stack)
      return { error, stdout, waited }
    }
    const code = await cmdUpgrade(ctx, { dir: home, ...flags }, overrides)
    return { code, stdout, stderr, waited }
  }
  /** The server as an earlier start with Kovo `from` left it. */
  const ran = from =>
    writeState(home, {
      tag: `v${from}`,
      kovoImage: `ghcr.io/kovo-sh/kovo:v${from}`,
      workerImage: `ghcr.io/kovo-sh/kovo-worker:v${from}`,
      server: {
        pinned: { kind: 'release', tag: `v${from}` },
        running: { kind: 'labeled', revision: null, version: `v${from}` },
      },
    })
  const saved = () => readState(home)
  return { home, homedir, docker, upgrade, ran, saved, load }
}

const installer = {
  linux: `curl -fsSL ${RAW}/main/install/install.sh | sh -s -- --no-setup`,
  win32: `$env:KOVO_INSTALL_NO_SETUP='1'; irm ${RAW}/main/install/install.ps1 | iex`,
}
const both = line => ({ linux: line, win32: line.replace(/^np[mx]/, '$&.cmd') })
const branch = {
  linux: `curl -fsSL ${RAW}/main/install/install.sh | KOVO_INSTALL_REF=main sh -s -- --no-setup`,
  win32: `$env:KOVO_INSTALL_NO_SETUP='1'; $env:KOVO_INSTALL_REF='main'; irm ${RAW}/main/install/install.ps1 | iex`,
}
/**
 * `finish`: the command that ends the move, for a call with `--dir`; null when the line itself does it. DIR: `--dir` with the
 * Kovo home of the call. `usual`: the same for a call without `--dir`, where it is another one: `kovo setup` has no `--dir`.
 */
const WAYS = {
  'the installer': {
    folder: PLACED,
    version: RELEASE,
    line: installer,
    finish: 'kovo upgrade DIR',
    usual: 'kovo setup --json',
  },
  // The new CLI pins the image of its commit, and `kovo upgrade` moves no such server.
  'the installer, from a branch': {
    ...{ folder: PLACED, version: RELEASE, installRef: 'main', line: branch },
    ...{ finish: 'kovo up DIR', usual: 'kovo setup --json' },
  },
  'npx setup, a prerelease': {
    ...{ folder: PLACED, version: RC, finish: 'kovo upgrade DIR', usual: 'kovo setup --json' },
    line: both('npx @kovo-sh/cli@next setup'),
  },
  'npm, globally': {
    ...{ folder: GLOBAL, version: RELEASE, finish: 'kovo upgrade DIR' },
    line: both('npm install -g @kovo-sh/cli@latest'),
  },
  'npm, globally, a prerelease': {
    ...{ folder: GLOBAL, version: RC, finish: 'kovo upgrade DIR' },
    line: both('npm install -g @kovo-sh/cli@next'),
  },
  'npx, each time': {
    ...{ folder: NPX, version: RELEASE, finish: null },
    line: both('npx @kovo-sh/cli@latest upgrade DIR'),
  },
  'npx, each time, a prerelease': {
    ...{ folder: NPX, version: RC, finish: null },
    line: both('npx @kovo-sh/cli@next upgrade DIR'),
  },
}

for (const [name, way] of Object.entries(WAYS))
  for (const platform of ['linux', 'win32'])
    for (const withDir of [true, false])
      test(`installed with ${name} (${platform}, ${withDir ? 'with' : 'no'} --dir): nothing newer names the command for a newer Kovo`, async t => {
        const { version } = way
        const pc = await computer(t, { ...way, platform })
        pc.ran(version)
        const flags = withDir ? {} : { dir: undefined }
        const here = text => text.replace(/ DIR$/, withDir ? ` --dir ${pc.home}` : '')
        const command = here(way.line[platform])
        const finish = withDir ? way.finish : (way.usual ?? way.finish)

        const { code, stdout } = await pc.upgrade({ json: true, ...flags })
        const out = JSON.parse(stdout)
        assert.deepEqual([code, out.status, out.data.kind], [0, 'ok', 'unchanged'], stdout)
        assert.match(out.data.message, new RegExp(`Kovo runs v${version}, as before\\.`))
        assert.match(out.data.message, /server follows the version of this CLI/)
        assert.deepEqual(
          out.remediation.map(fix => fix.command),
          [command],
        )
        const [{ message }] = out.remediation
        assert.ok(message.startsWith(`To get a newer Kovo, if there is one, run \`${command}\``))
        assert.ok(out.data.message.endsWith(message))
        const named = [...message.matchAll(/`([^`]+)`/g)].map(m => m[1])
        // Without --dir, the setup of npx moves the server, and `kovo setup` goes on with one that stopped.
        assert.deepEqual(named, finish === null ? [command] : [command, here(finish)])

        const text = await pc.upgrade(flags)
        assert.equal(text.code, 0)
        assert.ok(text.stdout.includes(message), text.stdout)
        assert.doesNotMatch(stdout + text.stdout, /upgraded|upgrading/i)
      })

test('an upgrade that moves the server says "upgraded" and names no other command', async t => {
  const pc = await computer(t, { folder: PLACED, version: RELEASE })
  pc.ran('0.0.6')
  const { stdout } = await pc.upgrade({ json: true })
  const { data, remediation } = JSON.parse(stdout)
  assert.deepEqual([data.kind, data.from, data.tag], ['upgraded', 'v0.0.6', 'v0.0.7'])
  assert.equal(data.message, 'Kovo upgraded to v0.0.7.')
  assert.deepEqual(remediation, [])

  // The same call once more finds the server where it left it, and says so without a wait for its health.
  const again = JSON.parse((await pc.upgrade({ json: true, wait: false })).stdout).data
  assert.equal(again.kind, 'unchanged')
  assert.match(again.message, /Kovo is starting at v0\.0\.7, as before/)

  pc.ran('0.0.6')
  assert.match((await pc.upgrade()).stdout, /Upgraded Kovo to v0\.0\.7 \(from v0\.0\.6\)/)
})

test('an upgrade that finishes one that failed half way says "upgraded"', async t => {
  const pc = await computer(t, { folder: PLACED, version: RELEASE })
  pc.ran('0.0.6')
  pc.docker.upFails = true
  assert.equal(JSON.parse((await pc.upgrade({ json: true })).stdout).status, 'error')
  pc.docker.upFails = false
  assert.equal(JSON.parse((await pc.upgrade({ json: true })).stdout).data.kind, 'upgraded')
})

test('an install of one release says so and offers no command', async t => {
  const pc = await computer(t, { folder: PLACED, version: RELEASE, installRef: 'v0.0.7' })
  pc.ran(RELEASE)
  const { data, remediation } = JSON.parse((await pc.upgrade({ json: true })).stdout)
  assert.equal(data.kind, 'unchanged')
  assert.match(data.message, /this Kovo is pinned to release v0\.0\.7/)
  assert.deepEqual(remediation, [])
})

test('the help says what the command does, and sends nobody to a way of installing that may not be theirs', async t => {
  for (const platform of ['linux', 'win32']) {
    const pc = await computer(t, { folder: PLACED, version: RELEASE, platform })
    const { runCli } = await pc.load('cli.mjs')
    const help = async argv => {
      let stdout = ''
      assert.equal(await runCli(argv, { platform, env: {}, stdout: text => (stdout += text) }), 0)
      return stdout
    }
    const text = await help(['upgrade', '--help'])
    assert.match(text, /Move the server .* to the version of this CLI\./)
    assert.match(text, /names the command that gets a newer Kovo/)
    assert.doesNotMatch(text, /roll back/)
    for (const said of [text, await help(['--help'])]) {
      assert.match(said, /npx(\.cmd)? @kovo-sh\/cli@latest upgrade/)
      assert.match(said, /only when you\s+run Kovo with npx/i)
      assert.equal(said.match(/@kovo-sh\/cli@latest/g).length, 1, 'and no other line names npx')
    }
  }
})

test('the previous CLI rolls the server back; `--tag` of the newer one does not, and leaves the server as it is', async t => {
  const newer = await computer(t, { folder: PLACED, version: RELEASE })
  newer.ran(RELEASE)
  const before = newer.saved()
  const refused = JSON.parse((await newer.upgrade({ json: true, tag: 'v0.0.6' })).stdout)
  assert.equal(refused.status, 'error')
  assert.match(refused.data.message, /--tag v0\.0\.6 overrides the pin/)
  assert.deepEqual([newer.docker.starts, newer.saved()], [0, before])

  const previous = await computer(t, { folder: NPX, version: '0.0.6' })
  previous.ran(RELEASE)
  const { data } = JSON.parse((await previous.upgrade({ json: true })).stdout)
  assert.deepEqual(
    [data.kind, data.from, data.tag, previous.docker.starts],
    ['upgraded', 'v0.0.7', 'v0.0.6', 1],
  )

  for (const path of [join(CLI, 'README.md'), join(CLI, '..', '..', 'README.md')])
    assert.doesNotMatch(readFileSync(path, 'utf8'), /To roll back, run\s+`kovo upgrade --tag/)
})

/** Kovo 0.0.6 ran on a database of the form before; then this one, 0.0.7, was installed. */
async function updated(t) {
  const pc = await computer(t, { folder: PLACED, version: RELEASE })
  pc.ran('0.0.6')
  const data = mkdtempSync(join(tmpdir(), 'kovo-upgrade-data-'))
  t.after(() => rmSync(data, { recursive: true, force: true }))
  new Store(data).close()
  const path = join(data, 'kovo.sqlite')
  const sql = text => {
    const db = openSqliteDatabase(path)
    db.exec(text)
    db.close()
  }
  sql(`UPDATE workspaces SET name = 'before'; PRAGMA user_version = ${STORE_SCHEMA_VERSION - 1}`)
  pc.docker.data = data
  const json = async (flags, more) =>
    JSON.parse((await pc.upgrade({ json: true, ...flags }, more)).stdout)
  const name = () => {
    const db = openSqliteDatabase(path)
    const [row] = db.prepare('SELECT name FROM workspaces').all()
    db.close()
    return row.name
  }
  const files = () => readdirSync(data).filter(file => file.startsWith('kovo.sqlite'))
  return { ...pc, json, sql, name, files }
}
const commands = ({ remediation }) => remediation.map(fix => fix.command).filter(Boolean)
const EARLIER = `curl -fsSL ${RAW}/v0.0.6/install/install.sh | KOVO_INSTALL_REF=v0.0.6 sh -s -- --no-setup`

test('a good update can be taken back: it asks first, says what is lost, and names the line that installs the version before', async t => {
  const pc = await updated(t)
  assert.equal((await pc.json()).data.kind, 'upgraded')
  pc.sql("UPDATE workspaces SET name = 'since the update'")

  const unasked = await pc.json({ back: true }, { serverUp: true })
  assert.equal(unasked.status, 'error', 'nobody could ask this server for its scans')
  assert.match(unasked.data.message, /Could not check for active scans/)

  const question = await pc.json({ back: true })
  assert.deepEqual(
    [question.command, question.status, question.exitCode],
    ['upgrade', 'needs_human', 0],
  )
  assert.match(
    question.data.message,
    /What was done in Kovo since then is lost .*: scans, findings, accounts, settings and model keys\./,
  )
  assert.deepEqual(commands(question), [`kovo upgrade --back --yes --dir ${pc.home} --json`])
  const asked = []
  const no = await pc.upgrade(
    { back: true },
    { interactive: true, ask: async words => (asked.push(words), '') },
  )
  assert.deepEqual([no.code, no.stdout, asked.length], [0, 'Kovo changed nothing.\n', 1])
  assert.deepEqual([pc.docker.stops, pc.name()], [0, 'since the update'])

  const back = await pc.json({ back: true, yes: true })
  assert.deepEqual(
    [back.status, back.data.kind, pc.docker.stops, pc.name()],
    ['ok', 'back', 1, 'before'],
  )
  assert.deepEqual(commands(back), [EARLIER, `kovo up --dir ${pc.home} --json`])
  assert.ok(back.data.message.includes(`run \`${EARLIER}\`, then \`kovo up --dir ${pc.home}\``))
  assert.deepEqual(pc.files(), ['kovo.sqlite', back.data.kept])

  const twice = await pc.json({ back: true, yes: true })
  assert.equal(twice.status, 'error')
  assert.match(
    twice.data.message,
    /There is no copy .*, so Kovo changed nothing\. The version before can open the database as it is\. To install Kovo v0\.0\.6, run/,
  )
  assert.deepEqual([pc.docker.stops, pc.name()], [1, 'before'])

  // This version once more: an update like the first one.
  assert.equal((await pc.json()).status, 'ok')
  assert.deepEqual(commands(await pc.json({ back: true, yes: true })).slice(0, 1), [EARLIER])
})

test('a failed update names --back only when it changed the database, also when it is tried again', async t => {
  const pc = await updated(t)
  Object.assign(pc.docker, { sick: true, changes: false })
  const same = await pc.json()
  assert.equal(same.status, 'error')
  assert.match(
    same.data.message,
    /did not change Kovo's database, so going back needs no more than the version before\. To install Kovo v0\.0\.6, run/,
  )
  assert.deepEqual(commands(same), [EARLIER, `kovo up --dir ${pc.home} --json`])

  pc.docker.changes = true
  const changed = await pc.json()
  assert.match(
    changed.data.message,
    /The update changed Kovo's database, so the version before cannot open it as it is\./,
  )
  assert.deepEqual(commands(changed), [`kovo upgrade --back --dir ${pc.home} --json`])
  assert.deepEqual(commands(await pc.json({ back: true, yes: true })).slice(0, 1), [EARLIER])
  assert.equal(pc.name(), 'before')

  // Once the new server has worked, a start that fails is no failed update.
  pc.docker.sick = false
  assert.equal((await pc.json()).status, 'ok')
  pc.docker.sick = true
  assert.doesNotMatch(JSON.stringify(await pc.json()), /--back|the version before/)
})

test('an update without room for the copy stops before it touches the server', async t => {
  const pc = await updated(t)
  const pin = join(pc.home, 'compose.kovo-cli.yml')
  pc.docker.room = 0
  const before = pc.saved()
  const refused = await pc.json()
  assert.equal(refused.status, 'error')
  assert.match(
    refused.data.message,
    /^Kovo left its database as it is, .* is missing on the disk with Kovo's data\.$/,
  )
  assert.deepEqual([pc.docker.starts, pc.saved().tag, pc.name()], [0, before.tag, 'before'])
  assert.match(readFileSync(pin, 'utf8'), /kovo:v0\.0\.6/)
  assert.deepEqual(pc.files(), ['kovo.sqlite'])
  pc.docker.room = Infinity
  assert.equal((await pc.json()).data.kind, 'upgraded')
})

test('an update whose change meets a full disk names the disk each time, and goes on once there is room', async t => {
  const pc = await updated(t)
  const path = join(pc.docker.data, 'kovo.sqlite')
  const { size } = statSync(path)
  const full = () => {
    const client = openSqliteDatabase(path)
    const { page_count: pages } = client.prepare('PRAGMA page_count').get()
    const grow = ({ client: db }) =>
      db.exec(
        `PRAGMA max_page_count = ${pages}; CREATE TABLE more AS SELECT zeroblob(${size}) AS x`,
      )
    const step = { version: STORE_SCHEMA_VERSION, name: 'grow', up: grow }
    assert.throws(() => changeStoreForm(client, path, [step], () => pc.docker.room), {
      code: 'NO_ROOM_FOR_CHANGE',
    })
    client.close()
  }
  Object.assign(pc.docker, { room: size * 1.5, sick: true, changes: false, onStart: full })
  for (const starts of [1, 2]) {
    const { status, data } = await pc.json()
    assert.deepEqual([status, pc.docker.starts, pc.name()], ['error', starts, 'before'])
    assert.match(
      data.message,
      /did not become healthy .*The disk may be too full .* may need about \d+ MB, and about \d+ MB of that is missing on the disk with Kovo's data\.$/,
    )
    assert.doesNotMatch(data.message, /going back needs no more/)
  }
  Object.assign(pc.docker, { room: size * 2.1, sick: false, changes: true, onStart: () => {} })
  assert.equal((await pc.json()).status, 'ok')
  assert.deepEqual([pc.saved().formerServers.from, pc.name()], [null, 'before'])
})

const TOKEN = 'c0ffee'.repeat(11).slice(0, 64)
/** What Docker has of a server that ended with this error, as Node prints one that nobody caught. */
const logOf = error => ({
  stdout: `  Open Kovo: http://127.0.0.1:8000/?bootstrap=${TOKEN}\n`,
  stderr:
    `Error: the link was http://127.0.0.1:8000/?bootstrap=${TOKEN}\n    at old (file:///app/a.ts:1:1)\n` +
    `file:///app/src/server/store.ts:328\n    throw it\n    ^\n\n${inspect(error)}\n\nNode.js v24.13.1\n`,
})
const thrown = action => {
  try {
    action()
  } catch (error) {
    return error
  }
  return assert.fail('nothing was thrown')
}

/** The server's own errors, each from the code that throws it. */
async function refusals(t) {
  const pc = await updated(t)
  const path = join(pc.docker.data, 'kovo.sqlite')
  const { size } = statSync(path)
  const change = (room, up) => {
    const client = openSqliteDatabase(path)
    const step = { version: STORE_SCHEMA_VERSION, name: 'grow', up }
    const error = thrown(() => changeStoreForm(client, path, [step], () => room))
    client.close()
    return error
  }
  const copy = change(0, () => {})
  const full = change(size * 1.5, ({ client }) => {
    const { page_count: pages } = client.prepare('PRAGMA page_count').get()
    client.exec(
      `PRAGMA max_page_count = ${pages}; CREATE TABLE more AS SELECT zeroblob(${size}) AS x`,
    )
  })
  // Finished work that is only in the log, and no room for the file to grow by it.
  const client = openSqliteDatabase(path)
  client.exec(`PRAGMA wal_autocheckpoint = 0; CREATE TABLE more AS SELECT zeroblob(${size}) AS x`)
  const log = thrown(() =>
    changeStoreForm(client, path, [{ version: 99, name: 'x', up() {} }], () => 0),
  )
  client.close()
  return [copy, full, log, new SchemaDowngradeError(9, 8)]
}

test('a server that refuses says why at once, in its own words, and is stopped; nothing else of its log is shown', async t => {
  const errors = await refusals(t)
  assert.deepEqual(
    errors.map(({ code }) => code),
    ['NO_ROOM_FOR_COPY', 'NO_ROOM_FOR_CHANGE', 'NO_ROOM_FOR_LOG', 'SCHEMA_DOWNGRADE_REFUSED'],
  )
  assert.match(errors[2].message, /With the update that follows, it may need about \d+ MB/)
  const pc = await updated(t)
  const { refusedStart } = await pc.load('stack-back.mjs')
  Object.assign(pc.docker, { sick: true, changes: false })
  for (const error of errors)
    for (const up of [false, true]) {
      // The look would say something else: the database itself is fine by now.
      pc.docker.says = logOf(error)
      const { stdout, error: failed, waited } = await pc.upgrade({ json: true }, { up })
      const said = up ? failed.message : JSON.parse(stdout).data.message
      assert.equal(said, `Kovo's server did not start. ${error.message}`)
      assert.equal(waited, 0, 'nobody waits for what cannot come')
      assert.deepEqual(pc.docker.stopped, [`${pc.saved().project}-kovo-1`])
      assert.ok(!`${stdout}${failed?.message}${failed?.hint}`.includes(TOKEN))
      assert.equal(
        refusedStart(pc.home, 'kovo setup --json'),
        `An update of Kovo is not finished: its new server did not start. ${error.message} Once this is solved, \`kovo setup --json\` goes on.`,
      )
      assert.ok(!JSON.stringify(pc.saved()).includes(TOKEN))
    }

  // One that only takes its time before it refuses, and what an earlier start said.
  Object.assign(pc.docker, { after: 100 })
  assert.equal((await pc.upgrade({ json: true }, { up: true })).waited, 100_000)
  pc.docker.says = null
  const slow = await pc.upgrade({ json: true })
  assert.equal(slow.waited, 180_000, 'one that is only slow gets all its time')
  assert.match(JSON.parse(slow.stdout).data.message, /did not become healthy within 180s/)
  // Another error is no refusal, whatever it says.
  Object.assign(pc.docker, { after: 0, says: logOf(new Error(`NO_ROOM_FOR_COPY ${TOKEN}`)) })
  const other = await pc.upgrade({ json: true })
  assert.equal(other.waited, 180_000)
  assert.ok(!other.stdout.includes(TOKEN))
  assert.equal(refusedStart(pc.home, ''), null)

  Object.assign(pc.docker, { sick: false, changes: true, says: null })
  assert.equal((await pc.json()).status, 'ok')
})

const UP = 'up'
const UPGRADE = 'upgrade'
/** One start with this command: what it says to do, and the commands it names. */
async function started(pc, command) {
  if (command === UPGRADE) {
    const { status: how, exitCode, data, remediation } = await pc.json()
    const named = commands({ remediation })
    return { said: data.message, named, answer: [how, exitCode, data.next] }
  }
  const { error } = await pc.upgrade({}, { up: true })
  // What `kovo up --json` makes of it.
  const { onboardingCommand } = await pc.load('setup-envelope.mjs')
  const { createContext } = await pc.load('util.mjs')
  let stdout = ''
  const ctx = createContext({ env: {}, stdout: text => (stdout += text) })
  await onboardingCommand(ctx, { json: true }, UP, () => Promise.reject(error))
  const { status: how, exitCode, data } = JSON.parse(stdout)
  return { said: error.message, named: commands(error), answer: [how, exitCode, data.next] }
}
const status = pc => pc.upgrade({}, { status: true })

/** What a real change of the database says in its log: all lines, and those before its last step is over. */
function wordsOf(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-change-words-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const client = openSqliteDatabase(join(dir, 'kovo.sqlite'))
  client.exec('CREATE TABLE one (x); PRAGMA user_version = 3')
  const said = t.mock.method(console, 'error', () => {})
  const step = version => ({ version, name: 'x', up() {} })
  changeStoreForm(client, join(dir, 'kovo.sqlite'), [2, 4, 5].map(step))
  client.close()
  const lines = said.mock.calls.map(call => `${call.arguments[0]}\n`)
  said.mock.restore()
  assert.equal(lines.length, 4)
  return lines
}

for (const command of [UP, UPGRADE])
  test(`a server that could not start stays off once Kovo has named the way back, and the next command starts it (${command})`, async t => {
    const pc = await updated(t)
    Object.assign(pc.docker, { sick: true, changes: false })
    const { said, named } = await started(pc, command)
    assert.match(said, /did not change Kovo's database, so going back needs no more than/)
    assert.match(said, /Kovo stopped the new server, .*; the same command starts it again\./)
    assert.equal(named[0]?.replace(/ --json$/, ''), EARLIER)
    assert.equal(pc.docker.looks.at(-1), false, 'the database is looked at once nothing changes it')
    assert.equal(pc.docker.on, false, 'nobody is left to change it once it could')
    assert.match(
      await status(pc),
      /^An update .*: its new server is stopped, .*`kovo setup --json`/,
    )

    Object.assign(pc.docker, { stopFails: true })
    const still = await started(pc, command)
    assert.match(still.said, /was not stopped \(.*got no exit\), so it may still change/)
    assert.doesNotMatch(still.said, /did not change|as it is|To install|Kovo stopped/)
    assert.deepEqual(
      still.named.map(line => line.replace(/ --json$/, '')),
      [`kovo upgrade --back --dir ${pc.home}`],
    )

    Object.assign(pc.docker, { stopFails: false, sick: false, changes: true })
    assert.equal((await pc.upgrade({}, { up: true })).error, null)
    assert.equal(pc.saved().formerServers.from, null)
    assert.equal(await status(pc), null)
  })

test('a change of the database that takes longer than the wait goes on, and the same command sees it through', async t => {
  const pc = await updated(t)
  const words = wordsOf(t)
  const work = { sick: true, changes: false, after: Infinity }
  for (const [count, how] of [
    [1, /and it saves a copy of the database before it changes it/],
    [2, /and it is at step 1 of 2 of the change/],
    [3, /and it is at step 2 of 2 of the change/],
  ]) {
    Object.assign(pc.docker, {
      ...work,
      says: { stdout: '', stderr: words.slice(0, count).join('') },
    })
    pc.docker.on = false
    for (const command of [UPGRADE, UP]) {
      const { said, named, answer } = await started(pc, command)
      const again = `kovo ${command} --dir ${pc.home} --json`
      assert.deepEqual(answer, ['ok', 0, { kind: 'running', command: again }])
      assert.match(said, how)
      assert.match(said, /Nothing has failed.* Run the same command again: it goes on waiting\./)
      assert.doesNotMatch(said, /--back|go back|version before/i)
      assert.deepEqual(named, [again])
      assert.equal(pc.docker.on, true)
    }
    assert.equal(pc.docker.starts, count, 'the second command waits for the same start')
    assert.match(await status(pc), how)
  }
  assert.equal(pc.docker.stopped, undefined)

  // It gets healthy while the next command waits.
  new Store(pc.docker.data).close()
  const { stdout } = await pc.upgrade({ json: true }, { serverUp: true })
  assert.deepEqual([JSON.parse(stdout).status, JSON.parse(stdout).data.kind], ['ok', 'upgraded'])
  assert.deepEqual(
    [pc.docker.starts, pc.saved().formerServers.from, pc.name()],
    [3, null, 'before'],
  )

  // Over, and still not healthy: that is a failed start of a changed database.
  const late = await updated(t)
  Object.assign(late.docker, { ...work, changes: true })
  late.docker.says = { stdout: '', stderr: words.join('') }
  const { named } = await started(late, UPGRADE)
  assert.deepEqual(named, [`kovo upgrade --back --dir ${late.home} --json`])
  assert.deepEqual([late.docker.on, late.docker.looks.at(-1)], [false, false])
})

test('a call in a terminal, and a job of setup, say what the new server does on its database and wait for its end; a --timeout still ends the call', async t => {
  const [copies, changes] = wordsOf(t)
  const work = { sick: true, changes: false, after: Infinity }
  /** From 200 s on the server changes the database, and at 400 s it is healthy. */
  const slow = async () => {
    const pc = await updated(t)
    Object.assign(pc.docker, { ...work, says: { stdout: '', stderr: copies } })
    const onWait = waited => {
      if (waited === 200_000) pc.docker.log.at(-1).says.stderr += changes
      if (waited === 400_000) pc.docker.serverUp = true
    }
    return { pc, onWait }
  }
  const one = await slow()
  const ended = await one.pc.upgrade({}, { onWait: one.onWait })
  assert.deepEqual([ended.code, ended.waited], [0, 400_000])
  const lines = ended.stderr.split('\n').filter(line => /still at work on Kovo's/.test(line))
  assert.equal(lines.length, 2, ended.stderr)
  assert.match(lines[0], /it saves a copy .* Nothing has failed: Kovo waits until that is over\.$/)
  assert.match(lines[1], /it is at step 1 of 2 of the change\./)

  const two = await slow()
  const told = []
  const onDatabaseWork = how => told.push(how)
  const job = await two.pc.upgrade({}, { up: true, onWait: two.onWait, onDatabaseWork })
  assert.deepEqual([job.error, job.waited, told.length], [null, 400_000, 2])

  const three = await slow()
  await assert.rejects(three.pc.upgrade({ timeout: '5' }), error => {
    assert.match(error.message, /Nothing has failed/)
    const [{ command }] = error.remediation
    assert.deepEqual(
      [error.status, command],
      ['ok', `kovo upgrade --dir ${three.pc.home} --timeout 5`],
    )
    return true
  })

  // Over, and not healthy: from there it gets the usual time.
  const four = await updated(t)
  Object.assign(four.docker, { ...work, says: { stdout: '', stderr: copies } })
  const onWait = waited => void (waited === 300_000 && (four.docker.log.at(-1).says.stderr = ''))
  await assert.rejects(four.upgrade({}, { onWait }), /did not become healthy within 180s/)
})

test('a server that fails in the change again and again is a failed update, also while it is at work once more', async t => {
  const stderr = wordsOf(t).slice(0, 2).join('')
  const work = { sick: true, changes: false, after: Infinity, says: { stdout: '', stderr } }
  const told = []
  const calls = {
    'a terminal': pc => pc.upgrade({}),
    'an agent': pc => pc.upgrade({ json: true }),
    'a job of setup': async pc => {
      const { error } = await pc.upgrade({}, { up: true, onDatabaseWork: how => told.push(how) })
      throw error
    },
  }
  for (const [who, call] of Object.entries(calls)) {
    const pc = await updated(t)
    Object.assign(pc.docker, work)
    // Each start says the same before it ends, and every look at it falls into its work.
    const upgrade = (flags, more) => {
      const onWait = waited => {
        assert.ok(waited < 1_000_000, `${who}: the wait does not end`)
        if (waited % 20_000 !== 0) return
        pc.docker.restarts += 1
        const at = new Date(Date.UTC(2026, 11, 31, 1) + waited).toISOString()
        pc.docker.log.push({ at, says: pc.docker.says, endsAt: Infinity })
      }
      return pc.upgrade(flags, { ...more, onWait })
    }
    const text = await call({ ...pc, upgrade }).then(
      ({ stdout }) => stdout,
      error => `${error.message}`,
    )
    assert.match(text, /did not become healthy within 180s/, who)
    assert.match(text, /Kovo stopped the new server/, who)
    assert.doesNotMatch(text, /Nothing has failed/, who)
    assert.equal(pc.docker.on, false, who)

    // The next command starts it anew, and that start has not failed.
    const { said } = await started(pc, UPGRADE)
    assert.match(said, /Nothing has failed/, who)
  }
  assert.deepEqual([told.length, told[1]], [2, null], 'the job no longer says that it is at work')
})

test('a server that was killed in the change is at work no more: the database is as before, and the next start changes it', async t => {
  const pc = await updated(t)
  const says = { stdout: '', stderr: wordsOf(t).slice(0, 2).join('') }
  const die = () => void (pc.docker.on = false)
  Object.assign(pc.docker, { sick: true, changes: false, says, onStart: die })
  const { said, named } = await started(pc, UPGRADE)
  assert.match(said, /did not change Kovo's database/)
  assert.equal(named[0], EARLIER)
  assert.match(await status(pc), /its new server is stopped/)
  Object.assign(pc.docker, { sick: false, changes: true, says: null, onStart: () => {} })
  assert.equal((await pc.json()).status, 'ok')
  assert.equal(pc.name(), 'before')
})

test('--back stops a server that is still at work on the database before it says that the version before can open it', async t => {
  const stderr = wordsOf(t)[0]
  for (const finishes of [false, true]) {
    const pc = await updated(t)
    const work = { sick: true, changes: false, after: Infinity, says: { stdout: '', stderr } }
    Object.assign(pc.docker, work)
    await started(pc, UPGRADE)
    // Between the look and the stop the change can come about.
    if (finishes) pc.docker.onStop = () => new Store(pc.docker.data).close()
    const back = await pc.json({ back: true })
    assert.deepEqual([pc.docker.stops, pc.docker.on, pc.docker.looks.at(-1)], [1, false, false])
    if (finishes) {
      assert.equal(back.status, 'needs_human', 'the copy is what gets back now')
      continue
    }
    assert.match(back.data.message, /so Kovo only stopped its server\. The version before can open/)
  }
})

test('a server that dies in the change each time, and that Docker starts again each time, is a failed update', async t => {
  const pc = await updated(t)
  const says = { stdout: '', stderr: wordsOf(t).slice(0, 2).join('') }
  Object.assign(pc.docker, { sick: true, changes: false, after: Infinity, hangsUp: true, says })
  const onWait = waited => {
    if (waited % 20_000 !== 0) return
    pc.docker.restarts += 1
    const at = new Date(Date.UTC(2026, 11, 31, 1) + waited).toISOString()
    pc.docker.log.push({ at, says, endsAt: Infinity })
  }
  const answer = await pc.json({}, { onWait })
  assert.ok(pc.docker.restarts > 5)
  assert.doesNotMatch(answer.data.message, /Nothing has failed/)
  assert.ok(commands(answer).length > 0, 'the user is told how to get back')
})

const LONG_AGO = new Date('2026-01-02T03:04:00Z')
/** An update to `form`, long before the one of the test, left its copy. Much was done in Kovo since. */
function olderCopy(t, pc, form) {
  const path = join(pc.docker.data, 'kovo.sqlite')
  pc.sql(`UPDATE workspaces SET name = 'long ago'; PRAGMA user_version = ${form - 1}`)
  const client = openSqliteDatabase(path)
  const said = t.mock.method(console, 'error', () => {})
  changeStoreForm(client, path, [{ version: form, name: 'x', up() {} }])
  said.mock.restore()
  client.close()
  utimesSync(`${path}.form-${form - 1}`, LONG_AGO, LONG_AGO)
  pc.sql("UPDATE workspaces SET name = 'work of 0.0.6'")
}

test('the way back that a failed update names does not take back the update before it too', async t => {
  const pc = await updated(t)
  olderCopy(t, pc, STORE_SCHEMA_VERSION - 1)
  // The new server never gets to the database, and Docker does not get it stopped the first time.
  Object.assign(pc.docker, { sick: true, changes: false, stopFails: true })
  const named = commands(await pc.json())
  pc.docker.stopFails = false
  if (named.some(line => line.includes('--back'))) {
    const question = await pc.json({ back: true })
    assert.equal(question.status, 'needs_human')
    await pc.json({ back: true, yes: true })
  }
  assert.equal(pc.name(), 'work of 0.0.6', `after following: ${named.join(' ; ')}`)
  assert.equal(named[0]?.replace(/ --json$/, ''), EARLIER)

  // Who goes back all the same gets the same answer, and the old copy stays where it is.
  const back = await pc.json({ back: true, yes: true })
  assert.match(
    back.data.message,
    /the one of 2026-01-02 03:04 UTC is from an update before it, so Kovo only stopped its server\. The version before can open/,
  )
  assert.equal(pc.name(), 'work of 0.0.6')
})

test('whoever follows each line that a failed update names, word for word, keeps all work from before the update', async t => {
  const pc = await updated(t)
  const [home, data] = [pc.home, pc.docker.data]
  const form = STORE_SCHEMA_VERSION - 1
  const backLine = `kovo upgrade --back --dir ${home}`
  /** `--back`, and the line of its question after a yes. What it names then is the version before. */
  const goesBack = async () => {
    let answer = await pc.json({ back: true })
    if (answer.status === 'needs_human') {
      assert.deepEqual(commands(answer), [`kovo upgrade --back --yes --dir ${home} --json`])
      answer = await pc.json({ back: true, yes: true })
      assert.equal(answer.status, 'ok', answer.data.message)
    }
    assert.ok(answer.data.message.includes(EARLIER), answer.data.message)
  }
  const change = () => new Store(data).close()
  // The look before the update still worked.
  const lookBreaks = { onStart: () => void (pc.docker.lookFails = true) }
  /** What goes wrong in the update, and what the server that nobody stopped does after the answer. */
  const failures = {
    'it did not touch the database': {},
    'it changed the database': { changes: true },
    'it cannot be stopped': { stopFails: true },
    'it cannot be stopped, and changes the database later': { stopFails: true, later: change },
    'it changed the database and cannot be stopped': { changes: true, stopFails: true },
    'it changes the database right before it ends': { onStop: change },
    'Docker does not say how it is': { silent: true },
    'Docker does not say how it is, and it changes the database later': {
      ...{ silent: true, later: change },
    },
    'nobody can look at the database': lookBreaks,
    'nobody can look at the database, which it changed': { ...lookBreaks, changes: true },
    'the wait was cut off': { cutOff: true, hangsUp: true },
    'the wait was cut off, and it changed the database': { cutOff: true, changes: true },
  }
  const well = { sick: false, changes: false, stopFails: false, silent: false, lookFails: false }
  const calm = { ...well, hangsUp: false, onStart: () => {}, onStop: () => {}, on: false, log: [] }
  const keep = [home, data].map(folder => [folder, `${folder}-kept`])
  t.after(() => keep.forEach(([, kept]) => rmSync(kept, { recursive: true, force: true })))
  for (const hasOlder of [false, true]) {
    if (hasOlder) olderCopy(t, pc, form)
    else pc.sql("UPDATE workspaces SET name = 'work of 0.0.6'")
    for (const [from, to] of keep) cpSync(from, to, { recursive: true, preserveTimestamps: true })
    for (const [why, { later, cutOff = false, ...failure }] of Object.entries(failures)) {
      const about = `${why}${hasOlder ? ', and there is a copy from the update before' : ''}`
      Object.assign(pc.docker, calm, { sick: true }, failure)
      if (cutOff) Object.assign(pc.docker, { after: Infinity })
      const answer = await pc.json(cutOff ? { wait: false } : {})
      const { message } = answer.data
      const named = cutOff ? [backLine] : commands(answer).map(line => line.replace(/ --json$/, ''))
      later?.()
      // Docker is well again, and the server as it was.
      Object.assign(pc.docker, { stopFails: false, silent: false, lookFails: false })
      if (named[0] === backLine) await goesBack()
      else assert.deepEqual(named, [EARLIER, `kovo up --dir ${home}`], about)
      if (lookAtStore(data, form).refusal !== null) {
        assert.ok(message.includes(`cannot open the database, run \`${backLine}\``), about)
        await goesBack()
      }
      assert.equal(lookAtStore(data, form).refusal, null, `the version before opens it: ${about}`)
      assert.equal(pc.name(), 'work of 0.0.6', about)
      for (const [to, from] of keep) {
        rmSync(to, { recursive: true, force: true })
        cpSync(from, to, { recursive: true, preserveTimestamps: true })
      }
      Object.assign(pc.docker, { after: 0 })
    }
  }
})

test('--back names the time of a copy from before the last update, what is lost, and the version that needs no copy', async t => {
  const pc = await updated(t)
  olderCopy(t, pc, STORE_SCHEMA_VERSION)
  assert.equal((await pc.json()).data.kind, 'upgraded')
  const question = await pc.json({ back: true })
  assert.equal(question.status, 'needs_human')
  assert.match(
    question.data.message,
    /as it was on 2026-01-02 03:04 UTC, .* is lost .* Kovo v0\.0\.6 can open the database as it is, with nothing lost\./,
  )
  assert.equal(pc.name(), 'work of 0.0.6')
  const back = await pc.json({ back: true, yes: true })
  assert.match(back.data.message, /is as it was on 2026-01-02 03:04 UTC, before the update/)
})

test('a changed database without a copy for the version before: nobody is sent to --back, and --back says why', async t => {
  const pc = await updated(t)
  Object.assign(pc.docker, { sick: true, changes: true })
  pc.docker.onStop = () => {
    const copy = join(pc.docker.data, `kovo.sqlite.form-${STORE_SCHEMA_VERSION - 1}`)
    if (existsSync(copy)) rmSync(copy)
  }
  const failed = await pc.json()
  const back = await pc.json({ back: true })
  for (const { status: how, data } of [failed, back]) {
    assert.equal(how, 'error')
    assert.match(data.message, /cannot open it, and there is no copy from before the update/)
    assert.doesNotMatch(data.message, /--back|To install|as it is/)
  }
  assert.deepEqual(commands(failed), [])
})

test('--back after an update that was cut off in its wait, with a server that hangs, names the version before', async t => {
  const pc = await updated(t)
  Object.assign(pc.docker, { sick: true, changes: false, after: Infinity, hangsUp: true })
  // As after Ctrl-C in the wait: the server was started, and nobody saw it healthy.
  await pc.json({ wait: false })
  const answer = await pc.json({ back: true })
  assert.match(answer.data.message, /The version before can open the database as it is/)
  assert.ok(answer.data.message.includes(EARLIER))
})

test('--back does not say that it changed nothing once it has stopped the server', async t => {
  const pc = await updated(t)
  const says = { stdout: '', stderr: wordsOf(t).slice(0, 2).join('') }
  Object.assign(pc.docker, { sick: true, changes: false, after: Infinity, says })
  await pc.json({ wait: false })
  // The change is done between the look and the stop.
  pc.docker.onStop = () => new Store(pc.docker.data).close()
  const said = await pc.upgrade({ back: true }, { interactive: true, ask: async () => 'no' }).then(
    ({ stdout }) => stdout,
    error => error.message,
  )
  assert.ok(pc.docker.on || !/changed nothing/.test(said), `server stopped, and it says: ${said}`)
  assert.match(said, /^Kovo stopped its server, which had changed the database by then\. To start/)
})

test('a start from before this command, which Docker still repeats, is not taken for the new one', async t => {
  const pc = await updated(t)
  const { watchRefusal } = await pc.load('server-refusal.mjs')
  const says = logOf(new SchemaDowngradeError(9, 8))
  const asked = []
  let state = { Running: true, Restarting: true, StartedAt: '2026-12-31T00:00:01Z' }
  const runner = async (_command, args) => {
    asked.push(args)
    return {
      code: 0,
      stdout: args[0] === 'logs' ? '' : JSON.stringify(state),
      stderr: args[0] === 'logs' ? says.stderr : '',
    }
  }
  const stackRuntime = {
    engine: 'docker',
    dockerHost: null,
    dockerArgv: args => ['docker', ...args],
  }
  const refused = await watchRefusal(
    { runner, env: {}, stackRuntime },
    { home: pc.home, project: 'kovo' },
  )
  assert.equal(await refused(), null)
  state = { ...state, Restarting: false, StartedAt: '2026-12-31T00:01:01Z' }
  assert.equal(await refused(), null, 'the new start is still at work')
  assert.ok(
    asked.every(([word]) => word === 'inspect'),
    'and nobody reads its log',
  )
  // Docker has begun the next one already.
  state = { ...state, StartedAt: '2026-12-31T00:01:09Z' }
  assert.match(await refused(), /^A newer Kovo changed this database/)
  assert.deepEqual(asked.at(-1), ['logs', '--since', '2026-12-31T00:01:01Z', 'kovo-kovo-1'])
})

const CUT_OFF = Symbol('cut off')
/** How a command ends that does not see its server healthy. Ctrl-C ends it in its wait. */
const UNSEEN = {
  '--no-wait': (pc, flags) => pc.json({ ...flags, wait: false }),
  'Ctrl-C in the wait': async (pc, flags) => {
    const { promise, resolve } = Promise.withResolvers()
    const onWait = () => (resolve(CUT_OFF), new Promise(() => {}))
    assert.equal(await Promise.race([pc.json(flags, { onWait }), promise]), CUT_OFF)
    return null
  },
  'a wait that ran out': (pc, flags) => pc.json(flags),
}

/** Kovo 0.0.5 on a database; then 0.0.6 and 0.0.7 are installed on that computer. `reset` begins anew, with these forms. */
async function threeVersions(t) {
  const forms = {}
  const of = async (version, onto = null) => {
    const pc = await computer(t, { folder: join(version, PLACED), version, onto, forms })
    const json = async (flags, more) =>
      JSON.parse((await pc.upgrade({ json: true, ...flags }, more)).stdout)
    return { ...pc, json }
  }
  const second = await of('0.0.6')
  const third = await of('0.0.7', second)
  const { home, homedir, docker } = second
  docker.data = join(homedir, 'data')
  const path = join(docker.data, 'kovo.sqlite')
  new Store(docker.data).close()
  const sql = text => {
    const db = openSqliteDatabase(path)
    const rows = text.startsWith('SELECT') ? db.prepare(text).all() : db.exec(text)
    db.close()
    return rows
  }
  sql("UPDATE workspaces SET name = 'before'")
  second.ran('0.0.5')
  const kept = `${homedir}-new`
  t.after(() => rmSync(kept, { recursive: true, force: true }))
  const folders = [home, docker.data].map((folder, i) => [folder, join(kept, `${i}`)])
  for (const [from, to] of folders) cpSync(from, to, { recursive: true })
  const calm = { on: false, sick: false, changes: true, says: null, after: 0, onStop: () => {} }
  const reset = (...of) => {
    for (const [to, from] of folders) {
      rmSync(to, { recursive: true, force: true })
      cpSync(from, to, { recursive: true })
    }
    rmSync(join(homedir, 'serve-state'), { recursive: true, force: true })
    ;[forms['0.0.5'], forms['0.0.6'], forms['0.0.7']] = of
    sql(`PRAGMA user_version = ${of[0]}`)
    Object.assign(docker, calm, { log: [] })
  }
  const name = () => sql('SELECT name FROM workspaces')[0].name
  const form = () => lookAtStore(docker.data).form
  const opens = version => lookAtStore(docker.data, forms[version]).refusal === null
  /** Work in Kovo: with `isSeen` also the row that each action of a user leaves, which Kovo forgets after a week. */
  const work = (what, isSeen) => {
    sql(`UPDATE workspaces SET name = '${what}'`)
    const row = `INSERT INTO operations SELECT '${what}', id, '', '{}', ${Date.now() + 1} FROM workspaces`
    if (isSeen) sql(row)
  }
  return { docker, second, third, reset, name, form, opens, work, sql }
}

const versionIn = line => /KOVO_INSTALL_REF=v(\S+)/.exec(line)?.[1]
const linesIn = ({ data }) => [...data.message.matchAll(/`([^`]+)`/g)].map(match => match[1])
/** Runs the first line that an answer names, word for word, up to the version that it installs; after the yes that `--back` asks for. */
async function followFirst(pc, answer) {
  // An error of `--back` names its lines only in its words.
  const [first] = [...commands(answer), ...linesIn(answer)]
  if (!/ --back /.test(`${first} `)) return { version: versionIn(first), answer }
  const isYes = / --yes /.test(first)
  return followFirst(pc, await pc.json({ back: true, ...(isYes ? { yes: true } : {}) }))
}

const N = STORE_SCHEMA_VERSION
/** The forms of 0.0.5, 0.0.6 and 0.0.7; `first`: the version that the first line leads to. */
const WORKED = {
  'both changed the form': { forms: [N - 2, N - 1, N], first: '0.0.6' },
  'only 0.0.6 changed the form': { forms: [N - 1, N, N], first: '0.0.6' },
  // Nothing tells 0.0.6 from one that never got to the database. Both open it, so the one that surely did comes first.
  'only 0.0.7 changed the form': { forms: [N - 1, N - 1, N], first: '0.0.5', also: '0.0.6' },
  'none changed the form': { forms: [N, N, N], first: '0.0.5', also: '0.0.6' },
}
/** What is true of each answer about a failed 0.0.7, whatever was before. */
function saysWhatIs(pc, { data: { message } }, formBefore, about) {
  assert.doesNotMatch(message, /there is no copy/i, about)
  const isChanged = pc.form() !== formBefore
  assert.equal(
    /The update changed Kovo's database/.test(message),
    isChanged,
    `${about}: ${message}`,
  )
}

test('after an update that nobody saw work, and that was used for weeks, a failed one is taken back with all work kept', async t => {
  const pc = await threeVersions(t)
  const words = wordsOf(t).slice(0, 2).join('')
  for (const [unseen, updates] of Object.entries(UNSEEN))
    for (const [what, { forms, first, also }] of Object.entries(WORKED))
      for (const isSeen of [true, false]) {
        const about = `${unseen}, ${what}, ${isSeen ? 'used lately' : 'used long ago'}`
        pc.reset(...forms)
        // Its wait ends while it is at work on the database; that goes on, and then the server works.
        const isSlow = unseen === 'a wait that ran out'
        const slow = { sick: true, after: Infinity, says: { stdout: '', stderr: words } }
        if (isSlow) Object.assign(pc.docker, slow)
        else if (unseen !== '--no-wait') pc.docker.sick = true
        await updates(pc.second)
        assert.equal(pc.second.saved().worked, null, `${about}: nobody saw it`)
        pc.work('work of 0.0.6', isSeen)
        Object.assign(pc.docker, { on: false, sick: true, after: 0, says: null })

        const failed = await pc.third.json()
        assert.equal(failed.status, 'error', about)
        saysWhatIs(pc, failed, forms[1], about)
        const { version, answer } = await followFirst(pc.third, failed)
        assert.equal(version, first, `${about}: ${answer.data.message}`)
        assert.equal(pc.name(), 'work of 0.0.6', about)
        assert.ok(pc.opens(version), about)
        if (also) {
          assert.ok(answer.data.message.includes(`KOVO_INSTALL_REF=v${also}`), about)
          assert.ok(pc.opens(also), about)
        }
        // The version before 0.0.6 is no way to go once 0.0.6 is known to have worked.
        if (isSeen && first === '0.0.6') assert.doesNotMatch(failed.data.message, /v0\.0\.5/, about)
      }
})

test('two updates in a row that never work: the version before both, and its copy, can still be reached, after the one that loses nothing', async t => {
  const pc = await threeVersions(t)
  for (const [unseen, updates] of Object.entries(UNSEEN))
    for (const [third, fails] of Object.entries(UNSEEN))
      for (const forms of [
        [N - 2, N - 1, N],
        [N - 1, N, N],
      ]) {
        const about = `0.0.6: ${unseen}; 0.0.7: ${third}; ${forms}`
        pc.reset(...forms)
        pc.work('work of 0.0.5', true)
        // It happened before the update.
        pc.sql(`UPDATE operations SET created_at = ${Date.now() - 1000}`)
        pc.docker.sick = true
        await updates(pc.second)
        pc.docker.on = false
        let failed = await fails(pc.third)
        // Whoever did not wait asks for the way back.
        if (third !== 'a wait that ran out') failed = await pc.third.json({ back: true })
        else {
          saysWhatIs(pc, failed, forms[1], about)
          const { message } = failed.data
          assert.match(
            message,
            /Only if Kovo v0\.0\.6 does not work either, run `[^`]* --back[^`]*` twice/,
            about,
          )
          assert.match(
            message,
            /from before the update from Kovo v0\.0\.5\. What was done .* is lost/,
          )
        }
        const one = await followFirst(pc.third, failed)
        assert.deepEqual([one.version, pc.opens('0.0.6')], ['0.0.6', true], about)
        // The version before both: one `--back` more, which asks first.
        let again = one.answer
        if (again === failed && third === 'a wait that ran out')
          again = await pc.third.json({ back: true })
        assert.match(again.data.message, /`[^`]* --back[^`]*` once more: it asks first/, about)
        const question = await pc.third.json({ back: true })
        assert.equal(question.status, 'needs_human', `${about}: ${question.data.message}`)
        assert.match(question.data.message, /v0\.0\.6 can open the database as it is, with nothing/)
        const both = await followFirst(pc.third, question)
        assert.deepEqual([both.version, pc.opens('0.0.5')], ['0.0.5', true], about)
        assert.equal(pc.name(), 'work of 0.0.5', about)
      }
})

test('after an update that never got to the database, a failed one names the version before both, which needs no copy from then', async t => {
  const pc = await threeVersions(t)
  for (const [unseen, updates] of Object.entries(UNSEEN))
    for (const changes of [true, false]) {
      const about = `${unseen}, 0.0.7 ${changes ? 'changes' : 'does not change'} the database`
      pc.reset(N - 2, N - 1, N)
      pc.work('work of 0.0.5', true)
      Object.assign(pc.docker, { sick: true, changes: false })
      await updates(pc.second)
      Object.assign(pc.docker, { on: false, changes })
      const failed = await pc.third.json()
      saysWhatIs(pc, failed, N - 2, about)
      const { version } = await followFirst(pc.third, failed)
      assert.deepEqual([version, pc.opens('0.0.5')], ['0.0.5', true], about)
      assert.equal(pc.name(), 'work of 0.0.5', about)
    }
})

test('a version that nobody saw work fails weeks after its update: going on with it comes first, and --back is named with what it loses', async t => {
  const pc = await threeVersions(t)
  for (const isSeen of [true, false])
    for (const stopFails of [false, true]) {
      pc.reset(N - 1, N, N)
      await pc.second.json({ wait: false })
      pc.work('work of 0.0.6', isSeen)
      Object.assign(pc.docker, { on: false, sick: true, stopFails })
      const failed = await pc.second.json()
      pc.docker.stopFails = false
      assert.deepEqual(commands(failed), [`kovo upgrade --dir ${pc.second.home} --json`])
      const { message } = failed.data
      assert.match(
        message,
        isSeen ? /This version has worked since/ : /This version may have worked/,
      )
      assert.match(message, /going on with it loses nothing.* --back.* since then is lost/)
      assert.equal(pc.name(), 'work of 0.0.6')
    }
})
