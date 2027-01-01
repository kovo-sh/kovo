// @no-compile-cache: about 100 copies of the CLI, each at a path of its own, left 30,000 entries per run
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
import fs, {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  truncateSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { inspect } from 'node:util'
import { rotateModelProviderKey } from '../src/server/runtime/llm/model-providers.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import {
  changeStoreForm,
  goBack,
  lookAtStore,
  serverListens,
} from '../src/server/storage/store-before-migration.ts'
import {
  openSqliteDatabase,
  SchemaDowngradeError,
  STORE_SCHEMA_VERSION,
} from '../src/server/storage/store-session.ts'
import { Store } from '../src/server/store.ts'
import { killedAtWrite } from './helpers/killed-at-write.ts'
import { publishedVersions } from './helpers/published-kovo.ts'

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
    /** The version of the image that the server's container has; null: the one that the stack files name. */
    ran: null,
    /** Before each of Docker's commands. */
    onCall: () => {},
    /** Before Kovo's answer. */
    onAnswer: () => {},
    /** Docker does not list the containers. */
    psFails: false,
    /** At which of its writes the next change of the database, or the next way back, is killed; null: at none. */
    killAt: null,
    /** Docker starts the server that was killed again by itself. */
    startsAgain: false,
    /** How far the clock of this computer is from the one of the machine on which Docker runs, in milliseconds. */
    clock: 0,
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
    if (action === 'back') {
      let back = null
      if (docker.killAt === null)
        try {
          return goBack(docker.data)
        } catch (error) {
          // As the program itself answers it.
          return { kind: 'failed', reason: error.message }
        }
      const isKilled = killedAtWrite(docker.killAt, () => void (back = goBack(docker.data)))
      docker.killAt = null
      return isKilled ? null : back
    }
    docker.looks.push(docker.on)
    return lookAtStore(docker.data, form(), () => docker.room)
  }
  const changeDatabase = () => {
    const { killAt } = docker
    docker.killAt = null
    if (form() === STORE_SCHEMA_VERSION && killAt === null) return new Store(docker.data).close()
    const path = join(docker.data, 'kovo.sqlite')
    const client = openSqliteDatabase(path)
    const change = () =>
      void changeStoreForm(client, path, [{ version: form(), name: 'x', up() {} }])
    if (killAt === null) change()
    else killedAtWrite(killAt, change)
    client.close()
  }
  let waited = 0
  const isAtWork = () => docker.on && docker.after === Infinity
  const runner = async (_command, args) => {
    docker.onCall()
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
    if (args[0] === 'ps' && docker.psFails) return { code: 1, stdout: '', stderr: 'no answer' }
    if (args[0] === 'ps') return ok(docker.serverUp || isAtWork() ? 'kovoid\n' : '')
    if (args.includes('ps')) return ok('kovoid\n')
    assert.ok(!args.includes('{{.SystemTime}}'), 'no answer about an update goes by a clock')
    if (args[0] === 'inspect') {
      // An image says the version of its tag, and the container the one of the image the stack files name.
      const tag = /:(v[^:]+)$/.exec(args.at(-1))?.[1] ?? docker.ran ?? readState(home).tag
      return ok(JSON.stringify({ 'org.opencontainers.image.version': tag }))
    }
    if (args.includes('run') && docker.lookFails) return { code: 1, stdout: '', stderr: 'no space' }
    if (args.includes('run') && docker.data !== null) {
      const said = onDatabase(args.at(-1))
      return said === null ? { code: 137, stdout: '', stderr: '' } : ok(`${JSON.stringify(said)}\n`)
    }
    if (args.includes('stop')) {
      docker.stops += 1
      return stop()
    }
    if (args.includes('up')) {
      if (docker.upFails) return { code: 1, stdout: '', stderr: 'no space' }
      // Compose leaves a container alone that runs already.
      if (isAtWork()) return ok()
      docker.on = true
      if (docker.ran !== null) docker.ran = readState(home).tag
      docker.restarts = 0
      docker.onStart()
      if (docker.data !== null && docker.changes) changeDatabase()
      if (docker.startsAgain) changeDatabase()
      docker.startsAgain = false
      docker.serverUp = !docker.sick
      if (docker.serverUp && docker.data !== null) {
        const client = openSqliteDatabase(join(docker.data, 'kovo.sqlite'))
        serverListens(client)
        client.close()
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
      now: () => Date.now() + docker.clock + waited,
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
      stdout: text => {
        docker.onAnswer()
        stdout += text
      },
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
  return { home, homedir, docker, upgrade, ran, saved, load, writeState }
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

/** This version signed an account in: its session has a field that the version before refuses. */
function signedInHere({ docker }) {
  const folder = join(docker.data, 'credentials')
  mkdirSync(folder, { recursive: true, mode: 0o700 })
  const path = join(folder, 'persona-0.v3.session')
  const session = { headers: {}, signedInAs: { issuer: 'https://idp.test', subject: 'ada' } }
  writeFileSync(path, JSON.stringify({ v: 3, session }), { mode: 0o600 })
  return () => 'signedInAs' in JSON.parse(readFileSync(path, 'utf8')).session
}

test('an update that changed the database and signed an account in again leaves both as the version before reads them', async t => {
  const pc = await updated(t)
  const isNewer = signedInHere(pc)
  assert.equal((await pc.json()).data.kind, 'upgraded')
  const question = await pc.json({ back: true })
  assert.deepEqual([question.status, isNewer()], ['needs_human', true])
  assert.equal((await pc.json({ back: true, yes: true })).status, 'ok')
  assert.deepEqual([pc.name(), isNewer()], ['before', false])
})

test('--back says before the yes that the key of the AI model has to be given again, and opens that step of setup', async t => {
  const key = { requestId: 'r', name: 'x', endpoint: 'https://llm.test/v1', protocol: 'responses' }
  const model = { ...key, model: 'm', priority: 100, enabled: true }
  /** A key that this version got first; one that it replaced; one that is as it was. */
  for (const [before, since] of [
    [null, 'key-since'],
    ['key-before', 'key-since'],
    ['key-before', null],
  ]) {
    const pc = await updated(t)
    const withStore = async action => {
      const store = new Store(pc.docker.data)
      await action(store)
      store.close()
    }
    const save = (store, key) =>
      saveModelProfile({ ...model, key }, store, { skipConnectionCheck: true })
    const rotate = (store, key) => {
      const [{ id }] = store.modelProviderRows.list()
      rotateModelProviderKey({ requestId: 'r', providerId: id, key }, store)
    }
    if (before) {
      await withStore(store => save(store, before))
      pc.sql(`PRAGMA user_version = ${STORE_SCHEMA_VERSION - 1}`)
      const copy = `kovo.sqlite.form-${STORE_SCHEMA_VERSION - 1}`
      rmSync(join(pc.docker.data, copy), { force: true })
    }
    assert.equal((await pc.json()).data.kind, 'upgraded')
    if (since) await withStore(store => (before ? rotate : save)(store, since))
    const state = await pc.load('setup-state.mjs')
    const at = '2026-12-31T00:00:00.000Z'
    const fresh = state.initialSetupState(0)
    const steps = state.SETUP_STEPS.map(step => [step, { status: 'done', at, details: {} }])
    const app = { kind: 'repo', path: '/apps/a' }
    state.saveSetupState(pc.home, { ...fresh, app, steps: Object.fromEntries(steps) })
    const next = () => state.nextStep(state.loadSetupState(pc.home, 0))

    const isGone = since !== null
    const question = await pc.json({ back: true })
    assert.equal(question.status, 'needs_human')
    const again = /You will have to give Kovo the key of your AI model again/
    assert.equal(again.test(question.data.message), isGone, question.data.message)
    assert.equal(next(), null, 'nothing is changed before the yes')
    const back = await pc.json({ back: true, yes: true })
    const setup = 'kovo setup --json'
    assert.deepEqual([back.status, next()], ['ok', isGone ? 'model_key' : null])
    assert.deepEqual(commands(back).slice(2), isGone ? [setup] : [], back.data.message)
    const notes = state.loadSetupState(pc.home, 0)
    assert.deepEqual([notes.app, notes.labBootedAt], [app, isGone ? at : undefined])
    assert.doesNotMatch(JSON.stringify([question, back]), /key-(before|since)/)
  }
})

const MODEL = {
  ...{ requestId: 'r', name: 'x', endpoint: 'https://llm.test/v1', protocol: 'responses' },
  ...{ model: 'm', priority: 100, enabled: true },
}
const AT = '2026-12-31T00:00:00.000Z'
const COPY = `kovo.sqlite.form-${STORE_SCHEMA_VERSION - 1}`
const AGAIN = /give Kovo the key of your AI model again/
const [FIRST] = publishedVersions()

async function withStore({ docker }, action) {
  const store = new Store(docker.data)
  await action(store)
  store.close()
}
const saveKey = (pc, key, more = {}) =>
  withStore(pc, store =>
    saveModelProfile({ ...MODEL, key, ...more }, store, { skipConnectionCheck: true }),
  )
/** The version before has its database as it is now, and no copy of it. */
function asBefore(pc) {
  pc.sql(`PRAGMA user_version = ${STORE_SCHEMA_VERSION - 1}`)
  rmSync(join(pc.docker.data, COPY), { force: true })
}
/** Setup is done, but for `more` of its notes. Gives what reads them. */
async function setUp(pc, { model_key, ...more } = {}) {
  const state = await pc.load('setup-state.mjs')
  const done = state.SETUP_STEPS.map(step => [step, { status: 'done', at: AT, details: {} }])
  const steps = { ...Object.fromEntries(done), ...(model_key ? { model_key } : {}) }
  const app = { kind: 'repo', path: '/apps/a' }
  state.saveSetupState(pc.home, { ...state.initialSetupState(0), app, steps, ...more })
  return () => state.loadSetupState(pc.home, 0)
}

/**
 * `action` is cut off right before its step number `at`: a command of Docker, a file that Kovo replaces in its home, or its answer. No
 * later step gets there either. False when it ended before that one.
 */
async function cutOffAt({ home, docker }, at, action) {
  let steps = 0
  let isCut = false
  const step = () => {
    steps += isCut ? 0 : 1
    isCut ||= steps === at
    if (isCut) throw new Error('cut off')
  }
  const { renameSync } = fs
  fs.renameSync = (from, to) => {
    if (String(to).startsWith(home)) step()
    renameSync(from, to)
  }
  syncBuiltinESMExports()
  Object.assign(docker, { onCall: step, onAnswer: step })
  try {
    await action().catch(error => assert.ok(isCut, error))
  } finally {
    fs.renameSync = renameSync
    syncBuiltinESMExports()
    Object.assign(docker, { onCall: () => {}, onAnswer: () => {} })
  }
  return isCut
}

/** Everything that the way back leaves and says, without what differs between two computers and two times. */
function leftBy({ home, homedir, docker }, answer) {
  const { updatedAt: _at, ...state } = JSON.parse(readFileSync(join(home, 'kovo-cli.json'), 'utf8'))
  const { telemetry: _took, ...said } = answer
  const credentials = join(docker.data, 'credentials')
  const session = readFileSync(join(credentials, 'persona-0.v3.session'), 'utf8')
  const notes = JSON.parse(readFileSync(join(home, 'setup-state.json'), 'utf8'))
  const data = [readdirSync(docker.data).toSorted(), readdirSync(credentials).length]
  const text = JSON.stringify({ said, state, session, notes, data }, null, 2)
  return text.replaceAll(homedir, '~').replace(/(newer-form-\d+)\.[\dTZ.-]+Z/g, '$1.at')
}

const EARLIER_ONE = `kovo.sqlite.newer-form-${STORE_SCHEMA_VERSION}.2099-01-01T00-00-00.000Z`
/** The same answer from a call that found the database back already: it does not know which one it took the place of. */
function withoutNewer(answer) {
  const message = answer.data.message
    .replace(' on 2026-01-02 03:04 UTC, before', ' before')
    .replace(/ The newer database stays .*, while Kovo runs: `[^`]+`\./, '')
    .replace(
      'This version would update the database again, so do not start it',
      'Do not start this version',
    )
  assert.doesNotMatch(message, /newer-form|newer database|\brm\b/)
  return { ...answer, data: { ...answer.data, message, kept: null } }
}

/**
 * The key of the AI model before the update and since. `says`: where the answer sends the user to give it again; null: nowhere. `isSecond`:
 * the copy of an earlier update is there too.
 */
const WAYS_BACK = {
  'a key from before the update': { earlier: 'key-before', says: null, isSecond: true },
  'a key that setup got since': { since: 'key-since', says: 'setup' },
  'a key that only the dashboard got since': {
    ...{ since: 'key-since', says: 'dashboard', isSecond: true },
    notes: {
      model_key: { status: 'skipped', at: AT, reason: 'later', command: 'kovo setup' },
      modelKeyChoice: 'skip',
    },
  },
  'a key whose file is lost': { since: 'key-since', isLost: true, says: 'setup' },
}
for (const [about, way] of Object.entries(WAYS_BACK))
  test(`--back is cut off before any of its steps, with ${about}: once more, it leaves and says the same, and names only its own newer database`, async t => {
    const { earlier, since, notes, isLost, says, isSecond = false } = way
    const form = STORE_SCHEMA_VERSION - 1
    const pc = await updated(t)
    if (earlier) await saveKey(pc, earlier)
    if (isSecond) {
      olderCopy(t, pc, form)
      const byForm = { [form - 1]: { kind: 'release', tag: 'v0.0.5' } }
      pc.writeState(pc.home, { formerServers: { from: null, byForm } })
    }
    pc.sql("UPDATE workspaces SET name = 'before'")
    asBefore(pc)
    assert.equal((await pc.json()).data.kind, 'upgraded')
    if (since) await saveKey(pc, since)
    const credentials = join(pc.docker.data, 'credentials')
    for (const name of isLost ? readdirSync(credentials) : [])
      if (/^model-[0-9a-f-]+$/.test(name)) rmSync(join(credentials, name))
    signedInHere(pc)
    utimesSync(join(pc.docker.data, COPY), LONG_AGO, LONG_AGO)
    // One that an earlier way back left, when the clock was ahead.
    cpSync(join(pc.docker.data, 'kovo.sqlite'), join(pc.docker.data, EARLIER_ONE))
    const signInFailure = { stage: 'key_check', reason: 'no', at: AT, provider: 'deepinfra' }
    await setUp(pc, { signInFailure, ...notes })
    const before = mkdtempSync(join(tmpdir(), 'kovo-before-back-'))
    t.after(() => rmSync(before, { recursive: true, force: true }))
    const copyAll = (from, to) => cpSync(from, to, { recursive: true, preserveTimestamps: true })
    const folders = { home: pc.home, data: pc.docker.data }
    for (const [name, folder] of Object.entries(folders)) copyAll(folder, join(before, name))
    const asUpdated = () => {
      for (const [name, folder] of Object.entries(folders)) {
        rmSync(folder, { recursive: true })
        copyAll(join(before, name), folder)
      }
      pc.docker.on = true
    }
    const back = () => pc.json({ back: true, yes: true })
    const { loadSetupState } = await FIRST.load('packages/cli/src/setup-state.mjs')
    assert.throws(() => loadSetupState(pc.home, 0), /signInFailure/, 'else this tests nothing')
    const answer = await back()
    const left = leftBy(pc, answer)
    const { message } = answer.data
    assert.equal(answer.status, 'ok', message)
    assert.match(message, /as it was on 2026-01-02 03:04 UTC, .* The newer/)
    assert.notEqual(answer.data.kept, EARLIER_ONE)
    assert.ok(message.includes(answer.data.kept), message)
    assert.equal(AGAIN.test(message), says !== null, message)
    assert.equal(/`kovo setup` asks for it/.test(message), says === 'setup', message)
    assert.equal(/in the dashboard, under/.test(message), says === 'dashboard', message)
    assert.equal(commands(answer).includes('kovo setup --json'), says === 'setup')
    assert.equal(/once more: it asks first/.test(message), isSecond, message)

    const unnamed = leftBy(pc, withoutNewer(answer))
    const cuts = { before: 0, after: 0 }
    for (let at = 1; ; at += 1) {
      asUpdated()
      if (!(await cutOffAt(pc, at, back))) break
      const isBack = lookAtStore(pc.docker.data).form === form
      cuts[isBack ? 'after' : 'before'] += 1
      assert.equal(leftBy(pc, await back()), isBack ? unnamed : left, `cut off before step ${at}`)
      assert.equal(pc.name(), 'before', `cut off before step ${at}`)
      loadSetupState(pc.home, 0)
    }
    assert.ok(cuts.before > 3 && cuts.after > 3, inspect(cuts))
  })

test('Docker does not list the labs, so --back is asked for once more: that answer too says that the key is needed', async t => {
  const pc = await updated(t)
  assert.equal((await pc.json()).data.kind, 'upgraded')
  await saveKey(pc, 'key-since')
  const notes = await setUp(pc)
  const isOpen = () => notes().steps.model_key.status === 'pending'
  pc.docker.onCall = () => (pc.docker.psFails = isOpen())
  const first = await pc.json({ back: true, yes: true })
  assert.equal(first.status, 'error')
  assert.match(first.data.message, /Go back once more/)
  assert.deepEqual([pc.name(), isOpen()], ['before', true])
  Object.assign(pc.docker, { onCall: () => {}, psFails: false })
  const again = await pc.json({ back: true, yes: true })
  assert.equal(again.status, 'ok', again.data.message)
  assert.match(again.data.message, AGAIN)
  assert.ok(commands(again).includes('kovo setup --json'), commands(again).join(' ; '))
})

test('a model that is switched off has its key all the same: --back does not say that it is gone', async t => {
  for (const isOnSince of [false, true]) {
    const pc = await updated(t)
    await saveKey(pc, 'key-before', { enabled: false })
    asBefore(pc)
    assert.equal((await pc.json()).data.kind, 'upgraded')
    if (isOnSince)
      await withStore(pc, store => {
        const [{ id }] = store.modelProfileRows.list()
        return saveModelProfile({ ...MODEL, key: '', id }, store, { skipConnectionCheck: true })
      })
    const notes = await setUp(pc)
    const question = await pc.json({ back: true })
    const back = await pc.json({ back: true, yes: true })
    assert.deepEqual([question.status, back.status], ['needs_human', 'ok'])
    for (const { data } of [question, back]) assert.doesNotMatch(data.message, AGAIN)
    assert.equal(notes().steps.model_key.status, 'done')
  }
})

test('the key of a model that is on was replaced: --back says so, whether the other model with a key is on or off', async t => {
  for (const enabled of [false, true]) {
    const pc = await updated(t)
    await saveKey(pc, 'key-of-on')
    await saveKey(pc, 'key-of-other', { name: 'y', endpoint: 'https://other.test/v1', enabled })
    asBefore(pc)
    assert.equal((await pc.json()).data.kind, 'upgraded')
    await withStore(pc, store => {
      const { id } = store.modelProviderRows.list().find(row => row.endpoint === MODEL.endpoint)
      rotateModelProviderKey({ requestId: 'r', providerId: id, key: 'key-since' }, store)
    })
    const notes = await setUp(pc)
    const question = await pc.json({ back: true })
    const back = await pc.json({ back: true, yes: true })
    assert.deepEqual([question.status, back.status], ['needs_human', 'ok'])
    for (const { data } of [question, back]) assert.match(data.message, AGAIN)
    assert.equal(notes().steps.model_key.status, 'pending')
  }
})

/** One model of setup's own and one that the user added in the dashboard, both on; `whose` key was replaced since the update. */
async function twoModels(t, whose) {
  const pc = await updated(t)
  const other = { name: 'mine', endpoint: 'https://other.test/v1' }
  await saveKey(pc, 'key-of-setup')
  await saveKey(pc, 'key-of-dashboard', other)
  asBefore(pc)
  assert.equal((await pc.json()).data.kind, 'upgraded')
  let profileId
  await withStore(pc, store => {
    for (const { id, endpoint } of store.modelProviderRows.list()) {
      const isOwn = endpoint === MODEL.endpoint
      if (isOwn) profileId = store.modelProfileRows.list().find(row => row.providerId === id).id
      if (whose === 'both' || isOwn === (whose === 'setup'))
        rotateModelProviderKey({ requestId: 'r', providerId: id, key: 'key-since' }, store)
    }
  })
  return { pc, profileId }
}
const IN_DASHBOARD = /in the dashboard, under Settings > Providers/

for (const whose of ['dashboard', 'setup'])
  test(`of two models only the key of the one from ${whose} was replaced: --back keeps setup's step while its key is there, also when it is cut off before any step`, async t => {
    const isOwnThere = whose === 'dashboard'
    const { pc, profileId } = await twoModels(t, whose)
    const details = { source: 'oauth', profileId }
    const step = { status: 'done', at: AT, details }
    const notes = await setUp(pc, { model_key: step })
    const question = await pc.json({ back: true })
    assert.equal(question.status, 'needs_human')
    assert.match(question.data.message, AGAIN)
    assert.equal(IN_DASHBOARD.test(question.data.message), isOwnThere, question.data.message)
    signedInHere(pc)
    const before = mkdtempSync(join(tmpdir(), 'kovo-before-back-'))
    t.after(() => rmSync(before, { recursive: true, force: true }))
    const folders = { home: pc.home, data: pc.docker.data }
    const copyAll = (from, to) => cpSync(from, to, { recursive: true, preserveTimestamps: true })
    for (const [name, folder] of Object.entries(folders)) copyAll(folder, join(before, name))
    const asUpdated = () => {
      for (const [name, folder] of Object.entries(folders)) {
        rmSync(folder, { recursive: true })
        copyAll(join(before, name), folder)
      }
      pc.docker.on = true
    }
    const back = () => pc.json({ back: true, yes: true })
    const ofKey = ({ data }) => data.message.slice(data.message.indexOf('Then give'))
    const whole = ofKey(await back())
    assert.match(whole, AGAIN)
    assert.match(whole, IN_DASHBOARD)
    assert.equal(/`kovo setup` asks for it/.test(whole), !isOwnThere, whole)
    let at = 1
    for (; ; at += 1) {
      asUpdated()
      if (!(await cutOffAt(pc, at, back))) break
      const answer = await back()
      assert.equal(answer.status, 'ok', answer.data.message)
      assert.equal(ofKey(answer), whole, `cut off before step ${at}`)
      assert.equal(commands(answer).includes('kovo setup --json'), !isOwnThere)
      assert.deepEqual(notes().steps.model_key, isOwnThere ? step : { status: 'pending' })
    }
    assert.ok(at > 8, `${at} steps`)
  })

test("setup's own key was replaced, or nothing tells whose key it saved: setup asks for one, and the answer names the dashboard for another model", async t => {
  for (const [whose, isKnown] of [
    ['setup', true],
    ['both', true],
    ['dashboard', false],
  ]) {
    const { pc, profileId } = await twoModels(t, whose)
    const details = isKnown ? { profileId } : {}
    const notes = await setUp(pc, { model_key: { status: 'done', at: AT, details } })
    const question = await pc.json({ back: true })
    const back = await pc.json({ back: true, yes: true })
    assert.deepEqual([question.status, back.status], ['needs_human', 'ok'])
    for (const { data } of [question, back]) assert.match(data.message, AGAIN)
    assert.match(back.data.message, /once that version runs, `kovo setup` asks for it/)
    assert.equal(IN_DASHBOARD.test(back.data.message), whose !== 'both', back.data.message)
    assert.ok(commands(back).includes('kovo setup --json'))
    assert.equal(notes().steps.model_key.status, 'pending')
  }
})

/** Every file below `folder` with its bytes, its rights and the time of its last write. */
const bytesIn = folder =>
  Object.fromEntries(
    readdirSync(folder, { recursive: true })
      .filter(name => statSync(join(folder, name)).isFile())
      .toSorted()
      .map(name => {
        const { mode, mtimeMs } = statSync(join(folder, name))
        return [name, [readFileSync(join(folder, name)).toString('base64'), mode, mtimeMs]]
      }),
  )

/** From here on the disk of `folder` has room for so many bytes of new files. One that takes the place of another frees nothing. */
function withRoom(t, folder, bytes) {
  const { writeFileSync: write } = fs
  const room = { bytes }
  const undo = () => {
    fs.writeFileSync = write
    syncBuiltinESMExports()
  }
  fs.writeFileSync = (file, data, ...more) => {
    // Only the files that are made with a descriptor: those are written for good.
    if (typeof file === 'number') {
      const size = Buffer.byteLength(data)
      if (size > room.bytes) {
        write(file, String(data).slice(0, room.bytes), ...more)
        throw Object.assign(new Error('ENOSPC: no space left on device, write'), { code: 'ENOSPC' })
      }
      room.bytes -= size
    }
    return write(file, data, ...more)
  }
  syncBuiltinESMExports()
  t.after(undo)
  return { room, undo }
}

test('the disk is too full for the files of the accounts: --back says how much room it needs and that nothing was changed, and goes back once there is room', async t => {
  const pc = await updated(t)
  const isNewer = signedInHere(pc)
  const credentials = join(pc.docker.data, 'credentials')
  // Two more accounts, with what their apps keep in the browser.
  const sizes = [2_500_000, 1_200_000]
  for (const [i, size] of sizes.entries()) {
    const origins = [{ localStorage: { notes: 'x'.repeat(size) } }]
    const session = { headers: {}, origins, signedInAs: { issuer: 'i', subject: 's' } }
    const path = join(credentials, `persona-${i + 1}.v3.session`)
    writeFileSync(path, JSON.stringify({ v: 3, session }), { mode: 0o600 })
  }
  assert.equal((await pc.json()).data.kind, 'upgraded')
  pc.sql("UPDATE workspaces SET name = 'since'")
  const before = bytesIn(pc.docker.data)
  // The first files fit, and the last one does not.
  const { room, undo } = withRoom(t, pc.docker.data, 3_000_000)
  const refused = await pc.json({ back: true, yes: true })
  assert.equal(refused.status, 'error')
  const { message } = refused.data
  const start = `kovo up --dir ${pc.home}`
  assert.match(message, /^Kovo did not go back: The disk with Kovo's data is too full/)
  assert.match(message, /Nothing was changed: the database and the files are as before\./)
  assert.ok(
    message.includes(`The server is stopped, and \`${start}\` starts this version`),
    message,
  )
  assert.equal(pc.docker.on, false)
  assert.deepEqual(bytesIn(pc.docker.data), before)
  const named = Number(/needs about ([\d.]+) MB of free space/.exec(message)?.[1]) * 1e6
  const needed = sizes.reduce((sum, size) => sum + size, 0)
  assert.ok(named > needed && named < needed * 1.2, message)

  room.bytes = named
  const back = await pc.json({ back: true, yes: true })
  undo()
  assert.equal(back.status, 'ok', back.data.message)
  assert.deepEqual([pc.name(), isNewer()], ['before', false])
})

test('nobody ever gave Kovo a key: neither the question of --back nor its answer speaks of one, also on a second try', async t => {
  const pc = await updated(t)
  assert.equal((await pc.json()).data.kind, 'upgraded')
  const open = Object.fromEntries(
    ['model_key', 'app', 'lab_boot', 'ready'].map(step => [step, { status: 'pending' }]),
  )
  const state = await pc.load('setup-state.mjs')
  const notes = (await setUp(pc))()
  state.saveSetupState(pc.home, { ...notes, steps: { ...notes.steps, ...open } })
  const question = await pc.json({ back: true })
  assert.equal(question.status, 'needs_human')
  // Cut off right after the database is back.
  pc.docker.onCall = () => (pc.docker.psFails = pc.name() === 'before' && !pc.docker.on)
  pc.sql("UPDATE workspaces SET name = 'since'")
  const first = await pc.json({ back: true, yes: true })
  assert.match(first.data.message, /Go back once more/)
  Object.assign(pc.docker, { onCall: () => {}, psFails: false })
  const back = await pc.json({ back: true, yes: true })
  assert.equal(back.status, 'ok', back.data.message)
  for (const { data } of [question, first, back])
    assert.doesNotMatch(data.message, /key of your AI/)
  assert.ok(!commands(back).includes('kovo setup --json'))
})

test('the clock was ahead at an earlier way back: the answer names the newer database of this one', async t => {
  const pc = await updated(t)
  assert.equal((await pc.json()).data.kind, 'upgraded')
  const ahead = `kovo.sqlite.newer-form-${STORE_SCHEMA_VERSION}.2099-01-01T00-00-00.000Z`
  cpSync(join(pc.docker.data, 'kovo.sqlite'), join(pc.docker.data, ahead))
  pc.sql("UPDATE workspaces SET name = 'this time'")
  const back = await pc.json({ back: true, yes: true })
  assert.equal(back.status, 'ok', back.data.message)
  const kept = openSqliteDatabase(join(pc.docker.data, back.data.kept))
  const [{ name }] = kept.prepare('SELECT name FROM workspaces').all()
  kept.close()
  assert.equal(name, 'this time', back.data.message)
  assert.ok(!back.data.message.includes(ahead))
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
  const first = await of('0.0.5', second)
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
  const calm = {
    ...{
      on: false,
      sick: false,
      changes: true,
      says: null,
      after: 0,
      killAt: null,
      startsAgain: false,
    },
    ...{ onStop: () => {}, onStart: () => {} },
  }
  const reset = (...of) => {
    for (const [to, from] of folders) {
      rmSync(to, { recursive: true, force: true })
      cpSync(from, to, { recursive: true })
    }
    ;[forms['0.0.5'], forms['0.0.6'], forms['0.0.7']] = of
    sql(`PRAGMA user_version = ${of[0]}`)
    Object.assign(docker, calm, { log: [], ran: null })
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
  return { docker, first, second, third, reset, name, form, opens, work, sql, path, folders }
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

test('a version that comes back after a later one was taken back changed the database all the same: --back names what the version before it needs', async t => {
  const pc = await threeVersions(t)
  for (const [last, isTwice] of [
    [N, false],
    [N - 1, false],
    [N - 1, true],
  ]) {
    const about = `0.0.7 has form ${last}${isTwice ? ', and 0.0.6 came back from it once more' : ''}`
    pc.reset(N - 2, N - 1, last)
    assert.equal((await pc.second.json()).status, 'ok')
    pc.docker.sick = true
    await pc.third.json()
    // The user installs 0.0.6 again without `--back` where that is enough, and tries 0.0.7 once more.
    if (isTwice) {
      pc.docker.sick = false
      assert.equal((await pc.second.json()).status, 'ok')
      pc.docker.sick = true
      await pc.third.json()
    }
    await pc.third.json({ back: true, yes: true })
    pc.docker.sick = false
    assert.equal((await pc.second.json()).status, 'ok')
    assert.equal(pc.form(), N - 1, about)

    const question = await pc.second.json({ back: true })
    assert.equal(question.status, 'needs_human', about)
    const { message } = question.data
    assert.match(message, /before the update from Kovo v0\.0\.5/, about)
    assert.doesNotMatch(message, /did not change Kovo's database/, about)
    const { version } = await followFirst(pc.second, question)
    assert.ok(pc.opens(version), `${about}: ${version} does not open it: ${message}`)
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

test('an update whose start Docker failed never ran: the one after it leads to the version before both', async t => {
  const pc = await threeVersions(t)
  for (const worked of [true, false]) {
    pc.reset(N - 1, N, N)
    // `docker compose up` fails before it touches the server of 0.0.5, which goes on.
    Object.assign(pc.docker, { ran: 'v0.0.5', on: true, upFails: true })
    const second = await pc.second.json({ force: true }, { serverUp: worked })
    assert.equal(second.status, 'error')
    assert.equal(pc.second.saved().server.pinned.tag, 'v0.0.5')
    Object.assign(pc.docker, { upFails: false, sick: true })
    const failed = await pc.third.json({ force: true }, { serverUp: worked })
    const { version, answer } = await followFirst(pc.third, failed)
    assert.equal(version, '0.0.5', answer.data.message)
    assert.doesNotMatch(answer.data.message, /v0\.0\.6/)
    assert.equal(pc.third.saved().servers[0].known, worked ? 'worked' : 'opened')
  }
})

test('nobody could look at the database before an update: the forms of the servers before it tell that the update changed it', async t => {
  const now = Date.now()
  t.mock.timers.enable({ apis: ['Date'], now })
  const pc = await threeVersions(t)
  for (const ahead of [0, 3])
    for (const changes of [true, false])
      for (const tries of [1, 2]) {
        const about = `${changes ? 'changed' : 'not changed'}, ${tries} tries, ${ahead} hours ahead`
        pc.reset(N - 2, N - 1, N)
        // This computer is a day ahead of the one on which Docker runs, and that one was ahead until after the first update.
        pc.docker.clock = 24 * HOUR
        t.mock.timers.setTime(now + ahead * HOUR)
        await pc.second.json({ wait: false })
        pc.work('work of 0.0.6', true)
        t.mock.timers.setTime(now)
        Object.assign(pc.docker, { on: false, lookFails: true, sick: true, changes })
        pc.docker.onStart = () => void (pc.docker.lookFails = false)
        pc.docker.upFails = tries === 2
        let failed = await pc.third.json()
        Object.assign(pc.docker, { lookFails: false, upFails: false })
        if (tries === 2) failed = await pc.third.json()
        pc.docker.onStart = () => {}
        saysWhatIs(pc, failed, N - 1, about)
        const { version } = await followFirst(pc.third, failed)
        assert.deepEqual([version, pc.name()], ['0.0.6', 'work of 0.0.6'], about)
        assert.ok(pc.opens(version), about)
      }
  Object.assign(pc.docker, { clock: 0 })
})

test('nobody knows the pin of the server before: no version is named for it, and the answer says how to find it', async t => {
  const pc = await threeVersions(t)
  pc.reset(N - 1, N, N)
  // As a Kovo from before the server pin left it: a tag, and no verified server.
  pc.second.writeState(pc.second.home, { server: null })
  Object.assign(pc.docker, { sick: true, changes: false })
  await pc.second.json()
  pc.docker.on = false
  const failed = await pc.third.json()
  assert.doesNotMatch(failed.data.message, /To install/)
  assert.match(failed.data.message, /Kovo does not know which version that was: `docker image ls /)
  assert.deepEqual(commands(failed), ['docker image ls ghcr.io/kovo-sh/kovo'])
})

test('the records tell which servers ran, also with an older Kovo in between, which writes none', async t => {
  const pc = await computer(t, { folder: PLACED, version: RELEASE })
  const { withStartOf } = await pc.load('server-worked.mjs')
  const pin = version => ({ kind: 'release', tag: `v${version}` })
  const look = { kind: 'database', form: 8, reads: 9, copy: null, older: null }
  const nobody = () => false
  const ran = (state, seen = {}) =>
    withStartOf(state, pin(RELEASE), { look, healthy: nobody, ...seen }).map(
      ({ pin: { tag }, reads, form, known }) => [tag, reads, form, known].join(' '),
    )
  const own = `v${RELEASE} 9 8 started`
  const at = version => ({ tag: `v${version}`, server: { pinned: pin(version) } })
  const record = (version, rest) => ({
    pin: pin(version),
    reads: 8,
    form: 7,
    known: 'started',
    ...rest,
  })
  const five = { 8: pin('0.0.5') }

  assert.deepEqual(ran(at('0.0.5')), ['v0.0.5 8  opened', own])
  assert.deepEqual(ran({ ...at('0.0.5'), worked: pin('0.0.5') })[0], 'v0.0.5 8  worked')
  assert.deepEqual(ran({ ...at('0.0.6'), formerServers: { from: 7, byForm: five } }), [
    'v0.0.5 8 8 opened',
    'v0.0.6   started',
    own,
  ])
  // Cut off in its start: only the tag is there.
  assert.deepEqual(ran({ tag: 'v0.0.6', server: { pinned: pin('0.0.5') } }), [
    'v0.0.5 8  opened',
    'v0.0.6   started',
    own,
  ])
  // Two releases whose server never ran leave nothing behind, and one that the database knows of stays.
  // One of today's has no time, and an older one did.
  const servers = [record('0.0.5', { at: 5 }), record('0.0.6', { reads: 9, form: 8 })]
  const cut = { tag: 'v0.0.6', server: { pinned: pin('0.0.5') }, servers }
  assert.deepEqual(ran(cut), ['v0.0.5 8 7 opened', own])
  assert.deepEqual(ran(cut, { look: { ...look, form: 9 } }).slice(0, 2), [
    'v0.0.5 8 7 opened',
    'v0.0.6 9 8 opened',
  ])
  assert.deepEqual(ran({ ...at('0.0.5'), servers }, { healthy: () => true }), [
    'v0.0.6 9 8 started',
    'v0.0.5 8 7 worked',
    own,
  ])
})

const HOUR = 3_600_000
/**
 * What is done with 0.0.5, 0.0.6 and 0.0.7, and what has to be true at the end. `step` stands at each point where the clock of Docker's
 * computer can be set, and so does each start of a server, between the look of the command and the change of the database.
 */
const CLOCK_CASES = {
  'a failed 0.0.7 after a healthy 0.0.6 finds the copy that it made': async (pc, step) => {
    await usedFor(pc, pc.second, step)
    pc.docker.sick = true
    const failed = await pc.third.json()
    step()
    saysWhatIs(pc, failed, N - 1, failed.data.message)
    assert.doesNotMatch(failed.data.message, /worked since/)
    assert.equal((await followFirst(pc.third, failed)).version, '0.0.6')
    assert.deepEqual([pc.form(), pc.name()], [N - 1, 'work of 0.0.6'])
  },
  '--back from a healthy 0.0.7 keeps the work of 0.0.6': async (pc, step) => {
    // Without the row that tells of it, the copy from before 0.0.6 is still there.
    await usedFor(pc, pc.second, step, false)
    assert.equal((await pc.third.json()).status, 'ok')
    step()
    pc.work('work of 0.0.7', true)
    step()
    const back = await pc.third.json({ back: true, yes: true })
    assert.match(back.data.message, /KOVO_INSTALL_REF=v0\.0\.6/)
    assert.deepEqual([pc.form(), pc.name()], [N - 1, 'work of 0.0.6'])
  },
  'a first start that fails has not worked, whatever was done before it, also at a second try':
    async (pc, step) => {
      await usedFor(pc, pc.second, step)
      pc.docker.sick = true
      for (const tries of [1, 2]) {
        const failed = await pc.third.json()
        step()
        assert.match(failed.data.message, /To go back, run/, `${tries}`)
        assert.doesNotMatch(failed.data.message, /worked since/, `${tries}`)
        // Docker starts the server of this version again by itself, and it fails again.
        pc.docker.on = false
      }
    },
  'a version that has worked, and that nobody saw, has': async (pc, step) => {
    await pc.second.json({ wait: false })
    step()
    pc.docker.sick = true
    assert.match((await pc.second.json()).data.message, /This version may have worked since/)
    step()
    pc.work('work of 0.0.6', true)
    step()
    assert.match((await pc.second.json()).data.message, /This version has worked since/)
  },
  'nobody has looked, and nobody knows the version before: --back finds the copy': async (
    pc,
    step,
  ) => {
    pc.second.writeState(pc.second.home, { server: null })
    pc.work('work of 0.0.5', true)
    step()
    pc.docker.lookFails = true
    await pc.second.json({ wait: false })
    pc.docker.lookFails = false
    step()
    const back = await pc.second.json({ back: true, yes: true })
    assert.equal(back.status, 'ok', back.data.message)
    assert.deepEqual([pc.form(), pc.name()], [N - 2, 'work of 0.0.5'])
  },
}
/** An update that works, and work in Kovo after it; `isSeen`: as in `work`. */
async function usedFor(pc, kovo, step, isSeen = true) {
  assert.equal((await kovo.json()).status, 'ok')
  step()
  pc.work('work of 0.0.6', isSeen)
  step()
}

test('the clock of Docker is set back or ahead at any point of an update: what Kovo says stays true, and no work is lost', async t => {
  const now = Date.now()
  t.mock.timers.enable({ apis: ['Date'], now })
  t.mock.method(console, 'error', () => {})
  const pc = await threeVersions(t)
  for (const [what, steps] of Object.entries(CLOCK_CASES)) {
    let points = 1
    for (let at = 0; at < points; at += 1)
      for (const by of [-3 * HOUR, 3 * HOUR]) {
        t.mock.timers.setTime(now)
        pc.reset(N - 2, N - 1, N)
        let point = 0
        const step = () => {
          t.mock.timers.tick(60_000)
          if (point === at) t.mock.timers.setTime(Date.now() + by)
          point += 1
        }
        pc.docker.onStart = step
        await steps(pc, step).catch(error => {
          throw new Error(`${what}, ${by / HOUR} hours at point ${at}`, { cause: error })
        })
        points = point
      }
    assert.ok(points > 2, what)
  }
})

/** Numbers from 0 to 1 that are the same for the same seed (mulberry32). */
function drawn(seed) {
  let state = seed
  return () => {
    state = (state + 0x6d2b79f5) | 0
    let t = Math.imul(state ^ (state >>> 15), 1 | state)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32
  }
}

/** A fault of the disk in a file: in all of it but the first page, in all of it, or its second half is gone. The time stays. */
function damage(file, how) {
  const { size, atime, mtime } = statSync(file)
  if (how === 'cut') truncateSync(file, Math.floor(size / 2))
  else {
    const from = how === 'pages' ? 4096 : 0
    writeFileSync(file, readFileSync(file).fill(0xff, from))
  }
  utimesSync(file, atime, mtime)
}

/**
 * One computer with Kovo 0.0.5, on which 0.0.6 and then 0.0.7 are started in a drawn order of what can happen, and then any of the three
 * again, up to four times. Between those the user goes back with Kovo, puts a backup of the database back by hand, or a copy gets damaged.
 * `is` is what is true there, whatever Kovo says. After each start that did not work, the user follows the first line that the answer
 * names; then the computer is put back to before that, and goes on.
 */
async function drawOrder(t, pc, seed, count) {
  const random = drawn(seed)
  const one = (...of) => of[Math.floor(random() * of.length)]
  const { docker } = pc
  /** The clock of the computer on which Docker runs is set, ahead or back. The one of this computer goes on. */
  const jump = () => {
    const by = Math.floor((random() - 0.5) * 200 * HOUR)
    t.mock.timers.setTime(Date.now() + by)
    docker.clock -= by
  }
  const pass = () => {
    t.mock.timers.tick(HOUR + Math.floor(random() * 50 * HOUR))
    jump()
  }
  const forms = { '0.0.5': N - 5 }
  forms['0.0.6'] = forms['0.0.5'] + one(0, 1)
  forms['0.0.7'] = forms['0.0.6'] + one(0, 1)
  pc.reset(...Object.values(forms))
  const isKnown = one(true, true, true, false)
  const ranAs = pc.second.saved()
  // As a Kovo from before the server pin left it, or one that saw its server healthy.
  if (!isKnown) pc.second.writeState(pc.second.home, { server: null })
  else if (one(true, false)) pc.second.writeState(pc.second.home, { worked: ranAs.server.pinned })
  // What an older Kovo wrote of the updates before: nothing, one that it took for open and that is long over, or the server itself.
  const pinOf = version => ({ kind: 'release', tag: `v${version}` })
  const old = one(
    null,
    { from: N - 6, byForm: { [N - 6]: pinOf('0.0.4') } },
    { from: null, byForm: { [N - 6]: pinOf('0.0.4'), [N - 5]: pinOf('0.0.5') }, ranLast: null },
  )
  if (isKnown && old !== null) pc.second.writeState(pc.second.home, { formerServers: old })
  Object.assign(docker, { ran: 'v0.0.5', on: one(true, false), clock: one(-9, 0, 9) * HOUR })
  docker.onCall = () => one(true, false, false) && jump()
  const kovos = { '0.0.5': pc.first, '0.0.6': pc.second, '0.0.7': pc.third }
  const is = {
    healthy: docker.on,
    begun: ['0.0.5'],
    /**
     * The starts of a version over another one that nobody took back. `before`: the database right before the last one that could change it;
     * null: not one. `isBlind`: nobody could look then.
     */
    starts: [{ version: '0.0.5', before: null, isBlind: false }],
    get before() {
      return is.starts.at(-1).before
    },
    get isBlind() {
      return is.starts.at(-1).isBlind || is.isStale
    },
    /** Nobody looked after a database was put back by hand: Kovo goes by what it saw before that. */
    get isStale() {
      return is.wasBlind && is.wasReplaced
    },
    seen: [],
    served: ['0.0.5'],
    worked: ['0.0.5'],
    backups: [],
    /** At any start: then a server can have no form on record. */
    wasBlind: false,
    /** The version that the last way back named. */
    advised: null,
  }
  const steps = [`forms ${Object.values(forms)}, ${isKnown ? '' : 'pin unknown, '}on ${docker.on}`]
  const records = () => {
    const { tag, server, servers = [] } = pc.second.saved()
    const text = servers.map(run => `${run.pin.tag} ${run.form}>${run.reads} ${run.known}`)
    return `records ${text.join(', ')}; tried ${tag}, started ${server?.pinned.tag}`
  }
  const about = answer =>
    `order ${seed}: ${steps.join('; ')}\n${answer?.data.message}\n${records()}`
  const work = who => {
    if (!is.healthy || !one(true, false)) return
    pass()
    pc.sql(`UPDATE workspaces SET name = name || ', ${who}'`)
    if (one(true, false)) {
      const row = `'${who} ${Date.now()}', id, '', '{}', ${Date.now()}`
      pc.sql(`INSERT INTO operations SELECT ${row} FROM workspaces`)
      is.worked.push(who)
    }
    steps.push(`work of ${who}`)
  }
  const more = () => ({ serverUp: docker.on && is.healthy })
  const copies = () => {
    const look = lookAtStore(docker.data)
    return [look.copy, look.older].filter(Boolean)
  }
  const when = at => `${new Date(at).toISOString().slice(0, 16).replace('T', ' ')} UTC`

  /** Every sentence of an answer about the failed `version` is true. */
  const isTrue = (version, answer) => {
    const { message } = answer.data
    const holds = (pattern, fact) => {
      const said = [...message.matchAll(pattern)]
      for (const match of said) assert.ok(fact(...match.slice(1)), `${match[0]}\n${about(answer)}`)
      return said.length > 0
    }
    // Where nobody could look, and a database was put back by hand too, its form can be taken for the one of another version.
    const isOf = (copy, tag) => copy.form === forms[tag.slice(1)] || is.isStale
    const isChanged =
      !is.isReplaced &&
      is.starts.at(-1).version === version &&
      is.before !== null &&
      pc.form() !== is.before.form
    // A backup of the form of this version is from after its change.
    holds(
      /The update changed Kovo's database/g,
      () => isChanged || ((is.isReplaced || is.isStale) && pc.form() === forms[version]),
    )
    holds(
      /The update (?:did not change|has not changed) Kovo's database/g,
      () => is.isStale || !isChanged,
    )
    holds(/This start (?:did not change|has not changed)/g, () => pc.form() === is.formAtStart)
    holds(/This update did not change Kovo's database/g, () => is.isStale || !isChanged)
    holds(/there is no copy (?:of an older|from before)/gi, () => copies().length === 0)
    holds(/copy of (\S+ \S+ UTC), from before the update, is damaged/g, at =>
      copies().some(copy => when(copy.madeAt) === at && copy.since === 'unknown'),
    )
    holds(
      /The version before can open the database as it is|going back needs no more than the version before/g,
      () => !isKnown || is.begun.some(other => other !== version && pc.opens(other)),
    )
    holds(
      /Kovo knows no other version that ran here and can open/g,
      () =>
        !is.begun.some(other => other !== version && forms[other] === pc.form()) ||
        is.wasBlind ||
        is.wasReplaced ||
        !isKnown,
    )
    holds(/There is no copy from this update to go back to/g, () => is.isStale || !isChanged)
    holds(/Kovo stopped the new server|only stopped its server/g, () => !docker.on)
    holds(/Kovo (v\S+) can open the database as it is, with nothing lost/g, tag =>
      pc.opens(tag.slice(1)),
    )
    holds(/the (?:copy|one) of (\S+ \S+ UTC)/g, at =>
      copies().some(copy => when(copy.madeAt) === at),
    )
    holds(/copy of (\S+ \S+ UTC), from before the update from Kovo (v\S+?)\. /g, (at, tag) =>
      copies().some(copy => when(copy.madeAt) === at && isOf(copy, tag)),
    )
    holds(
      /back as it was on (\S+ \S+ UTC), before the update(?: from Kovo (v\S+?))?\. /g,
      (at, tag) =>
        copies().some(copy => when(copy.madeAt) === at && (tag === undefined || isOf(copy, tag))),
    )
    holds(
      /Kovo (v\S+) was started after that one, and Kovo did not see whether it worked/g,
      tag =>
        tag !== `v${version}` && is.begun.includes(tag.slice(1)) && !is.seen.includes(tag.slice(1)),
    )
    holds(
      /Kovo (v\S+) was started after that one, and Kovo could not see whether it opens/g,
      tag => tag !== `v${version}` && is.begun.includes(tag.slice(1)) && is.wasBlind,
    )
    holds(/This version has worked since/g, () => is.worked.includes(version))
    holds(/This version may have worked since/g, () => is.served.includes(version))
    for (const [, tag] of message.matchAll(/KOVO_INSTALL_REF=v(\S+)/g))
      assert.ok(
        is.begun.includes(tag) || (tag === '0.0.4' && is.wasBlind && old !== null),
        `it never ran: ${tag}\n${about(answer)}`,
      )
    if (
      holds(
        /could not see (?:how its database is|whether this update)/g,
        () => docker.lookFails || is.isBlind,
      )
    )
      count.unseen += 1
    if (/changed nothing/.test(message)) assert.equal(docker.on, docker.wasOn, about(answer))
  }

  const theirs = () => is.begun.find(version => forms[version] === pc.form())
  /** The user does what the answer names first, and what that names, up to a version that opens the database. */
  const follow = async (version, kovo, failed, isTold) => {
    let answer = failed
    const [form, name] = [pc.form(), pc.name()]
    // Who was not told to go back, or only if another version does not open it, gives up what was done after the copy.
    let mayLose = !isTold
    docker.killAt = one(null, null, 1, 2, 3, 4)
    for (;;) {
      const [first] = [...commands(answer), ...linesIn(answer)]
      if (first === undefined && /go on with this version/.test(answer.data.message)) {
        assert.ok(pc.opens(version), about(answer))
        count.stays += 1
        break
      }
      assert.ok(first !== undefined, `nothing is named\n${about(answer)}`)
      if (/ --back /.test(`${first} `)) {
        docker.wasOn = docker.on
        const isKill = docker.killAt !== null
        const said = await kovo.json(
          { back: true, force: true, ...(/ --yes /.test(first) ? { yes: true } : {}) },
          more(),
        )
        steps.push(`--back: ${said.data.message}`)
        if (isKill && docker.killAt === null && /did not go back/.test(said.data.message)) {
          // The user asks once more.
          count.killedBack += 1
          continue
        }
        answer = said
        if (answer.status !== 'ok') isTrue(version, answer)
        continue
      }
      const to = versionIn(first)
      const isUnknown = / image ls /.test(`${first} `)
      if (isUnknown) {
        // A version that was taken back has no record, also when the user put back a database of its form by hand.
        assert.ok(!isKnown || is.wasReplaced, about(answer))
        assert.match(answer.data.message, /does not know which version/)
        count.unknown += 1
      }
      const leadsTo = to ?? (isUnknown ? (isKnown || is.wasReplaced ? theirs() : '0.0.5') : version)
      if (to === undefined && !isUnknown) {
        const isItself =
          /This is Kovo \S+, which fits|going on with this version loses nothing: `kovo up/.test(
            answer.data.message,
          )
        assert.match(first, isItself ? /^kovo up --/ : /^kovo upgrade --/, about(answer))
      }
      if (!pc.opens(leadsTo)) {
        // Nobody could look: the answer says what to do then.
        const [, then] =
          /If that version cannot open the database, run `([^`]+)`/.exec(answer.data.message) ??
          (/Only if that version cannot open the database, go back/.test(answer.data.message)
            ? [0, commands(answer).at(-1)]
            : [])
        if (/cannot open the database, go on with this one/.test(answer.data.message)) {
          assert.ok(is.isBlind && pc.opens(version), about(answer))
          count.second += 1
          break
        }
        assert.ok(then !== undefined && is.isBlind, `${leadsTo} does not open it\n${about(answer)}`)
        count.second += 1
        mayLose = true
        answer = { data: { message: `\`${then}\`` }, remediation: [] }
        continue
      }
      break
    }
    docker.killAt = null
    count.followed += 1
    const isLost = pc.name() !== name && !(mayLose && pc.form() < form)
    if (!is.isLate && is.before !== null && is.starts.at(-1).version === version)
      assert.ok(pc.name().startsWith(is.before.name), `earlier work is lost\n${about(answer)}`)
    assert.ok(!isLost, `work is lost\n${pc.name()}; ${name}\n${about(answer)}`)
  }

  /** What `--back` says first of a version that works: true, and if it is a version, one that opens the database. */
  const asks = async (version, kovo) => {
    copyAll(keep)
    const { on } = docker
    Object.assign(docker, { lookFails: false, wasOn: on })
    const question = await kovo.json({ back: true, force: true }, more())
    steps.push(`question: ${question.data.message}`)
    isTrue(version, question)
    const [first = ''] = [...commands(question), ...linesIn(question)]
    const to = versionIn(first)
    const isDoubted =
      is.isBlind && /[Ii]f that version cannot open the database/.test(question.data.message)
    if (to !== undefined && !isDoubted)
      assert.ok(pc.opens(to), `${to} does not open it\n${about(question)}`)
    if (/ image ls /.test(first) && !isDoubted)
      assert.ok(!isKnown && pc.opens('0.0.5'), about(question))
    steps.pop()
    count.asked += 1
    docker.on = on
    copyAll(keep.map(([from, to]) => [to, from]))
  }

  /** A version that changed the database works, and the user goes back all the same: only what was done since its update is lost. */
  const takesBack = async (version, kovo) => {
    if (is.before === null || pc.form() === is.before.form) return
    // A later update can have removed the copy of a version that comes back, and a fault of the disk can be in it.
    const [copy] = copies()
    if (is.isLate && (copy?.form !== is.before.form || copy.since === 'unknown')) return
    // Then Kovo goes by the form from before the backup, and leaves the database as it is.
    if (is.isStale) return
    copyAll(keep)
    const { on } = docker
    docker.lookFails = false
    const back = await kovo.json({ back: true, yes: true, force: true }, more())
    assert.equal(back.status, 'ok', about(back))
    assert.deepEqual([pc.form(), pc.name()], [is.before.form, is.before.name], about(back))
    count.back += 1
    docker.on = on
    copyAll(keep.map(([from, to]) => [to, from]))
  }

  const keep = pc.folders.map(([folder]) => [folder, `${folder}-kept`])
  const copyAll = pairs => {
    for (const [from, to] of pairs) {
      rmSync(to, { recursive: true, force: true })
      cpSync(from, to, { recursive: true, preserveTimestamps: true })
    }
  }
  const listens = () => {
    const client = openSqliteDatabase(pc.path)
    serverListens(client)
    client.close()
  }
  const stops = () => (Object.assign(docker, { on: false }), (is.healthy = false))
  const spoil = () => {
    const copy = one(...copies())
    if (copy === undefined) return
    const how = one('pages', 'all', 'cut')
    damage(join(docker.data, copy.file), how)
    is.isLate = true
    steps.push(`the copy of form ${copy.form} is damaged: ${how}`)
    count.damaged += 1
  }
  /** What the user, or the disk, does between two starts. */
  const between = async () => {
    const what = one('nothing', 'back', 'back', 'by hand', 'damage')
    if (what === 'damage') spoil()
    if (what === 'by hand' && is.backups.length > 0) {
      const backup = one(...is.backups)
      stops()
      for (const end of ['', '-wal', '-shm']) rmSync(`${pc.path}${end}`, { force: true })
      cpSync(backup.file, pc.path, { preserveTimestamps: one(true, false) })
      steps.push(`a backup of form ${backup.form} is put back by hand`)
      is.isReplaced = is.wasReplaced = true
      count.byHand += 1
    }
    if (what !== 'back') return
    const version = is.begun.at(-1)
    for (const killAt of one([null], [null], [1, null], [2, null], [3, null], [4, null])) {
      Object.assign(docker, { lookFails: false, killAt, wasOn: docker.on })
      const back = await kovos[version].json({ back: true, yes: true, force: true }, more())
      const isKilled = killAt !== null && docker.killAt === null
      docker.killAt = null
      steps.push(`${version} --back --yes${isKilled ? ', killed' : ''}: ${back.data.message}`)
      if (!docker.on) is.healthy = false
      if (back.status !== 'ok' && !isKilled) isTrue(version, back)
      const isBack = back.status === 'ok' || /once more: it asks first/.test(back.data.message)
      if (!isBack) continue
      if (is.starts.at(-1).version === version && is.starts.length > 1) is.starts.pop()
      is.advised = versionIn(commands(back)[0] ?? '') ?? null
      if (is.advised !== null) assert.ok(pc.opens(is.advised), about(back))
      count.wentBack += 1
      return
    }
  }

  const rounds = one(2, 3, 4, 5, 6)
  for (let round = 0; round < rounds; round += 1) {
    work(is.begun.at(-1))
    if (round > 1) {
      is.isLate = true
      await between()
    }
    if (one(true, false)) {
      const file = join(dirname(docker.data), `backup-${is.backups.length}.sqlite`)
      assert.ok(!existsSync(`${pc.path}-wal`))
      cpSync(pc.path, file, { preserveTimestamps: true })
      is.backups.push({ file, form: pc.form() })
    }
    const fitting = Object.keys(kovos).filter(version => pc.opens(version))
    const version =
      ['0.0.6', '0.0.7'][round] ??
      (fitting.includes(is.advised) && one(true, false) ? is.advised : one(...fitting))
    is.advised = null
    const kovo = kovos[version]
    const tries = one(1, 2)
    for (let i = 0; i < tries; i += 1) {
      if (one(true, false)) stops()
      pass()
      const isLastOne = round === rounds - 1 && i === tries - 1
      const ends = one(...(isLastOne ? [] : ['works', 'works']), 'before', 'in', 'after', 'killed')
      const upFails = one(true, false, false, false)
      const unseen = upFails ? 'wait' : one('wait', '--no-wait', 'Ctrl-C in the wait')
      const look = one('well', 'well', 'fails before', 'fails')
      const killAt = ends === 'killed' ? 1 + Math.floor(random() * 12) : null
      steps.push(
        `${version}: ${ends}${killAt ?? ''}, ${unseen}, look ${look}${upFails ? ', up fails' : ''}, on ${docker.on}`,
      )
      if (is.healthy && docker.ran === `v${version}`) is.seen.push(version)
      const before = { form: pc.form(), name: pc.name() }
      is.formAtStart = before.form
      const isQuiet = { stdout: '', stderr: '' }
      Object.assign(docker, { upFails, lookFails: look !== 'well' })
      // Ctrl-C comes before the server is healthy, also when it gets so later.
      Object.assign(docker, {
        sick: ends !== 'works' || unseen === 'Ctrl-C in the wait',
        changes: ends === 'works' || ends === 'after' || ends === 'killed',
        says: null,
        after: 0,
        startsAgain: ends === 'killed' && one(true, false),
      })
      docker.onStart = () => {
        docker.killAt = killAt
        count.killed += killAt === null ? 0 : 1
        const last = is.starts.at(-1)
        const isBlind = look !== 'well'
        is.wasBlind ||= isBlind
        if (last.version !== version) {
          is.starts.push({ version, before, isBlind })
        } else if (
          before.form !== forms[version] &&
          (is.isReplaced || last.before?.form !== before.form)
        )
          Object.assign(last, { before, isBlind })
        is.isReplaced = false
        if (is.begun.at(-1) !== version) {
          is.begun.push(version)
          is.starts.at(-1).isBlind ||= isBlind
          // What is said of a version is about its last start.
          is.seen = is.seen.filter(seen => seen !== version)
        }
        docker.lookFails = look === 'fails'
        if (ends !== 'in' || forms[version] === before.form) return
        const client = openSqliteDatabase(pc.path)
        const up = () => assert.fail('a crash')
        assert.throws(() =>
          changeStoreForm(client, pc.path, [{ version: forms[version], name: 'x', up }]),
        )
        client.close()
      }
      const starts = UNSEEN[unseen] ?? ((to, flags) => to.json(flags, more()))
      let failed = await starts(
        {
          ...kovo,
          json: (flags, given) => kovo.json({ force: true, ...flags }, { ...more(), ...given }),
        },
        {},
      )
      const hasBegun = !upFails
      if (hasBegun) is.healthy = ends === 'works'
      Object.assign(docker, { upFails: false, onStart: () => {}, says: isQuiet })
      Object.assign(docker, { killAt: null, startsAgain: false })
      if (ends === 'works' && hasBegun) {
        // It listens after the command was cut off.
        if (unseen === 'Ctrl-C in the wait') listens()
        is.served.push(version)
        await asks(version, kovo)
        await takesBack(version, kovo)
        if (unseen === 'wait') {
          assert.equal(failed.status, 'ok', about(failed))
          is.seen.push(version)
          break
        }
        work(version)
        continue
      }
      count.failures += 1
      const wasOn = docker.on
      copyAll(keep)
      // Whoever did not wait, and whose Docker failed, asks for the way back.
      const isAnswer = unseen === 'wait' && hasBegun
      // A start that fails after the version has worked is no failed update.
      if (
        isAnswer &&
        commands(failed).length === 0 &&
        !/Kovo's database/.test(failed.data.message)
      ) {
        count.worked += 1
        assert.equal(failed.status, 'error', about(failed))
        assert.ok(is.served.includes(version) && pc.opens(version), about(failed))
        assert.doesNotMatch(failed.data.message, /--back|the version before/, about(failed))
        continue
      }
      assert.ok(is.isLate || !isAnswer || is.seen.at(-1) !== version, about(failed))
      if (isAnswer) {
        assert.equal(failed.status, 'error', about(failed))
        isTrue(version, failed)
      } else failed = { data: { message: '`kovo upgrade --back --dir x`' }, remediation: [] }
      docker.lookFails = false
      const held = { healthy: is.healthy, steps: steps.length }
      if (isAnswer && one(true, false, false, false)) spoil()
      await follow(version, kovo, failed, isAnswer)
      steps.length = held.steps
      is.healthy = held.healthy
      docker.on = wasOn
      copyAll(keep.map(([from, to]) => [to, from]))
    }
  }
}

test('in any order of what can go wrong in two updates, with a clock that is set ahead and back at any time, the first line that a failed one names leads to a version that opens the database, and no earlier work is lost', async t => {
  const first = Number(process.env.KOVO_UPDATE_ORDER_FIRST ?? 1)
  const orders = Number(process.env.KOVO_UPDATE_ORDERS ?? 40)
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() })
  t.mock.method(console, 'error', () => {})
  const pc = await threeVersions(t)
  const count = { failures: 0, followed: 0, second: 0, unseen: 0, unknown: 0, worked: 0, back: 0 }
  Object.assign(count, { asked: 0, stays: 0, wentBack: 0, byHand: 0, damaged: 0, killed: 0 })
  Object.assign(count, { killedBack: 0 })
  const wrong = []
  for (let seed = first; seed < first + orders; seed += 1)
    await drawOrder(t, pc, seed, count).catch(error => wrong.push(error))
  t.diagnostic(JSON.stringify({ orders, ...count, wrong: wrong.length }))
  assert.equal(
    wrong.length,
    0,
    wrong
      .slice(0, 5)
      .map(error => error.stack)
      .join('\n\n'),
  )
})
