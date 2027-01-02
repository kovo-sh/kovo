/**
 * What the `tests/upgrade-*.test.mjs` suites share: a computer on which a copy of the CLI, stamped with a version, lies in the folder where
 * a way of installing puts it, and what these suites do with it. Docker is a fake, homes are temp dirs, and a request to anything but the
 * local server fails the test. The look at the database and the way back are the server's own, on a real database in a temp dir.
 */
import assert from 'node:assert/strict'
import {
  cpSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { inspect } from 'node:util'
import {
  changeStoreForm,
  goBack,
  lookAtStore,
  serverListens,
} from '../../src/server/storage/store-before-migration.ts'
import { openSqliteDatabase, STORE_SCHEMA_VERSION } from '../../src/server/storage/store-session.ts'
import { Store } from '../../src/server/store.ts'
import { killedAtWrite } from './killed-at-write.ts'

export const CLI = join(import.meta.dirname, '..', '..', 'packages', 'cli')
export const RAW = 'https://raw.githubusercontent.com/kovo-sh/kovo'
export const [RELEASE, RC] = ['0.0.9', '0.0.9-rc.1']
const URL_HERE = 'http://127.0.0.1:8000'
export const PLACED = '.kovo/cli'

/**
 * A computer with Kovo `version` in `folder`; `installRef`: from an installer older than the server pin, at that git ref. `onto`: another
 * version on that same computer, for the same Docker. `stack`: the Kovo home. `forms`: of the database, where a version has not the one of now.
 */
export async function computer(
  t,
  {
    folder,
    version,
    platform = 'linux',
    installRef = null,
    onto = null,
    forms = {},
    stack = 'stack',
  },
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
  const home = join(homedir, stack)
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

/**
 * `kovo-cli.json` as the published Kovo 0.0.6 leaves it, which writes no more than this into it, and keeps what is there. It came before
 * the installer, and before the record of the server that runs.
 */
export function ranFirst({ home, saved }) {
  const images = { kovoImage: 'ghcr.io/kovo-sh/kovo:v0.0.6' }
  const own = { tag: 'v0.0.6', port: 8000, bind: '127.0.0.1', project: 'kovo', cliVersion: '0.0.6' }
  const state = { ...saved(), ...images, workerImage: 'ghcr.io/kovo-sh/kovo-worker:v0.0.6', ...own }
  writeFileSync(join(home, 'kovo-cli.json'), JSON.stringify(state))
}

/** Kovo 0.0.8 ran on a database of the form before; then this one, 0.0.9, was installed. `ran`: what ran instead; `on`: the computer. */
export async function updated(t, { ran = pc => pc.ran('0.0.8'), ...on } = {}) {
  const pc = await computer(t, { folder: PLACED, version: RELEASE, ...on })
  ran(pc)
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
export const commands = ({ remediation }) => remediation.map(fix => fix.command).filter(Boolean)
export const EARLIER = `curl -fsSL ${RAW}/v0.0.8/install/install.sh | KOVO_INSTALL_REF=v0.0.8 sh -s -- --no-setup`

export const TOKEN = 'c0ffee'.repeat(11).slice(0, 64)
/** What Docker has of a server that ended with this error, as Node prints one that nobody caught. */
export const logOf = error => ({
  stdout: `  Open Kovo: http://127.0.0.1:8000/?bootstrap=${TOKEN}\n`,
  stderr:
    `Error: the link was http://127.0.0.1:8000/?bootstrap=${TOKEN}\n    at old (file:///app/a.ts:1:1)\n` +
    `file:///app/src/server/store.ts:328\n    throw it\n    ^\n\n${inspect(error)}\n\nNode.js v24.13.1\n`,
})

/** What a real change of the database says in its log: all lines, and those before its last step is over. */
export function wordsOf(t) {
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

export const LONG_AGO = new Date('2026-01-02T03:04:00Z')
/** An update to `form`, long before the one of the test, left its copy. Much was done in Kovo since. */
export function olderCopy(t, pc, form) {
  const path = join(pc.docker.data, 'kovo.sqlite')
  pc.sql(`UPDATE workspaces SET name = 'long ago'; PRAGMA user_version = ${form - 1}`)
  const client = openSqliteDatabase(path)
  const said = t.mock.method(console, 'error', () => {})
  changeStoreForm(client, path, [{ version: form, name: 'x', up() {} }])
  said.mock.restore()
  client.close()
  utimesSync(`${path}.form-${form - 1}`, LONG_AGO, LONG_AGO)
  pc.sql("UPDATE workspaces SET name = 'work of 0.0.8'")
}

const CUT_OFF = Symbol('cut off')
/** How a command ends that does not see its server healthy. Ctrl-C ends it in its wait. */
export const UNSEEN = {
  '--no-wait': (pc, flags) => pc.json({ ...flags, wait: false }),
  'Ctrl-C in the wait': async (pc, flags) => {
    const { promise, resolve } = Promise.withResolvers()
    const onWait = () => (resolve(CUT_OFF), new Promise(() => {}))
    assert.equal(await Promise.race([pc.json(flags, { onWait }), promise]), CUT_OFF)
    return null
  },
  'a wait that ran out': (pc, flags) => pc.json(flags),
}

/** Kovo 0.0.7 on a database; then 0.0.8 and 0.0.9 are installed on that computer. `reset` begins anew, with these forms. */
export async function threeVersions(t) {
  const forms = {}
  const of = async (version, onto = null) => {
    const pc = await computer(t, { folder: join(version, PLACED), version, onto, forms })
    const json = async (flags, more) =>
      JSON.parse((await pc.upgrade({ json: true, ...flags }, more)).stdout)
    return { ...pc, json }
  }
  const second = await of('0.0.8')
  const third = await of('0.0.9', second)
  const first = await of('0.0.7', second)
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
  second.ran('0.0.7')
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
    ;[forms['0.0.7'], forms['0.0.8'], forms['0.0.9']] = of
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

export const versionIn = line => /KOVO_INSTALL_REF=v(\S+)/.exec(line)?.[1]
export const linesIn = ({ data }) => [...data.message.matchAll(/`([^`]+)`/g)].map(match => match[1])
/** Runs the first line that an answer names, word for word, up to the version that it installs; after the yes that `--back` asks for. */
export async function followFirst(pc, answer) {
  // An error of `--back` names its lines only in its words.
  const [first] = [...commands(answer), ...linesIn(answer)]
  if (!/ --back /.test(`${first} `)) return { version: versionIn(first), answer }
  const isYes = / --yes /.test(first)
  return followFirst(pc, await pc.json({ back: true, ...(isYes ? { yes: true } : {}) }))
}

export const N = STORE_SCHEMA_VERSION
/** What is true of each answer about a failed 0.0.9, whatever was before. */
export function saysWhatIs(pc, { data: { message } }, formBefore, about) {
  assert.doesNotMatch(message, /there is no copy/i, about)
  const isChanged = pc.form() !== formBefore
  assert.equal(
    /The update changed Kovo's database/.test(message),
    isChanged,
    `${about}: ${message}`,
  )
}

export const HOUR = 3_600_000
