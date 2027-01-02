// @no-compile-cache: copies of the CLI, each at a path of its own, would leave 21,000 entries per run
/**
 * `kovo upgrade` moves the server to the version of the CLI that runs it. When the server has that version already, it does not
 * say "upgraded": it says which version runs, and names the one command that gets a newer Kovo for the way this one was installed.
 *
 * And an update can be taken back: every start of a new server looks at the database first, a failed one names what gets the user
 * back, and `kovo upgrade --back` does it. What a server says that refuses, is slow or dies in the change is here too.
 *
 * The computer, its fake Docker and the real database are those of helpers/upgrade-computer.mjs.
 * More of the way back: upgrade-way-back, upgrade-many-versions and upgrade-any-order.
 */
import assert from 'node:assert/strict'
import { readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { changeStoreForm } from '../src/server/storage/store-before-migration.ts'
import {
  openSqliteDatabase,
  SchemaDowngradeError,
  STORE_SCHEMA_VERSION,
} from '../src/server/storage/store-session.ts'
import { Store } from '../src/server/store.ts'
import {
  CLI,
  commands,
  computer,
  EARLIER,
  linesIn,
  logOf,
  olderCopy,
  PLACED,
  ranFirst,
  RAW,
  RC,
  RELEASE,
  threeVersions,
  TOKEN,
  updated,
  wordsOf,
} from './helpers/upgrade-computer.mjs'

const GLOBAL = 'lib/node_modules/@kovo-sh/cli'
const NPX = '_npx/0a1b/node_modules/@kovo-sh/cli'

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
  pc.ran('0.0.8')
  const { stdout } = await pc.upgrade({ json: true })
  const { data, remediation } = JSON.parse(stdout)
  assert.deepEqual([data.kind, data.from, data.tag], ['upgraded', 'v0.0.8', 'v0.0.9'])
  assert.equal(data.message, 'Kovo upgraded to v0.0.9.')
  assert.deepEqual(remediation, [])

  // The same call once more finds the server where it left it, and says so without a wait for its health.
  const again = JSON.parse((await pc.upgrade({ json: true, wait: false })).stdout).data
  assert.equal(again.kind, 'unchanged')
  assert.match(again.message, /Kovo is starting at v0\.0\.9, as before/)

  pc.ran('0.0.8')
  assert.match((await pc.upgrade()).stdout, /Upgraded Kovo to v0\.0\.9 \(from v0\.0\.8\)/)
})

test('an upgrade that finishes one that failed half way says "upgraded"', async t => {
  const pc = await computer(t, { folder: PLACED, version: RELEASE })
  pc.ran('0.0.8')
  pc.docker.upFails = true
  assert.equal(JSON.parse((await pc.upgrade({ json: true })).stdout).status, 'error')
  pc.docker.upFails = false
  assert.equal(JSON.parse((await pc.upgrade({ json: true })).stdout).data.kind, 'upgraded')
})

test('an install of one release says so and offers no command', async t => {
  const pc = await computer(t, { folder: PLACED, version: RELEASE, installRef: 'v0.0.9' })
  pc.ran(RELEASE)
  const { data, remediation } = JSON.parse((await pc.upgrade({ json: true })).stdout)
  assert.equal(data.kind, 'unchanged')
  assert.match(data.message, /this Kovo is pinned to release v0\.0\.9/)
  assert.deepEqual(remediation, [])
})

test('the help says what the command does, and sends nobody to a way of installing that may not be theirs', async t => {
  // `latest` is older than a prerelease: with its line an older server would open the newer database.
  for (const [version, channel] of [
    [RELEASE, 'latest'],
    [RC, 'next'],
  ])
    for (const platform of ['linux', 'win32']) {
      const pc = await computer(t, { folder: PLACED, version, platform })
      const { runCli } = await pc.load('cli.mjs')
      const help = async argv => {
        let stdout = ''
        const given = { platform, env: {}, stdout: text => (stdout += text) }
        assert.equal(await runCli(argv, given), 0)
        return stdout
      }
      const text = await help(['upgrade', '--help'])
      assert.match(text, /Move the server .* to the version of this CLI\./)
      assert.match(text, /names the command that gets a newer Kovo/)
      assert.doesNotMatch(text, /roll back/)
      const npx = platform === 'win32' ? 'npx.cmd' : 'npx'
      for (const said of [text, await help(['--help'])]) {
        assert.ok(said.includes(`${npx} @kovo-sh/cli@${channel} upgrade`), said)
        assert.match(said, /only when you\s+run Kovo with npx/i)
        assert.equal(said.match(/@kovo-sh\/cli@/g).length, 1, 'and no other line names npx')
      }
    }
})

test('the previous CLI rolls the server back; `--tag` of the newer one does not, and leaves the server as it is', async t => {
  const newer = await computer(t, { folder: PLACED, version: RELEASE })
  newer.ran(RELEASE)
  const before = newer.saved()
  const refused = JSON.parse((await newer.upgrade({ json: true, tag: 'v0.0.8' })).stdout)
  assert.equal(refused.status, 'error')
  assert.match(refused.data.message, /--tag v0\.0\.8 overrides the pin/)
  assert.deepEqual([newer.docker.starts, newer.saved()], [0, before])

  const previous = await computer(t, { folder: NPX, version: '0.0.8' })
  previous.ran(RELEASE)
  const { data } = JSON.parse((await previous.upgrade({ json: true })).stdout)
  assert.deepEqual(
    [data.kind, data.from, data.tag, previous.docker.starts],
    ['upgraded', 'v0.0.9', 'v0.0.8', 1],
  )

  for (const path of [join(CLI, 'README.md'), join(CLI, '..', '..', 'README.md')])
    assert.doesNotMatch(readFileSync(path, 'utf8'), /To roll back, run\s+`kovo upgrade --tag/)
})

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
    /There is no copy .*, so Kovo changed nothing\. The version before can open the database as it is\. To install Kovo v0\.0\.8, run/,
  )
  assert.deepEqual([pc.docker.stops, pc.name()], [1, 'before'])

  // This version once more: an update like the first one.
  assert.equal((await pc.json()).status, 'ok')
  assert.deepEqual(commands(await pc.json({ back: true, yes: true })).slice(0, 1), [EARLIER])
})

const npx = (version, platform = 'linux') =>
  `npx${platform === 'win32' ? '.cmd' : ''} @kovo-sh/cli@${version} up`
/** Goes back from a healthy update, and gives the answer after the yes. Every command that it names is in `named`. */
async function wentBack(t, on) {
  const pc = await updated(t, on)
  assert.equal((await pc.json()).data.kind, 'upgraded')
  const back = await pc.json({ back: true, yes: true })
  assert.deepEqual([back.status, pc.name()], ['ok', 'before'], back.data.message)
  return { pc, back, named: [...commands(back), ...linesIn(back)] }
}

/** With npx, a `kovo` line in an answer is printed as one of the newer Kovo (`which-kovo.mjs`). */
const startsNewer = line => /^kovo up\b/.test(line) || line.includes(RELEASE)

for (const platform of ['linux', 'win32'])
  for (const [how, folder, stack] of [
    ['with npx', NPX, 'stack'],
    ['in ~/.kovo/cli', PLACED, '.kovo'],
    ['in ~/.kovo/cli, with its server in another folder', PLACED, 'stack'],
  ])
    test(`0.0.6 was updated by a newer Kovo ${how} (${platform}): going back names it and the npx line that starts it, each time`, async t => {
      const { pc, back, named } = await wentBack(t, { folder, platform, stack, ran: ranFirst })
      const line = `${npx('0.0.6', platform)} --dir ${pc.home}`
      assert.deepEqual(commands(back), [line])
      assert.ok(back.data.message.includes(`To install Kovo v0.0.6, run \`${line}\``))
      assert.deepEqual(named.filter(startsNewer), [])
      // Only an installed one is still there for the next command, and an uninstall stops the server beside it alone.
      assert.equal(named.includes('kovo uninstall'), stack === '.kovo', back.data.message)
      assert.equal(/stays installed/.test(back.data.message), folder === PLACED)

      // 0.0.6 started, and was updated once more.
      ranFirst(pc)
      assert.equal((await pc.json()).data.kind, 'upgraded')
      assert.deepEqual(commands(await pc.json({ back: true, yes: true })), [line])
    })

test('a prerelease that has the installer comes back as it was installed', async t => {
  for (const version of ['0.0.7-rc.1', '0.0.7-rc.3'])
    for (const folder of [NPX, PLACED]) {
      const { pc, back } = await wentBack(t, { folder, ran: pc => pc.ran(version) })
      const installs = `curl -fsSL ${RAW}/v${version}/install/install.sh | KOVO_INSTALL_REF=v${version} sh -s -- --no-setup`
      const lines = {
        [NPX]: [`${npx(version)} --dir ${pc.home}`],
        [PLACED]: [installs, `kovo up --dir ${pc.home} --json`],
      }
      assert.deepEqual(commands(back), lines[folder])
      assert.doesNotMatch(back.data.message, /stays installed/)
    }
})

/** What 0.0.7-rc.1 and 0.0.7-rc.3 leave of an update from 0.0.6: nothing names it, and only rc.3 keeps the form of its database. */
const LEFT_BY = {
  '0.0.7-rc.1': {},
  '0.0.7-rc.3': { formerServers: { from: null, byForm: {} } },
}
test('0.0.6 was updated by a prerelease that did not write it down: the answer says what the user has to do, in no line of the newer one', async t => {
  for (const [version, left] of Object.entries(LEFT_BY))
    for (const [folder, platform, stack] of [
      [NPX, 'linux', 'stack'],
      [PLACED, 'linux', '.kovo'],
      [NPX, 'win32', 'stack'],
    ]) {
      const pc = await updated(t, { folder, platform, stack, ran: ranFirst })
      // The server of the prerelease changes the database, and this is how its command leaves its notes.
      new Store(pc.docker.data).close()
      pc.ran(version)
      pc.writeState(pc.home, left)
      const back = await pc.json({ back: true, yes: true })
      assert.deepEqual([back.status, pc.name()], ['ok', 'before'], back.data.message)
      const line = `${npx('<version>', platform)} --dir ${pc.home}`
      assert.match(back.data.message, /does not know which version that was: `docker image ls/)
      assert.ok(back.data.message.includes(line), back.data.message)
      assert.deepEqual(linesIn(back).filter(startsNewer), [])
      assert.equal(linesIn(back).includes('kovo uninstall'), folder === PLACED)
    }
})

test('a Kovo installed from git that does not know the version before asks for no version number: it can have been a commit', async t => {
  const pc = await updated(t, { installRef: 'main', ran: ranFirst })
  new Store(pc.docker.data).close()
  pc.ran('0.0.7-rc.1')
  pc.writeState(pc.home, {})
  const back = await pc.json({ back: true, yes: true })
  assert.match(back.data.message, /does not know which version that was: `docker image ls/)
  assert.ok(back.data.message.includes('Install the version you had before, then run `kovo up'))
  assert.doesNotMatch(back.data.message, /<version>/)
})

test('a failed update names --back only when it changed the database, also when it is tried again', async t => {
  const pc = await updated(t)
  Object.assign(pc.docker, { sick: true, changes: false })
  const same = await pc.json()
  assert.equal(same.status, 'error')
  assert.match(
    same.data.message,
    /did not change Kovo's database, so going back needs no more than the version before\. To install Kovo v0\.0\.8, run/,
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
  assert.match(readFileSync(pin, 'utf8'), /kovo:v0\.0\.8/)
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
    const { status, data, remediation } = await pc.json()
    assert.deepEqual([status, pc.docker.starts, pc.name()], ['error', starts, 'before'])
    assert.match(
      data.message,
      /did not become healthy .*The disk may be too full .* may need about \d+ MB, and about \d+ MB of that is missing on the disk with Kovo's data\. Until that is solved, you can use the version before again /,
    )
    assert.deepEqual(commands({ remediation }), [EARLIER, `kovo up --dir ${pc.home} --json`])
  }
  const up = await started(pc, UP)
  assert.deepEqual(up.inEnvelope, [EARLIER, `kovo up --dir ${pc.home} --json`])
  assert.match(up.said, /Inspect `kovo logs --service kovo`/)
  Object.assign(pc.docker, { room: size * 2.1, sick: false, changes: true, onStart: () => {} })
  assert.equal((await pc.json()).status, 'ok')
  assert.deepEqual([pc.saved().formerServers.from, pc.name()], [null, 'before'])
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
      assert.ok(said.startsWith(`Kovo's server did not start. ${error.message} Kovo stopped`), said)
      assert.equal(waited, 0, 'nobody waits for what cannot come')
      assert.deepEqual(pc.docker.stopped, [`${pc.saved().project}-kovo-1`])
      assert.ok(!`${stdout}${failed?.message}${failed?.hint}`.includes(TOKEN))
      const later = `An update of Kovo is not finished: its new server did not start. ${error.message} Once this is solved, \`kovo setup --json\` goes on. `
      assert.ok(refusedStart(pc.home, 'kovo setup --json').startsWith(later))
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

test('an update that the new server refuses names the line of the version before, which lost nothing; --back would only name it too', async t => {
  const [error] = await refusals(t)
  const installs = version =>
    `curl -fsSL ${RAW}/v${version}/install/install.sh | KOVO_INSTALL_REF=v${version} sh -s -- --no-setup`
  const global = version => `npm install -g @kovo-sh/cli@${version}`
  for (const [folder, version, isWhole, line] of [
    [NPX, '0.0.6', true, npx('0.0.6')],
    [NPX, '0.0.7-rc.1', true, npx('0.0.7-rc.1')],
    [NPX, '0.0.7-rc.3', true, npx('0.0.7-rc.3')],
    [PLACED, '0.0.6', true, npx('0.0.6')],
    [PLACED, '0.0.7-rc.1', false, installs('0.0.7-rc.1')],
    [PLACED, '0.0.7-rc.3', false, installs('0.0.7-rc.3')],
    [GLOBAL, '0.0.6', false, global('0.0.6')],
    [GLOBAL, '0.0.7-rc.1', false, global('0.0.7-rc.1')],
    [GLOBAL, '0.0.7-rc.3', false, global('0.0.7-rc.3')],
  ]) {
    const ran = version === '0.0.6' ? ranFirst : pc => pc.ran(version)
    const pc = await updated(t, { folder, ran })
    const dir = `--dir ${pc.home}`
    const lines = isWhole ? [`${line} ${dir}`] : [line, `kovo up ${dir} --json`]
    Object.assign(pc.docker, { sick: true, changes: false, says: logOf(error) })
    for (const command of [UPGRADE, UP]) {
      const about = `${version} in ${folder}, ${command}`
      const { said, answer, inEnvelope } = await started(pc, command)
      assert.deepEqual([answer[0], inEnvelope], ['error', lines], about)
      const back = `Until that is solved, you can use the version before again with nothing lost, because the update did not change Kovo's database. To install Kovo v${version}, run \`${lines[0]}\``
      const stopped = 'Kovo stopped the server, so that it does not try again and again.'
      const again = 'Once this is solved, run the same command again.'
      const start = `Kovo's server did not start. ${error.message} ${stopped} ${again} ${back}`
      assert.ok(said.startsWith(start), `${about}: ${said}`)
      const later = await status(pc)
      assert.ok(later.includes(`\`kovo setup --json\` goes on. ${back}`), `${about}: ${later}`)
      assert.ok(!`${said}${later}${JSON.stringify(pc.saved())}`.includes(TOKEN))
    }
    const asked = await pc.json({ back: true, yes: true })
    assert.equal(asked.status, 'error')
    assert.match(asked.data.message, /The version before can open the database as it is\./)
    assert.ok(asked.data.message.includes(`run \`${lines[0]}\``), asked.data.message)
    assert.equal(pc.name(), 'before')
  }
})

test('a refusal names the version before only after an update that left the database alone, and --back when that server may still run', async t => {
  const [error, , logged] = await refusals(t)
  const refuses = { sick: true, changes: false, says: logOf(error) }
  const plain = {
    said: `Kovo's server did not start. ${error.message}`,
    named: [],
    later: `Kovo is not running: its server did not start. ${error.message} Once this is solved, \`kovo setup --json\` goes on.`,
  }
  const pc = await updated(t)
  assert.equal((await pc.json()).status, 'ok')
  Object.assign(pc.docker, refuses)
  for (const command of [UPGRADE, UP]) {
    const { said, named } = await started(pc, command)
    assert.deepEqual({ said, named, later: await status(pc) }, plain, 'the same version')
  }

  const changed = await updated(t)
  Object.assign(changed.docker, { sick: true })
  await changed.json({ wait: false })
  Object.assign(changed.docker, refuses)
  const { said, named } = await started(changed, UPGRADE)
  assert.deepEqual([said, named], [plain.said, []], 'the version before could not open it')
  assert.doesNotMatch(await status(changed), /version before/)

  // Finished work is still in SQLite's log and does not fit into the file: the version before would refuse that too.
  const full = await updated(t)
  const path = join(full.docker.data, 'kovo.sqlite')
  const { size } = statSync(path)
  const client = openSqliteDatabase(path)
  t.after(() => client.close())
  client.exec(`PRAGMA wal_autocheckpoint = 0; CREATE TABLE more AS SELECT zeroblob(${size}) AS x`)
  const onStart = () => void (full.docker.room = 0)
  Object.assign(full.docker, { ...refuses, says: logOf(logged), onStart })
  const answer = await started(full, UPGRADE)
  assert.deepEqual(
    [answer.said, answer.named],
    [`Kovo's server did not start. ${logged.message}`, []],
  )
  const { message } = (await full.json({ back: true, yes: true })).data
  assert.match(
    message,
    /No version of Kovo opens the database as it is now before its disk has room/,
  )
  assert.ok(!message.includes(EARLIER), message)

  const runs = await updated(t)
  Object.assign(runs.docker, { ...refuses, stopFails: true })
  const still = await started(runs, UPGRADE)
  assert.deepEqual(still.named, [`kovo upgrade --back --dir ${runs.home} --json`])

  // On a full disk Docker may not start the look either.
  const unseen = await updated(t)
  Object.assign(unseen.docker, { ...refuses, lookFails: true })
  const blind = await started(unseen, UPGRADE)
  assert.equal(blind.named[0], EARLIER)
  assert.doesNotMatch(blind.said, /did not change/)
  assert.match(blind.said, /If that version cannot open the database, go on with this one: nothing/)
})

test('the question of --back names the disk, when an earlier version fits the database but not before its log does', async t => {
  const pc = await threeVersions(t)
  pc.reset(STORE_SCHEMA_VERSION - 1, STORE_SCHEMA_VERSION, STORE_SCHEMA_VERSION)
  for (const update of [pc.second, pc.third]) assert.equal((await update.json()).status, 'ok')
  const path = join(pc.docker.data, 'kovo.sqlite')
  const { size } = statSync(path)
  const client = openSqliteDatabase(path)
  t.after(() => client.close())
  client.exec(`PRAGMA wal_autocheckpoint = 0; CREATE TABLE more AS SELECT zeroblob(${size}) AS x`)
  pc.docker.room = 0
  const { status, data } = await pc.third.json({ back: true, force: true }, { serverUp: true })
  assert.equal(status, 'needs_human')
  assert.match(
    data.message,
    /can open the database as it is, with nothing lost\. \S.* No version of Kovo opens the database as it is now before its disk has room/,
  )
})

const UP = 'up'
const UPGRADE = 'upgrade'
/** One start with this command: what it says to do, and the commands it names. */
async function started(pc, command) {
  if (command === UPGRADE) {
    const { status: how, exitCode, data, remediation } = await pc.json()
    const named = commands({ remediation })
    return { said: data.message, named, inEnvelope: named, answer: [how, exitCode, data.next] }
  }
  const { error } = await pc.upgrade({}, { up: true })
  // What `kovo up --json` makes of it.
  const { onboardingCommand } = await pc.load('setup-envelope.mjs')
  const { createContext } = await pc.load('util.mjs')
  let stdout = ''
  const ctx = createContext({ env: {}, stdout: text => (stdout += text) })
  await onboardingCommand(ctx, { json: true }, UP, () => Promise.reject(error))
  const { status: how, exitCode, data, remediation } = JSON.parse(stdout)
  const inEnvelope = commands({ remediation })
  const answer = [how, exitCode, data.next]
  return { said: error.message, named: commands(error), inEnvelope, answer }
}
const status = pc => pc.upgrade({}, { status: true })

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
  assert.equal(pc.name(), 'work of 0.0.8', `after following: ${named.join(' ; ')}`)
  assert.equal(named[0]?.replace(/ --json$/, ''), EARLIER)

  // Who goes back all the same gets the same answer, and the old copy stays where it is.
  const back = await pc.json({ back: true, yes: true })
  assert.match(
    back.data.message,
    /the one of 2026-01-02 03:04 UTC is from an update before it, so Kovo only stopped its server\. The version before can open/,
  )
  assert.equal(pc.name(), 'work of 0.0.8')
})
