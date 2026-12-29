/**
 * The guide an agent reads belongs to the Kovo that is installed: `kovo status --json` and every message that names a guide page
 * name its command. Where there is no `kovo guide` (the user's WSL system, an install without its guide) it is an address: of
 * the installed commit, or the tag of a release, never `main`, whose pages can be newer.
 * (`cli-installer.test.ts` runs the real installer and compares what it prints with these.)
 * Also runs the example server of the page on writing a stand-in. Hermetic: temp copies of the CLI, 127.0.0.1 only.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { setTimeout } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { addGuide } from './helpers/cli-guide.ts'
import { spawnAsync, startForTest } from './helpers/spawn-async.ts'

const ROOT = resolve(import.meta.dirname, '..')
const CLI = join(ROOT, 'packages', 'cli')
const RAW = 'https://raw.githubusercontent.com/kovo-sh/kovo'
const RELEASE = `v${JSON.parse(readFileSync(join(CLI, 'package.json'), 'utf8')).version}`
const COMMIT = 'a'.repeat(40)
const NEWEST = 'b'.repeat(40)
const OLDER = 'c'.repeat(40)
const exact = { kind: 'exact', imageTag: `sha-${COMMIT}` }

/** What the installers write beside the CLI (`null`: npm put a release there), and the version whose guide fits. */
const INSTALLS = {
  'an install that skipped newer commits': {
    record: {
      ref: 'main',
      commit: COMMIT,
      server: exact,
      behind: { newestCommit: NEWEST, skipped: 2 },
    },
    version: COMMIT,
  },
  'a release': { record: null, version: RELEASE },
  'a branch without a server image of its own': {
    record: {
      ref: 'agents/some-branch',
      commit: COMMIT,
      server: { kind: 'nearest_image', imageTag: `sha-${OLDER}`, imageCommit: OLDER },
    },
    version: COMMIT,
  },
  'an install whose commit nobody recorded': {
    record: { ref: 'some-branch', commit: '' },
    version: 'some-branch',
  },
}

const temp = t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-guide-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** A copy of the CLI, installed the way `record` says. */
function installed(t, record) {
  const root = temp(t)
  const [cli, home] = [join(root, 'cli'), join(root, 'home')]
  cpSync(CLI, cli, { recursive: true })
  mkdirSync(home)
  if (record !== null) writeFileSync(join(cli, 'install.json'), JSON.stringify(record))
  const env = {
    PATH: process.env.PATH,
    HOME: home,
    USERPROFILE: home,
    KOVO_HOME: join(home, '.kovo'),
  }
  return {
    cli,
    load: name => import(pathToFileURL(join(cli, 'src', name)).href),
    run: async (...args) => {
      const res = await spawnAsync(t, process.execPath, [join(cli, 'bin', 'kovo.mjs'), ...args], {
        cwd: home,
        env,
        signal: t.signal,
      })
      assert.match(res.stdout, /^\{.*\}\n$/, res.stderr)
      return JSON.parse(res.stdout)
    },
  }
}

for (const [name, { record, version }] of Object.entries(INSTALLS)) {
  test(`${name}: an address is one of ${version.slice(0, 12)}, every other message names the command`, async t => {
    const kovo = installed(t, record)
    const { labBootFixes } = await kovo.load('setup-job-report.mjs')
    const [labFile] = labBootFixes({ kind: 'lab_file_missing', path: '.kovo/lab.compose.yml' })
    assert.match(labFile.text, /`kovo guide lab-file`/)

    // Kovo is not in that system yet, so the agent starts there from the page on the web.
    const { placeRefusal } = await kovo.load('folder-place.mjs')
    const { hint } = placeRefusal({ kind: 'wsl', distro: 'Ubuntu', path: '/home/x' })
    assert.ok(hint.includes(` ${RAW}/${version}/docs/llms-install.md `), hint)

    // This copy of the CLI was made without the guide.
    const lost = await kovo.run('guide', '--json')
    assert.equal(lost.status, 'error')
    assert.ok(
      lost.remediation[0].message.includes(` ${RAW}/${version}/docs/llms-install/guide.md;`),
      lost.remediation[0].message,
    )
  })
}

test('only the answer an agent in a new session starts from names the guide, and says who reads it', async t => {
  const kovo = installed(t, INSTALLS['an install that skipped newer commits'].record)
  const { data, warnings } = await kovo.run('status', '--json')
  assert.match(data.guide.command, /kovo guide$/)
  assert.match(data.guide.when, /If you have, go on without opening it again\./)
  assert.doesNotMatch(warnings.find(w => w.code === 'install_behind').message, /guide/)
  // A refused option stops setup before any step touches this computer.
  const refused = await kovo.run('setup', '--restart-now', '--restart-later', '--json')
  assert.equal(refused.status, 'usage')
  assert.equal(refused.data.guide, undefined)

  // An agent that waits for work in progress asks status again and again.
  const { withGuide } = await kovo.load('guide.mjs')
  const said = withGuide((_status, _message, answer) => answer)
  assert.equal(said('ok', 'Working.', { next: { kind: 'running' } }).guide, undefined)
  assert.deepEqual(said('ok', 'Next.', { next: { kind: 'run' } }).guide, {
    ...data.guide,
    command: 'kovo guide',
  })
})

test('a damaged install record is one plain error, and the guide still opens', async t => {
  const kovo = installed(t, null)
  addGuide(kovo.cli)
  writeFileSync(join(kovo.cli, 'install.json'), '{')
  const envelope = await kovo.run('status', '--json')
  assert.equal(envelope.status, 'error')
  assert.match(envelope.data.message, /install record .* is malformed/)
  assert.equal(envelope.data.guide, undefined)
  assert.equal((await kovo.run('guide', '--json')).status, 'ok')
})

test('no message of the CLI links to the guide on main', () => {
  // A link split over source lines reads as one: join the string pieces first.
  const joined = text => text.replace(/['"`]\s*\+\s*['"`]/g, '')
  const onMain = /kovo-sh\/kovo\/(?:(?:blob|raw|tree)\/)?(?:refs\/heads\/)?main\/docs\//
  assert.match(joined(`'${RAW}/' +\n  'main/docs/llms-install.md'`), onMain)
  const files = readdirSync(join(CLI, 'src'), { recursive: true }).filter(file =>
    file.endsWith('.mjs'),
  )
  assert.ok(files.length > 100, 'the sources were found')
  for (const file of files) {
    const text = joined(readFileSync(join(CLI, 'src', file), 'utf8'))
    assert.doesNotMatch(text, onMain, file)
    // One place makes the address, so a new message cannot get it wrong.
    if (file !== 'version.mjs')
      assert.doesNotMatch(text, /https:[^\s'"`]*\/docs\/llms-install/, file)
  }
})

test('both installers print the command, and for an older Kovo the address of its commit or release', () => {
  const posix = readFileSync(join(ROOT, 'install', 'install.sh'), 'utf8')
  const win = readFileSync(join(ROOT, 'install', 'install.ps1'), 'utf8')
  assert.ok(
    posix.includes(
      'if [ -n "$REF" ]; then GUIDE_REF="$COMMIT"; else GUIDE_REF="$REINSTALL_REF"; fi',
    ),
  )
  assert.ok(win.includes('$guideRef = if ($ref) { $commit } else { $reinstallRef }'))
  assert.ok(
    posix.includes(
      'say "    https://raw.githubusercontent.com/${GITHUB_REPO}/${GUIDE_REF}/docs/llms-install.md"',
    ),
  )
  assert.ok(
    win.includes(
      'Say "    https://raw.githubusercontent.com/$GithubRepo/$guideRef/docs/llms-install.md"',
    ),
  )
  // No PowerShell runs here: install.sh is run for real in cli-installer.test.ts, and install.ps1 has to take the same pages.
  assert.ok(
    win.includes(
      `if ($rest -match '^docs/llms-install/([^/]+\\.md)$' -and $Matches[1] -ne 'INVENTORY.md') { $rel = "guide/$($Matches[1])" }`,
    ),
  )
  for (const text of [posix, win]) {
    assert.match(text, /say 'coding agents: go on with the guide for this version:'/i)
    assert.match(
      text,
      /say 'coding agents: go on with the guide of this Kovo, unless you have read it already \(then do not open it again\):'/i,
    )
  }
  assert.ok(posix.includes("say '    ~/.kovo/bin/kovo guide'"))
  assert.ok(win.includes(`Say '    & "$HOME\\.kovo\\bin\\kovo.cmd" guide'`))
})

// ---- The page on writing a stand-in ----

const page = () => readFileSync(join(ROOT, 'docs', 'llms-install', 'own-stand-ins.md'), 'utf8')

test('the example stand-in connects an account, refuses what the vendor refuses, and keeps its data', async t => {
  const dir = temp(t)
  const file = join(dir, 'crm.mjs')
  writeFileSync(file, /```js\n([\s\S]*?)```/.exec(page())[1])
  let base = ''
  const back = 'http://app.test/crm/callback'
  const env = {
    PATH: process.env.PATH,
    PORT: '0',
    DATA_FILE: join(dir, 'grants.json'),
    CLIENT_ID: 'lab-client',
    CLIENT_SECRET: 'lab-secret',
    REDIRECT_URI: back,
  }
  const start = async () => {
    const { child, output } = startForTest(t, process.execPath, [file], { cwd: dir, env })
    while (!/ready on port \d+\n/.test(output())) {
      assert.equal(child.exitCode, null, output())
      await setTimeout(10)
    }
    base = `http://127.0.0.1:${/ready on port (\d+)/.exec(output())[1]}`
    return child
  }
  const stop = async child => {
    child.kill('SIGTERM')
    const [code] = await once(child, 'exit')
    assert.equal(code, 0, 'the stop signal ends it at once')
  }
  const authorize = (over = {}) =>
    `${base}/oauth/authorize?${new URLSearchParams({ response_type: 'code', client_id: 'lab-client', redirect_uri: back, state: 's&1', ...over })}`
  const consent = async account => {
    const res = await fetch(authorize(), {
      method: 'POST',
      body: new URLSearchParams({ account }),
      redirect: 'manual',
    })
    assert.equal(res.status, 302)
    return new URL(res.headers.get('location')).searchParams
  }
  const token = async fields => {
    const client = { client_id: 'lab-client', client_secret: 'lab-secret', redirect_uri: back }
    const res = await fetch(`${base}/oauth/token`, {
      method: 'POST',
      body: new URLSearchParams({ ...client, ...fields }),
    })
    return { status: res.status, ...(await res.json()) }
  }
  const contacts = async (bearer, id = '') => {
    const headers = bearer === null ? {} : { authorization: `Bearer ${bearer}` }
    const res = await fetch(`${base}/v3/contacts${id}`, { headers })
    return { status: res.status, body: await res.json() }
  }

  let child = await start()
  assert.equal((await fetch(`${base}/health`)).status, 200)
  assert.match(await (await fetch(authorize())).text(), /acct-a[\s\S]*acct-b/)
  assert.equal((await fetch(authorize({ client_id: 'other' }))).status, 400)
  assert.equal((await fetch(authorize({ redirect_uri: 'http://evil.test/' }))).status, 400)
  assert.equal((await consent('')).get('error'), 'access_denied')

  const granted = await consent('acct-a')
  assert.equal(granted.get('state'), 's&1')
  const code = { grant_type: 'authorization_code', code: granted.get('code') }
  assert.deepEqual(await token({ ...code, client_secret: 'wrong' }), {
    status: 401,
    error: 'invalid_client',
  })
  const first = await token(code)
  assert.equal(first.status, 200)
  assert.deepEqual(await token(code), { status: 400, error: 'invalid_grant' }, 'a code works once')

  assert.equal((await contacts(first.access_token)).body.length, 1)
  assert.equal((await contacts(first.access_token, '/a-1')).status, 200)
  assert.equal(
    (await contacts(first.access_token, '/b-1')).status,
    404,
    'a contact of the other account',
  )
  for (const wrong of [null, 'made-up', '__proto__', first.refresh_token])
    assert.equal((await contacts(wrong)).status, 401)

  await stop(child)
  child = await start()
  assert.equal(
    (await contacts(first.access_token)).status,
    200,
    'a restart keeps what the app stored',
  )
  const refresh = { grant_type: 'refresh_token', refresh_token: first.refresh_token }
  const second = await token(refresh)
  assert.equal((await contacts(second.access_token)).status, 200)
  assert.equal(
    (await token(refresh)).error,
    'invalid_grant',
    'a refresh token is replaced when used',
  )
  await stop(child)
})
