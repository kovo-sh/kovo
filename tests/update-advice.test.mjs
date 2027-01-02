/**
 * Every message that tells the user to update Kovo names the command that updates the install they have: the installer line
 * of its branch, the installer line of the newest release, npm's or npx's. An install of one commit or release has none, and
 * the message says so. `kovo setup` updates nothing, so no message may offer it. Where an update is only a guess, the message
 * says what to try first. Fakes and temp dirs only.
 */
import assert from 'node:assert/strict'
import * as fs from 'node:fs/promises'
import { chmodSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  earlierKovo,
  pinnedNote,
  updateCommand,
  updateKovo,
} from '../packages/cli/src/install-behind.mjs'
import { installUpdate } from '../packages/cli/src/install-update.mjs'
import { diagnoseSupabaseStart } from '../packages/cli/src/lab-supabase.mjs'
import { diagnoseFailedUp } from '../packages/cli/src/lab-up-failure.mjs'
import { createVmRuntime, VM_PORTS } from '../packages/cli/src/runtime/linux-vm-runtime.mjs'
import {
  parseSignInObservation,
  signInObservationFix,
} from '../packages/cli/src/persona-sign-in-observed.mjs'
import { maybePrintUpdateHint } from '../packages/cli/src/stack-release.mjs'
import { cmdUpgrade } from '../packages/cli/src/stack-upgrade.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { upgradeCommand } from '../src/components/shell/upgrade-commands.ts'
import { failedUpAnswer } from './helpers/compose-answer.mjs'
import { withCause } from './helpers/sign-in-cause.ts'

const ROOT = join(import.meta.dirname, '..')
const COMMIT = 'a1'.repeat(20)
const RAW = 'https://raw.githubusercontent.com/kovo-sh/kovo'
const SYSTEMS = ['linux', 'darwin', 'win32']

const git = (ref, extra = {}) => ({
  kind: 'installed',
  ref,
  commit: COMMIT,
  server: { kind: 'exact', imageTag: `sha-${COMMIT.slice(0, 7)}` },
  behind: null,
  ...extra,
})
const RELEASE = { kind: 'package' }
const PLACED = '/home/u/.kovo/cli/'

const install = (source, platform, extra = {}) => ({
  platform,
  env: {},
  installSource: () => source,
  installDir: PLACED,
  ...extra,
})

function temp(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-update-advice-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('an install from a branch is updated by the installer of that branch', () => {
  for (const ref of ['main', 'agent/some-branch', 'deadbeef']) {
    const unix = `curl -fsSL ${RAW}/${ref}/install/install.sh | KOVO_INSTALL_REF=${ref} sh -s -- --no-setup`
    const windows =
      `$env:KOVO_INSTALL_NO_SETUP='1'; $env:KOVO_INSTALL_REF='${ref}'; ` +
      `irm ${RAW}/${ref}/install/install.ps1 | iex`
    for (const platform of SYSTEMS)
      assert.deepEqual(updateCommand(install(git(ref), platform)), {
        kind: 'command',
        command: platform === 'win32' ? windows : unix,
      })
  }
})

test('a release the installer put in place is updated by the installer, which picks the newest release', () => {
  for (const platform of SYSTEMS)
    assert.deepEqual(updateCommand(install(RELEASE, platform)), {
      kind: 'command',
      command:
        platform === 'win32'
          ? `$env:KOVO_INSTALL_NO_SETUP='1'; irm ${RAW}/main/install/install.ps1 | iex`
          : `curl -fsSL ${RAW}/main/install/install.sh | sh -s -- --no-setup`,
    })
})

test('a release from npm is updated by npm, and one npx runs by npx', () => {
  const dirs = {
    '/usr/lib/node_modules/@kovo-sh/cli/': 'npm install -g @kovo-sh/cli@latest',
    'C:\\Users\\u\\AppData\\Roaming\\npm\\node_modules\\@kovo-sh\\cli\\':
      'npm install -g @kovo-sh/cli@latest',
    '/home/u/.npm/_npx/0a1b/node_modules/@kovo-sh/cli/': 'npx @kovo-sh/cli@latest upgrade',
  }
  for (const [installDir, command] of Object.entries(dirs))
    for (const platform of SYSTEMS)
      assert.deepEqual(updateCommand(install(RELEASE, platform, { installDir })), {
        kind: 'command',
        // PowerShell's default settings run npm.cmd and npx.cmd, and not npm.ps1 and npx.ps1.
        command: platform === 'win32' ? command.replace(/^np[mx]/, '$&.cmd') : command,
      })
})

test('a release from before the installer script comes back by npx, or by npm where that takes the place of this Kovo', () => {
  const global = { installDir: '/usr/lib/node_modules/@kovo-sh/cli/' }
  const npx = { kind: 'runs_beside', command: 'npx @kovo-sh/cli@0.0.6 up' }
  const npm = { kind: 'installs', command: 'npm install -g @kovo-sh/cli@0.0.6' }
  for (const platform of SYSTEMS)
    for (const [source, extra, { kind, command }] of [
      [RELEASE, {}, npx],
      [git('main'), {}, npx],
      [git(COMMIT), {}, npx],
      [RELEASE, global, npm],
    ]) {
      const line = platform === 'win32' ? command.replace(/^np[mx]/, '$&.cmd') : command
      const earlier = earlierKovo(install(source, platform, extra), {
        kind: 'release',
        tag: 'v0.0.6',
      })
      assert.deepEqual(earlier, { kind, name: 'Kovo v0.0.6', command: line })
    }
})

test('an install of one commit or one release has no update, on any system, and the text says so', () => {
  const pins = {
    [`commit ${COMMIT.slice(0, 12)}`]: git(COMMIT),
    'commit a1a1a1a1': git('a1a1a1a1'),
    'release v1.2.3': git('v1.2.3'),
  }
  for (const [what, source] of Object.entries(pins))
    for (const platform of SYSTEMS) {
      const ctx = install(source, platform)
      assert.deepEqual(updateCommand(ctx), { kind: 'pinned', what })
      const said = updateKovo(ctx, 'then retry')
      assert.ok(said.startsWith(`this Kovo is pinned to ${what}, so no command updates it`), said)
      assert.doesNotMatch(said, /update Kovo|curl|irm|npx/)
    }
  const late = git('v1.2.3', { behind: { newestCommit: 'b'.repeat(40), skipped: 2 } })
  assert.equal(
    updateCommand(install(late, 'linux')).kind,
    'command',
    'its images were late: the installer now finds the commit of the release',
  )
})

test(
  'the installer line uses the downloader this computer has',
  { skip: process.platform === 'win32' },
  t => {
    const bin = temp(t)
    writeFileSync(join(bin, 'wget'), '')
    chmodSync(join(bin, 'wget'), 0o755)
    for (const source of [RELEASE, git('main')])
      for (const platform of ['linux', 'darwin']) {
        const { command } = updateCommand(install(source, platform, { env: { PATH: bin } }))
        assert.match(command, /^wget -qO- https:/)
      }
  },
)

test('kovo upgrade of an install of one commit asks nobody, changes nothing and says how to move on', async t => {
  let stdout = ''
  const ctx = createContext({
    env: {},
    homedir: temp(t),
    platform: 'linux',
    runner: async () => assert.fail('no process starts'),
    request: async url => assert.fail(url),
    stdout: text => (stdout += text),
    stderr: () => {},
  })
  const code = await cmdUpgrade({ ...ctx, installSource: () => git(COMMIT) }, { json: true })
  assert.equal(code, 0)
  const what = `commit ${COMMIT.slice(0, 12)}`
  assert.equal(JSON.parse(stdout).data.message, `Nothing to upgrade: ${pinnedNote(what)}.`)
})

test('the notice of a new release names the command for this install, and a git install gets none', async () => {
  const notice = async (source, installDir) => {
    const said = []
    const ctx = install(source, 'linux', { installDir })
    await maybePrintUpdateHint(
      { ...ctx, latestRelease: () => 'v999.0.0', err: line => said.push(line) },
      {},
      'v0.0.1',
    )
    return said.join('\n')
  }
  assert.match(await notice(RELEASE, PLACED), /v999\.0\.0 .*run `curl .*install\.sh \| sh -s/)
  assert.match(await notice(RELEASE, '/x/_npx/1/node_modules/@kovo-sh/cli/'), /run `npx /)
  assert.equal(await notice(git('main'), PLACED), '')
})

// ---- The messages ----

/** The hint for a helper of Kovo's own that broke: its container refused by Docker, or stopped with `log`. */
async function helperHint(t, ctx, attempt, { stderr = '', stopped = null, log = '' }) {
  const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
  const row = { Service: stopped, State: 'exited', Health: '', ExitCode: 1 }
  const model = { services: { web: { image: 'app-a' } } }
  const why = await diagnoseFailedUp(
    ctx,
    { docker: async () => ok() },
    {
      ...{ attempt, home: temp(t), repo: temp(t), shown: '.kovo/lab.compose.yml', override: '{}' },
      model,
      lab: async args =>
        args.includes('ps') ? ok(stopped === null ? '' : JSON.stringify(row)) : ok(log),
      up: await failedUpAnswer(stderr, 'p', model),
      saved: null,
      waitedMs: null,
      boot: { project: 'p', before: { kind: 'known', rows: [] } },
      secrets: { lab: [], clerk: [], clerkFrom: '' },
      signIn: { kind: 'on' },
      supabase: { kind: 'off' },
    },
  )
  return why.hint
}

const HELPERS = {
  'a refused helper': {
    stderr: ' Container p-kovo-ext-1 Creating\nError response from daemon: no such device',
  },
  'a stopped mail catcher': { stopped: 'kovo-ext', log: 'TypeError: x' },
  'a mail catcher that names signIn': { stopped: 'kovo-ext', log: 'bad signIn.accounts' },
}

test('a broken helper says to boot again first, then gives the update command of this install', async t => {
  for (const [name, broken] of Object.entries(HELPERS))
    for (const attempt of ['boot', 'restart'])
      for (const platform of SYSTEMS) {
        const ctx = install(git('main'), platform)
        const hint = await helperHint(t, ctx, attempt, broken)
        const first = hint.indexOf(
          'Run `kovo lab boot --json` again first. If it fails the same way',
        )
        const update = hint.indexOf(`update Kovo with \`${updateCommand(ctx).command}\``)
        assert.ok(first > 0 && first < update, `${name}: ${hint}`)
        const pinned = await helperHint(t, install(git(COMMIT), platform), attempt, broken)
        assert.match(pinned, /this Kovo is pinned to commit a1a1a1a1a1a1/)
      }
})

test("a crashed Supabase service gives this install's update command, after another boot", async () => {
  const ctx = install(git('main'), 'win32')
  const db = { service: 'supabase-db', state: 'exited', health: '', exitCode: 1 }
  const { hint } = await diagnoseSupabaseStart(
    ctx,
    [db],
    async () => ['FATAL: x'],
    () => ({ skipped: [], realtime: [] }),
  )
  const first = hint.indexOf('Run `kovo lab boot --json`')
  assert.ok(first > 0 && first < hint.indexOf(updateCommand(ctx).command), hint)
})

test('a sign-in Kovo itself refused gives the update command, and none for an install of one commit', async () => {
  const observation = withCause({
    step: 'open_sign_in',
    url: 'http://web:3000/login',
    httpStatus: 200,
    inputs: null,
    errorResponses: [],
    blockedRequests: [{ resourceType: 'script', url: null, code: 'c', reason: 'r', needed: true }],
    providerControl: null,
  })
  const fix = async source => {
    const base = install(source, 'linux', { env: { KOVO_OFFLINE: '1' } })
    const update = await installUpdate({ ...base, request: async url => assert.fail(url) })
    return signInObservationFix(observation, ['ada'], 'project-1', update, base)[0]
  }
  for (const source of [git('main'), RELEASE]) {
    const { command, text } = await fix(source)
    assert.equal(command, updateCommand(install(source, 'linux')).command)
    assert.match(text, /Update Kovo\. .*--storage-state/)
  }
  const pinned = await fix(git(COMMIT))
  assert.equal(pinned.command, null)
  assert.match(pinned.text, /This Kovo is pinned to commit .*--storage-state/)
})

test('a write the sign-in gate refused gives another way to add the account first, and an update only when there is one', () => {
  const observation = parseSignInObservation(
    withCause({
      ...{
        step: 'completion',
        url: 'http://web:3000/',
        httpStatus: 200,
        inputs: null,
        errorResponses: [],
      },
      blockedRequests: [
        {
          ...{
            resourceType: 'fetch',
            url: 'http://web:3000/login',
            code: 'scope_denied',
            reason: 'r',
          },
          ...{ needed: true, refusedBy: 'write_gate' },
        },
      ],
    }),
  )
  const fixes = update => signInObservationFix(observation, ['ada', 'bob'], 'project-1', update)
  const newer = { kind: 'available', what: 'Kovo v9.9.9', command: 'kovo upgrade' }
  const [first, second] = fixes(newer)
  assert.match(
    first.text,
    /Add the account another way: .*--storage-state <file>.*Kovo v9\.9\.9 is out .*`kovo upgrade`$/,
  )
  assert.match(first.command, /^kovo persona remove ada /)
  assert.match(second.command, /^kovo persona remove bob /)
  for (const update of [{ kind: 'current' }, { kind: 'unknown', command: 'kovo upgrade' }])
    assert.doesNotMatch(fixes(update)[0].text, /upgrade|update/i)
})

test('a VM package that is gone from its server comes with the update command; another failure does not', async t => {
  const blocked = async status => {
    const homedir = temp(t)
    const host = { homedir, env: {}, fs, log: () => {}, notice: () => {} }
    const fetch = async () => new Response('', { status })
    return createVmRuntime(VM_PORTS).install({ ...host, fetch })
  }
  const gone = await blocked(404)
  assert.equal(gone.kind, 'blocked')
  const { command } = updateCommand({ platform: 'linux', env: {} })
  assert.ok(
    gone.reason.includes(
      `a newer Kovo carries fresh pins. To get one: update Kovo with \`${command}\``,
    ),
    gone.reason,
  )
  assert.doesNotMatch((await blocked(503)).reason, /update Kovo/)
})

// ---- The sources ----

test('no message or guide page offers `kovo setup` or `kovo upgrade` as the way to update Kovo', () => {
  const files = [
    ...['packages/cli/src', 'docs/llms-install'].flatMap(dir =>
      readdirSync(join(ROOT, dir), { recursive: true }).map(name => join(dir, name)),
    ),
    ...['docs/llms-install.md', 'docs/llms.txt', 'packages/cli/README.md', 'README.md'],
  ].filter(file => /\.(?:mjs|md|txt)$/.test(file))
  assert.ok(files.length > 100, 'the sources were found')
  // A message split over source lines reads as one: join the string pieces first.
  const joined = text => text.replace(/['"`]\s*\+\s*['"`]/g, '').replace(/\s+/g, ' ')
  const wrong = /updat(?:e|es|ing) (?:your |this )?Kovo\b[^.;:]*?\bkovo (?:setup|upgrade)\b/i
  assert.match(joined("'update Kovo ' +\n  'with \\`kovo setup --json\\`'"), wrong)
  assert.match(joined("? ['Update Kovo and test again', 'kovo upgrade']"), wrong)
  for (const file of files) {
    const found = wrong.exec(joined(readFileSync(join(ROOT, file), 'utf8')))
    assert.equal(found, null, `${file}: ${found?.[0]}`)
  }
})

test("the dashboard's update hint shows the one command of the install, and npx only for a Kovo run with npx", () => {
  const hint = (install, platform) => upgradeCommand({ install, platform, latest: 'v9.9.9' })
  for (const platform of ['win32', 'other'])
    assert.equal(hint('cli', platform).command, 'kovo upgrade')
  assert.match(
    hint('cli', 'win32').help,
    /Only if you run Kovo with npx: npx\.cmd @kovo-sh\/cli@latest upgrade$/,
  )
  assert.match(
    hint('cli', 'other').help,
    /Only if you run Kovo with npx: npx @kovo-sh\/cli@latest upgrade$/,
  )
  assert.equal(hint('compose', 'other').command, 'KOVO_VERSION=v9.9.9 docker compose up -d')
  assert.equal(hint('compose', 'win32').command, "$env:KOVO_VERSION='v9.9.9'; docker compose up -d")
  // The dialog has no command of its own beside these.
  const dialog = readFileSync(join(ROOT, 'src/components/shell/UpdateAvailablePill.tsx'), 'utf8')
  assert.doesNotMatch(dialog, /@kovo-sh\/cli/)
  assert.match(dialog, /platform: isWindows\(\) \? 'win32' : 'other'/)
})
