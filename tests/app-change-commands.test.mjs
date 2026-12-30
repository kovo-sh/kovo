// Changing the app never sends an agent in circles: every command setup, status and the lab commands print acts on the chosen
// app from whatever folder it is run in; going back to an app whose lab files did not change asks nothing; the Supabase images
// download with a count and a size; and `kovo upgrade` on a git install answers with the installer line, and not with an error.
// Hermetic: the real CLI over temp homes; the sandbox, the lab engine and GitHub are fakes.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'
import test from 'node:test'
import { recordStart } from '../packages/cli/src/lab-folders.mjs'
import { gitTopLevel } from '../packages/cli/src/app-pick.mjs'
import { downloadLabel, missingImages } from '../packages/cli/src/image-prefetch.mjs'
import { LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { writeLabRecord } from '../packages/cli/src/lab-record.mjs'
import { pullSupabaseImages, SUPABASE_IMAGES } from '../packages/cli/src/lab-supabase.mjs'
import { cmdUpgrade } from '../packages/cli/src/stack-upgrade.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { booted, MANIFEST } from './helpers/lab-supabase-booted.mjs'

const MIN = 60_000
const OK = { code: 0, stdout: '', stderr: '' }

/** The arguments a shell passes on for a printed `kovo …` line. */
const argsOf = command =>
  execFileSync('sh', ['-c', `kovo() { printf '%s\\n' "$@"; }; ${command}`], { encoding: 'utf8' })
    .trimEnd()
    .split('\n')

/** Setup with apps in folders of their own. `booted`: the folder of each lab boot; `clock.at` is the time of every call. */
function apps(t) {
  const h = harness(t)
  const boots = []
  const clock = { at: Date.now() }
  let live = null
  Object.assign(h.setup, {
    gitTopLevel,
    sandboxUse: async () => ({ project: 'kovo', scans: { kind: 'none' } }),
    restLab: async () => ({ kind: 'stopped' }),
    resolveChoice: async (_ctx, choice) => ({
      kind: 'resolved',
      app: { kind: 'repo', path: choice.path ?? choice.pick.path },
    }),
    labLive: async (_ctx, _engine, _home, repo) =>
      repo === live ? { kind: 'live' } : { kind: 'down', reason: 'stopped' },
    labBoot: async (_ctx, { repo }) => {
      if (!existsSync(join(repo, LAB_COMPOSE_FILE)))
        return { kind: 'lab_file_missing', path: LAB_COMPOSE_FILE }
      boots.push(repo)
      live = repo
      const projectId = `project-${basename(repo)}`
      const record = { projectId, origin: 'http://web:3000', restore: null, hostPorts: [] }
      writeLabRecord(h.home, labProjectName(repo), record)
      recordStart(h.home, labProjectName(repo), repo, LAB_COMPOSE_FILE)
      return {
        ...{ kind: 'ready', origin: 'http://web:3000', projectId, blockedHosts: [] },
        services: [{ name: 'web', healthy: true }],
        ...{ baseImageRegistries: [], vendors: [], buildHosts: { kind: 'not_built' } },
      }
    },
  })
  const app = (name, lab = true) => {
    const path = join(h.repo, '..', name)
    mkdirSync(join(path, '.git'), { recursive: true })
    if (lab) mkdirSync(join(path, '.kovo'))
    if (lab) writeFileSync(join(path, LAB_COMPOSE_FILE), 'services: {}\n')
    return path
  }
  /** The lab file of `repo` was last written `minutes` after the start of the test. */
  const written = (repo, minutes) => {
    const at = new Date(start + minutes * MIN)
    utimesSync(join(repo, LAB_COMPOSE_FILE), at, at)
  }
  const start = clock.at
  const run = (cwd, minutes, ...args) => {
    clock.at = start + minutes * MIN
    // A command with the path of a deep temp folder is long enough for the harness to take it for a repeated sentence.
    const full = ['setup', 'status'].includes(args[0]) ? ['--full'] : []
    return h.cli([...args, ...full], { cwd, now: () => clock.at })
  }
  /** Run a printed command in `cwd`. */
  const follow = (cwd, minutes, command) => run(cwd, minutes, ...argsOf(command))
  return { ...h, boots, app, written, run, follow }
}

const setup = ['setup', '--json', '--skip-model-key']
const commandOf = out => out.envelope.remediation[0].command

/** The first app is set up from its own folder; the lab files of both were written before and after that. */
async function twoApps(t, second = 'app b') {
  const h = apps(t)
  const [a, b] = [h.app('app-a'), h.app(second)]
  h.written(a, -5)
  h.written(b, 2)
  const done = await h.run(a, 1, ...setup, '--app-folder', a)
  assert.equal(done.data.complete, true, done.stdout)
  assert.deepEqual(h.boots.splice(0), [a])
  return { ...h, a, b }
}

test("the command setup prints after a change of app boots the new app, also from the old app's folder", async t => {
  const h = await twoApps(t)
  const { a, b } = h
  const asked = await h.run(a, 3, ...setup, '--app-folder', b)
  assert.match(asked.data.message, /did not boot the lab on its own/, asked.stdout)
  assert.ok(asked.data.message.endsWith(` Lab folder: ${b}.`), asked.data.message)
  assert.equal(commandOf(asked), `kovo lab boot --repo '${b}' --json`)
  assert.equal(asked.data.next.command, commandOf(asked))

  // The next setup call and status say the same, from there and from a third folder with a lab of its own.
  const third = h.app('app-c')
  for (const cwd of [a, third]) {
    for (const args of [setup, ['status', '--json']]) {
      const again = await h.run(cwd, 3, ...args)
      assert.equal(commandOf(again), commandOf(asked), again.stdout)
      assert.equal(again.data.next.command, commandOf(asked))
    }
  }
  assert.deepEqual(h.boots, [])

  const boot = await h.follow(a, 4, commandOf(asked))
  assert.equal(boot.envelope.status, 'ok', boot.stdout)
  assert.deepEqual(h.boots, [b])
  const ready = await h.follow(a, 5, commandOf(boot))
  assert.equal(ready.data.complete, true, ready.stdout)
  assert.deepEqual(h.boots, [b], 'the boot settled it')

  // The old lab is still the one of this folder for `kovo persona`, so the first scan names the project of the new one.
  const list = `kovo persona list --project 'project-app b' --json`
  assert.equal(commandOf(ready), list)
  assert.ok(ready.data.message.includes(`\`${list}\``), ready.data.message)
  assert.ok(ready.data.message.includes(`run the later commands in ${b}.`), ready.data.message)
  assert.equal(commandOf(await h.run(b, 5, ...setup)), 'kovo persona list --json')
})

test('the printed command works from a third folder, and stays short where the plain one already does', async t => {
  const h = await twoApps(t)
  const third = h.app('app-c')
  const asked = await h.run(third, 3, ...setup, '--app-folder', h.b)
  await h.follow(third, 4, commandOf(asked))
  assert.deepEqual(h.boots, [h.b])

  const other = await twoApps(t, 'app-b')
  const plain = other.app('no-lab', false)
  await other.run(plain, 3, ...setup, '--app-folder', other.b)
  for (const cwd of [plain, other.b]) {
    const again = await other.run(cwd, 3, ...setup)
    assert.equal(commandOf(again), 'kovo lab boot --json')
    assert.doesNotMatch(again.data.message, /Lab folder/)
  }
  await other.follow(plain, 4, 'kovo lab boot --json')
  assert.deepEqual(other.boots, [other.b])
})

test("a lab command that was given the chosen app keeps naming it in another app's folder", async t => {
  const h = await twoApps(t, 'app-b')
  await h.run(h.a, 3, ...setup, '--app-folder', h.b)
  rmSync(join(h.b, LAB_COMPOSE_FILE))
  const missing = await h.run(h.a, 4, 'lab', 'boot', '--json', '--repo', h.b)
  assert.equal(missing.envelope.status, 'lab_file_needed', missing.stdout)
  assert.equal(commandOf(missing), `kovo lab boot --repo ${h.b} --json`)
  const told = await h.run(h.a, 5, ...setup)
  assert.equal(told.envelope.status, 'lab_file_needed', told.stdout)
  assert.equal(commandOf(told), commandOf(missing))
})

test('back to an earlier app: unchanged lab files boot without a question, changed ones are asked about', async t => {
  const h = await twoApps(t)
  const { a, b } = h
  // Written while setup ran, then booted by the user: only that boot makes them trusted.
  h.written(a, 2)
  await h.run(a, 3, 'lab', 'boot', '--json')
  await h.run(b, 4, 'lab', 'boot', '--json')
  h.boots.length = 0
  const there = await h.run(a, 5, ...setup, '--app-folder', b)
  assert.equal(there.data.complete, true, 'the user had booted the files of this app too')
  const back = await h.run(a, 6, ...setup, '--app-folder', a)
  assert.equal(back.data.complete, true, back.stdout)
  assert.deepEqual(h.boots.splice(0), [b, a])

  await h.run(a, 7, ...setup, '--app-folder', b)
  assert.deepEqual(h.boots.splice(0), [b])
  // After the last boot of this app, before the last boot of the other one.
  h.written(a, 6.5)
  const asked = await h.run(b, 8, ...setup, '--app-folder', a)
  assert.match(asked.data.message, /files changed .*\.kovo\/lab\.compose\.yml/, asked.stdout)
  assert.deepEqual(h.boots, [])
  await h.follow(b, 9, commandOf(asked))
  assert.deepEqual(h.boots, [a])
})

test('a lab boot shows the count and size of the Supabase images it downloads', async t => {
  const missing = [SUPABASE_IMAGES.storage, SUPABASE_IMAGES.kong]
  const { bootSteps } = await booted(t, MANIFEST, undefined, image => !missing.includes(image))
  const pulls = bootSteps.filter(p => p.label.includes('Supabase images'))
  assert.match(pulls[1].label, /^downloading the Supabase images \(1 of 2, 24\d MB\)$/)
  assert.match(pulls[2].label, /^downloading the Supabase images \(2 of 2, 4\d MB\)$/)
  assert.equal(pulls.length, 3)
  assert.equal(new Set(pulls.map(p => p.step)).size, 1, 'one step of the boot')

  // Every pinned image has a size.
  for (const postgres of [15, 17]) {
    const labels = []
    const docker = async args => (args[0] === 'image' ? { ...OK, code: 1 } : OK)
    await pullSupabaseImages({ docker }, { postgres }, label => labels.push(label))
    assert.equal(labels.length, 5)
    if (['x64', 'arm64'].includes(process.arch))
      for (const label of labels) assert.match(label, /, \d+ MB\)$/)
  }
})

test('the size is "up to" when the engine has another version of the image', async () => {
  const asked = []
  const docker = async args => {
    asked.push(args.at(-1))
    if (args.includes('inspect')) return { ...OK, code: 1 }
    return { ...OK, stdout: args.at(-1).endsWith('/kovo') ? 'sha256:0ld\n' : '' }
  }
  const images = ['localhost:5000/x/kovo:sha-2', 'localhost:5000/x/kovo-worker:sha-2']
  const downloads = await missingImages(docker, images, () => 505)
  assert.deepEqual(
    [0, 1].map(i => downloadLabel("Kovo's images", downloads, i)),
    [
      "downloading Kovo's images (1 of 2, up to 505 MB)",
      "downloading Kovo's images (2 of 2, 505 MB)",
    ],
  )
  assert.ok(asked.includes('localhost:5000/x/kovo'), 'without the tag, but with the port')
})

test('kovo upgrade on a git install with a newer commit is not done, and gives the installer line to run', async t => {
  const home = mkdtempSync(join(tmpdir(), 'kovo-upgrade-answer-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const upgrade = async (flags, env = {}) => {
    let stdout = ''
    const ctx = createContext({
      env,
      homedir: home,
      platform: 'linux',
      runner: async () => assert.fail('no process starts'),
      request: async () => ({ status: 200, headers: {}, text: 'b'.repeat(40) }),
      stdout: text => (stdout += text),
      stderr: () => {},
    })
    const server = { kind: 'exact', imageTag: 'sha-aaaaaaa' }
    const source = { kind: 'installed', ref: 'main', commit: 'a'.repeat(40), server, behind: null }
    const code = await cmdUpgrade({ ...ctx, installSource: () => source }, { dir: home, ...flags })
    return { code, stdout }
  }
  const line = /KOVO_INSTALL_REF=main sh -s -- --no-setup$/
  const { code, stdout } = await upgrade({ json: true })
  const out = JSON.parse(stdout)
  assert.deepEqual([code, out.status, out.exitCode], [4, 'env_missing', 4], stdout)
  assert.equal(out.data.complete, false)
  assert.match(out.data.message, /installed from git/)
  assert.match(out.remediation[0].message, /^To upgrade to commit bbbbbbbbbbbb of main, re-run/)
  assert.match(out.remediation[0].command, line)

  const text = await upgrade({})
  assert.equal(text.code, 4)
  assert.match(text.stdout.trimEnd(), line)

  // Without an answer from GitHub Kovo does not know, which is an error; the line is given all the same.
  const unknown = await upgrade({ json: true }, { KOVO_OFFLINE: '1' })
  assert.equal(unknown.code, 1)
  assert.match(JSON.parse(unknown.stdout).remediation[0].command, line)
})
