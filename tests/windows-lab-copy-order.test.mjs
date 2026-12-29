/**
 * The lab is built from the files Kovo just wrote: where the engine reads a copy of the repo (the `kovo` WSL distro, the
 * Linux Kovo VM), a boot makes that copy once, after its last write to `.kovo/`, and a poll never makes one. A lab file that
 * uses a `KOVO_...` variable with no value stops the boot. And `kovo setup --model-key` on a finished setup never says
 * `complete` while the key is still open.
 *
 * Hermetic: the shared setup harness with the real `labBoot`; the fake compose reads its env files from the copy it is
 * pointed at, as the engine does, and the registry is a fake one. No WSL, Docker or network.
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
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { parseDotenv } from '../packages/cli/src/dotenv-read.mjs'
import { labBoot, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { jobDeps, runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { fakeRegistry } from './helpers/fake-registry.mjs'
import { noProjects, withEgressFakes } from './helpers/lab-egress-engine.ts'

const DISTRO_ROOT = '/var/lib/kovo/apps/repo-0123abcd'
const BOOT = ['lab', 'boot', '--json']
const SETUP = ['setup', '--json', '--skip-model-key', '--app-current']
const ok = (stdout = '', stderr = '') => ({ code: 0, stdout, stderr })
/** The line `docker compose` v5 logs on stderr. */
const unsetWarning = name =>
  `time="2026-12-27T18:16:20-08:00" level=warning msg="The \\"${name}\\" variable is not set. Defaulting to a blank string."\n`

/** Every file under `dir`, by relative path. */
const contents = dir =>
  Object.fromEntries(
    readdirSync(dir, { recursive: true, withFileTypes: true })
      .filter(entry => entry.isFile())
      .map(entry => join(entry.parentPath, entry.name))
      .sort()
      .map(file => [file.slice(dir.length), readFileSync(file, 'utf8')]),
  )

/**
 * A repo with an agent-written lab whose service gets `environment`. The boot runs for real up to `compose up`, which
 * waits for `world.up` and then fails: by then the engine has read everything it builds from.
 */
function labWorld(t, { environment, manifest = {}, env = null, platform = 'win32' }) {
  const h = harness(t, platform)
  const outside = mkdtempSync(join(tmpdir(), 'kovo-lab-copy-'))
  t.after(() => rmSync(outside, { recursive: true, force: true }))
  const world = { copies: [], models: [], ups: 0, up: Promise.resolve() }
  const files = {
    'lab.compose.yml': `services:\n  web:\n    image: app-a\n    environment:\n${environment.map(e => `      ${e}\n`).join('')}`,
    'lab.json': JSON.stringify(manifest),
    ...(env === null ? {} : { '.env': env }),
  }
  mkdirSync(join(h.repo, '.kovo'))
  for (const [name, text] of Object.entries(files)) {
    writeFileSync(join(h.repo, '.kovo', name), text)
    // Older than setup, so setup boots the lab without asking.
    utimesSync(join(h.repo, '.kovo', name), new Date(0), new Date(0))
  }
  const copyRepo = () => {
    const dir = join(outside, `copy-${world.copies.length}`)
    cpSync(h.repo, dir, { recursive: true })
    world.copies.push(dir)
  }
  /** A path compose was given, on this computer: the distro root is the newest copy. */
  const onHost = path =>
    path.startsWith(DISTRO_ROOT) ? join(world.copies.at(-1), path.slice(DISTRO_ROOT.length)) : path
  const project = labProjectName(h.repo)
  /** What compose makes of the lab file: `${NAME}` / `${NAME:-default}` from the env files, a warning per unset name. */
  const config = args => {
    const after = flag => args.flatMap((arg, i) => (arg === flag ? [onHost(args[i + 1])] : []))
    const set = new Map(
      after('--env-file').flatMap(file =>
        parseDotenv(readFileSync(file, 'utf8')).map(e => [e.name, e.value]),
      ),
    )
    let warnings = ''
    const lines = readFileSync(after('-f')[0], 'utf8').split('    environment:\n')[1].split('\n')
    const entries = lines
      .map(line => line.replace(/(^|\s)#.*$/, '').trim())
      .filter(Boolean)
      .map(line => {
        const [, name, value] = /^(\w+):\s*(.*)$/.exec(line)
        if (value === '') return [name, set.get(name) ?? null]
        const filled = value.replace(/\$\{(\w+)(?::-(\w+))?\}/g, (_ref, ref, fallback) => {
          if (!set.has(ref) && fallback === undefined) warnings += unsetWarning(ref)
          return set.get(ref) || (fallback ?? '')
        })
        return [name, filled]
      })
    const web = {
      image: 'app-a',
      expose: ['3000'],
      networks: { default: null },
      environment: Object.fromEntries(entries),
    }
    world.models.push(web.environment)
    const networks = { default: { name: `${project}_default` } }
    return ok(JSON.stringify({ name: project, services: { web }, networks }), warnings)
  }
  const engine = withEgressFakes({
    kovoProject: 'kovo',
    compose: async args => {
      if (args.includes('config')) return config(args)
      if (!args.includes('up')) return ok()
      world.ups += 1
      await world.up
      return { code: 1, stdout: '', stderr: 'container web exited (1)' }
    },
    docker: async args => ok(args.join(' ').startsWith('ps -q') ? 'kovo0000f00d\n' : ''),
  })
  Object.assign(h.setup, {
    labBoot: (ctx, input) => labBoot(ctx, { ...input, rpc: noProjects, fetch: fakeRegistry }),
    labEngine: () => engine,
    importRepo: async () => {
      copyRepo()
      return { kind: 'imported', distroPath: DISTRO_ROOT }
    },
    mirrorLabRepo: async () => {
      copyRepo()
      return { kind: 'mirrored', files: 1 }
    },
  })
  const kovoEnv = () =>
    new Map(
      parseDotenv(readFileSync(join(h.repo, '.kovo', '.env'), 'utf8')).map(e => [e.name, e.value]),
    )
  return { ...h, world, kovoEnv }
}

const ADA = { email: 'ada@app-a.test', password: 'lab-ada' }
const SUPABASE = {
  manifest: { supabase: { accounts: [ADA] } },
  names: ['KOVO_SUPABASE_ANON_KEY', 'KOVO_SUPABASE_SERVICE_ROLE_KEY'],
}
const SIGN_IN = {
  manifest: {
    signIn: {
      google: { redirectUris: ['/auth/google'] },
      microsoft: { redirectUris: ['/auth/microsoft'] },
      accounts: [ADA],
    },
  },
  names: ['KOVO_GOOGLE_CLIENT_ID', 'KOVO_GOOGLE_CLIENT_SECRET', 'KOVO_MICROSOFT_TENANT_ID'],
}

for (const [what, { manifest, names }] of Object.entries({
  Supabase: SUPABASE,
  'fake Google and Microsoft sign-in': SIGN_IN,
})) {
  for (const command of [BOOT, SETUP]) {
    test(`the first boot of a lab with ${what} builds from the keys it just made (kovo ${command[0]})`, async t => {
      const environment = names.map((name, i) => `KEY_${i}: \${${name}}`)
      const { cli, repo, world, kovoEnv } = labWorld(t, { environment, manifest })
      assert.ok(!existsSync(join(repo, '.kovo', '.env')))
      const out = await cli(command)
      assert.equal(world.ups, 1, out.stdout)
      const made = kovoEnv()
      for (const [i, name] of names.entries()) {
        assert.ok(made.get(name), name)
        assert.equal(
          world.models[0][`KEY_${i}`],
          made.get(name),
          `the engine reads the new ${name}`,
        )
      }
      assert.equal(world.copies.length, 1, 'one boot makes one copy')
      // Holds for every writer, also one added later: whatever Kovo wrote by the end of the boot, the copy has.
      assert.deepEqual(contents(join(world.copies[0], '.kovo')), contents(join(repo, '.kovo')))
      assert.deepEqual(out.data.source, { kind: 'distro', path: DISTRO_ROOT })
    })
  }
}

test('a later boot of an unchanged repo makes one copy and changes no key', async t => {
  const environment = ['KEY: ${KOVO_SUPABASE_ANON_KEY}']
  const { cli, world, kovoEnv } = labWorld(t, { environment, manifest: SUPABASE.manifest })
  await cli(BOOT)
  const first = kovoEnv()
  await cli(BOOT)
  assert.deepEqual(kovoEnv(), first)
  assert.equal(world.copies.length, 2)
})

test('on the Linux Kovo VM the mirror in the guest is made after the keys too', async t => {
  const environment = ['KEY: ${KOVO_SUPABASE_ANON_KEY}']
  const { cli, repo, world } = labWorld(t, {
    environment,
    manifest: SUPABASE.manifest,
    platform: 'linux',
  })
  const out = await cli(['setup', '--runtime', 'vm', ...SETUP.slice(1)])
  assert.equal(world.ups, 1, out.stdout)
  assert.equal(world.copies.length, 1)
  assert.deepEqual(contents(join(world.copies[0], '.kovo')), contents(join(repo, '.kovo')))
  assert.deepEqual(out.data.source, { kind: 'vm', path: repo })
})

test('a poll of a running boot copies nothing and names the copy that boot made', async t => {
  const environment = ['KEY: ${KOVO_SUPABASE_ANON_KEY}']
  const { cli, setup, world } = labWorld(t, { environment, manifest: SUPABASE.manifest })
  let finish = () => {}
  world.up = new Promise(resolve => (finish = resolve))
  let job = Promise.resolve()
  let jobEnded = false
  setup.spawnJob = (ctx, deps) => async (home, name, task, startedAt) => {
    job = runJobTask(ctx, home, name, task, deps, startedAt).finally(() => (jobEnded = true))
    return process.pid
  }
  let clock = Date.now()
  const time = {
    now: () => (clock += 500),
    sleep: () => new Promise(resolve => setImmediate(resolve)),
  }
  const started = await cli(BOOT, time)
  while (world.ups === 0 && !jobEnded) await time.sleep()
  assert.equal(world.ups, 1, 'the boot reaches `compose up`')
  assert.equal(started.data.job.kind, 'running', started.stdout)
  for (let poll = 0; poll < 3; poll++) {
    const out = await cli(BOOT, time)
    assert.equal(out.data.job.kind, 'running', out.stdout)
    assert.deepEqual(out.data.source, { kind: 'distro', path: DISTRO_ROOT })
  }
  assert.equal(world.copies.length, 1)
  finish()
  await job
  const ended = await cli(BOOT, time)
  assert.equal(ended.envelope.status, 'lab_boot_failed', ended.stdout)
  assert.deepEqual(
    [world.copies.length, world.ups],
    [1, 1],
    'the call that reads the end starts nothing',
  )
})

test('a copy that fails stops the boot before compose runs, with the way to fix the sandbox', async t => {
  const { cli, setup, world } = labWorld(t, { environment: ['MODE: lab'] })
  const fix = { title: 'Retry Kovo setup', command: 'kovo setup --json' }
  setup.importRepo = async () => ({
    kind: 'blocked',
    reason: 'The disk is full.',
    remediation: [fix],
  })
  const out = await cli(BOOT)
  assert.equal(out.envelope.status, 'lab_boot_failed', out.stdout)
  assert.match(out.data.message, /The disk is full\./)
  assert.equal(out.data.fixBy, 'kovo')
  assert.equal(out.envelope.remediation[0].command, fix.command)
  assert.deepEqual([world.models.length, world.ups], [0, 0])
})

test('the detached boot job can copy the repo itself', () => {
  assert.equal(typeof jobDeps.importRepo, 'function')
  assert.equal(typeof jobDeps.mirrorLabRepo, 'function')
})

for (const platform of ['win32', 'linux', 'darwin']) {
  for (const [what, environment, env] of [
    ['is set nowhere', ['KEY: ${KOVO_SUPABASE_ANON_KEY}'], null],
    ['is set to nothing', ['KEY: ${KOVO_SUPABASE_ANON_KEY}'], 'KOVO_SUPABASE_ANON_KEY=\n'],
    ['is passed through by name and set nowhere', ['KOVO_SUPABASE_ANON_KEY:'], null],
    [
      'is passed through by name and set to nothing',
      ['KOVO_SUPABASE_ANON_KEY:'],
      'KOVO_SUPABASE_ANON_KEY=\n',
    ],
  ]) {
    test(`a KOVO_ variable that ${what} stops the boot in validate, naming it (${platform})`, async t => {
      const { cli, world } = labWorld(t, { environment, env, platform })
      const out = await cli(BOOT)
      assert.equal(out.envelope.status, 'lab_boot_failed', out.stdout)
      assert.deepEqual([out.data.stage, out.data.fixBy], ['validate', 'kovo'])
      assert.match(out.data.message, /uses KOVO_SUPABASE_ANON_KEY, which has no value/)
      assert.equal(world.ups, 0)
    })
  }
}

test('a KOVO_ variable with a value or a default, one in a comment, and any other blank variable do not stop the boot', async t => {
  const environment = [
    'KEY: ${KOVO_SET}',
    'MODE: ${KOVO_MODE:-lab}',
    'OTHER: ${APP_OPTIONAL}',
    '# KEY: ${KOVO_OLD}',
  ]
  const env = 'KOVO_SET=value-1\nKOVO_MODE=\nKOVO_OLD=\n'
  const { cli, world } = labWorld(t, { environment, env })
  const out = await cli(BOOT)
  assert.equal(world.ups, 1, out.stdout)
  assert.deepEqual(world.models[0], { KEY: 'value-1', MODE: 'lab', OTHER: '' })
})

test('`kovo setup --json --model-key` after a finished setup says the key is still open, not complete', async t => {
  const h = harness(t)
  assert.equal((await h.cli(SETUP)).data.complete, true)
  const waiting = {
    kind: 'needs_human',
    reason: 'Waiting for the OpenRouter sign-in.',
    action: 'Sign in to OpenRouter in the browser.',
    url: null,
  }
  h.setup.browserSignIn = async () => waiting
  const out = await h.cli(['setup', '--json', '--model-key'])
  assert.equal(out.envelope.status, 'needs_human', out.stdout)
  assert.equal(out.data.complete, false)
  assert.equal(out.data.next.kind, 'needs_human')
  assert.equal(out.data.next.step, 'model_key')
  assert.equal(out.data.next.command, 'kovo setup --json --model-key')

  h.setup.browserSignIn = async () => ({
    kind: 'blocked',
    reason: 'No port is free.',
    remediation: [],
  })
  const failed = await h.cli(['setup', '--json', '--model-key'])
  assert.equal(failed.envelope.status, 'error', failed.stdout)
  assert.equal(failed.data.complete, false)
  assert.deepEqual(failed.data.next, {
    kind: 'run',
    step: 'model_key',
    command: 'kovo setup --json --model-key',
  })
})
