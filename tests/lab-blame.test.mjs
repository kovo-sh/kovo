/**
 * Lab messages blame the right thing. A failed boot asks the engine whether it still answers: a dead engine is Kovo's
 * problem, a live one leaves the lab file's diagnosis alone. And Kovo's own writes to `.kovo/lab.json` (learned build
 * hosts, vendor choices) never make setup ask about changed files, while anyone else's edit before or after them does.
 * Fake engine and temp dirs only.
 */
import assert from 'node:assert/strict'
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { labBoot, LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { labBootConsent } from '../packages/cli/src/lab-boot-consent.mjs'
import { recordBuildHosts } from '../packages/cli/src/lab-repo-config.mjs'
import { chooseVendor, settleLabVendors } from '../packages/cli/src/lab-vendors.mjs'
import { labBootFixes } from '../packages/cli/src/setup-job-report.mjs'
import { initialSetupState } from '../packages/cli/src/setup-state.mjs'
import { noProjects, withEgressFakes } from './helpers/lab-egress-engine.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const fail = stderr => ({ code: 1, stdout: '', stderr })

function tempRepo(t) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-lab-blame-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'app-a')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services:\n  web:\n    image: app-a\n')
  return { root, repo }
}

// ---- Who a failed boot blames ----

/** Boot a lab whose `compose up` fails with `upError`; `dies`: the engine answers nothing from then on. */
async function failedStart(t, { upError, dies }) {
  const { root, repo } = tempRepo(t)
  const project = labProjectName(repo)
  const web = { image: 'app-a', expose: ['3000'], networks: { default: null } }
  const model = {
    name: project,
    services: { web },
    networks: { default: { name: `${project}_default` } },
  }
  let dead = false
  const asked = []
  const fakes = withEgressFakes({
    kovoProject: 'kovo',
    compose: async args => {
      if (args.includes('config')) return ok(JSON.stringify(model))
      if (args.includes('up')) {
        dead = dies
        return fail(upError)
      }
      return ok(
        args.includes('ps') ? JSON.stringify({ Service: 'web', State: 'exited', ExitCode: 1 }) : '',
      )
    },
    docker: async args => {
      if (args.join(' ').startsWith('ps -q --filter')) return ok('kovo0000f00d\n')
      if (args.join(' ').includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      return ok()
    },
  })
  const alive = run => async (args, options) => {
    if (args[0] === 'version') asked.push(options)
    return dead ? fail(upError) : run(args, options)
  }
  // `compose version` comes before any start and does not ask whether the engine is alive.
  const compose = (args, options) =>
    args[0] === 'version' ? ok('5.8.1\n') : alive(fakes.compose)(args, options)
  const engine = { ...fakes, docker: alive(fakes.docker), compose }
  const ctx = {
    cwd: repo,
    now: () => 0,
    sleep: async () => {},
    runner: async () => assert.fail('a plain folder never runs git'),
  }
  const result = await labBoot(ctx, {
    ...{
      repo,
      labSource: async () => ({ kind: 'host', path: repo }),
      composeFile: LAB_COMPOSE_FILE,
      service: 'web',
      port: 3000,
      engine,
    },
    rpc: noProjects,
    home: join(root, 'home'),
    enableLocalLab: async () => assert.fail('consent given'),
    onProgress: () => {},
    knownProjectId: null,
    learnBuildHosts: false,
    fetch: async () => assert.fail('no network'),
  })
  return { result, asked }
}

const EOF = 'error during connect: Post "http://engine/v1.51/containers/create": EOF'

test("an engine that died while the lab started is Kovo's problem, never the lab file's", async t => {
  const { result, asked } = await failedStart(t, { upError: EOF, dies: true })
  assert.equal(result.kind, 'failed')
  assert.equal(result.stage, 'start')
  assert.equal(result.fixBy, 'kovo')
  assert.match(result.hint, /^Kovo's sandbox engine stopped answering/)
  assert.match(result.hint, /`kovo setup --json`.*cannot be stopped.*restart the computer/)
  assert.doesNotMatch(result.hint, /Fix \.kovo/)
  assert.equal(labBootFixes(result)[0].command, 'kovo setup --json')
  assert.ok(asked[0].timeoutMs > 0, 'an engine that hangs is not waited for forever')
})

test("a failed start on a live engine stays the lab file's problem, whatever its error says", async t => {
  for (const upError of ['container web exited (1)', EOF]) {
    const { result, asked } = await failedStart(t, { upError, dies: false })
    assert.equal(result.fixBy, 'compose_file', upError)
    assert.match(
      result.hint,
      /^The lab did not start: .*Fix \.kovo\/lab\.compose\.yml using the log tails/,
    )
    assert.equal(asked.length, 1)
  }
})

// ---- Whose change setup asks about ----

const STARTED = Date.parse('2026-12-01T00:00:00.000Z')
const MIN = 60_000

/** A repo whose lab files are older than the start of setup; `manifest` undefined: no `.kovo/lab.json` yet. */
function settledRepo(t, manifest) {
  const { repo } = tempRepo(t)
  const file = join(repo, '.kovo', 'lab.json')
  const date = (path, ms) => utimesSync(path, new Date(ms), new Date(ms))
  date(join(repo, LAB_COMPOSE_FILE), STARTED - MIN)
  /** Someone other than Kovo writes `.kovo/lab.json`. */
  const edit = (value, ms) => {
    writeFileSync(file, JSON.stringify(value))
    date(file, ms)
  }
  if (manifest !== undefined) edit(manifest, STARTED - MIN)
  return {
    repo,
    file,
    edit,
    read: () => JSON.parse(readFileSync(file, 'utf8')),
    consent: () => labBootConsent(initialSetupState(STARTED), repo),
  }
}

const asksAboutManifest = consent => {
  assert.equal(consent.kind, 'ask')
  assert.match(consent.reason, /\(\.kovo\/lab\.json\)/)
}
const STRIPE = { vendors: { stripe: { uses: ['other'] } } }
const noPrompt = () => assert.fail('no key prompt')

test('build hosts Kovo learned raise no consent question, in a new or an existing lab.json', t => {
  for (const manifest of [undefined, { externalServices: [] }]) {
    const lab = settledRepo(t, manifest)
    assert.equal(recordBuildHosts(lab.repo, ['files.example.com']).kind, 'written')
    assert.deepEqual(lab.read().buildHosts, ['files.example.com'])
    assert.deepEqual(lab.consent(), { kind: 'boot' })
  }
})

test('a vendor choice recorded through Kovo raises no consent question', async t => {
  const lab = settledRepo(t, STRIPE)
  assert.equal((await chooseVendor(lab.repo, 'stripe', 'off', noPrompt)).kind, 'recorded')
  assert.equal(lab.read().vendors.stripe.use, 'off')
  recordBuildHosts(lab.repo, ['files.example.com'])
  assert.deepEqual(lab.consent(), { kind: 'boot' })
})

test("an edit made before Kovo's writes is still asked about, however many follow", async t => {
  const lab = settledRepo(t, { externalServices: [] })
  lab.edit(STRIPE, STARTED + MIN)
  recordBuildHosts(lab.repo, ['files.example.com'])
  await chooseVendor(lab.repo, 'stripe', 'off', noPrompt)
  await settleLabVendors(lab.repo)
  asksAboutManifest(lab.consent())
})

test("an edit less than a millisecond after setup started survives Kovo's write", t => {
  const lab = settledRepo(t, {})
  utimesSync(lab.file, (STARTED + 0.5) / 1000, (STARTED + 0.5) / 1000)
  assert.ok(statSync(lab.file).mtimeMs > STARTED)
  recordBuildHosts(lab.repo, ['files.example.com'])
  asksAboutManifest(lab.consent())
})

test("an edit made while Kovo waits for the user's test key is still asked about", async t => {
  const lab = settledRepo(t, STRIPE)
  const chosen = await chooseVendor(lab.repo, 'stripe', 'test', async () => {
    lab.edit({ ...STRIPE, buildHosts: ['other.example.com'] }, STARTED + MIN)
    return { kind: 'line', text: `sk_test_${'a1'.repeat(12)}` }
  })
  assert.equal(chosen.kind, 'recorded')
  asksAboutManifest(lab.consent())
})

test("an edit made after Kovo's write is still asked about", t => {
  const lab = settledRepo(t, {})
  recordBuildHosts(lab.repo, ['files.example.com'])
  assert.deepEqual(lab.consent(), { kind: 'boot' })
  lab.edit({ buildHosts: ['files.example.com', 'other.example.com'] }, STARTED + MIN)
  asksAboutManifest(lab.consent())
})

test('a lab.json Kovo creates next to an unfinished lab file does not hide that file', t => {
  const lab = settledRepo(t)
  utimesSync(join(lab.repo, LAB_COMPOSE_FILE), new Date(STARTED + MIN), new Date(STARTED + MIN))
  recordBuildHosts(lab.repo, ['files.example.com'])
  const consent = lab.consent()
  assert.equal(consent.kind, 'ask')
  assert.match(consent.reason, /lab\.compose\.yml/)
})
