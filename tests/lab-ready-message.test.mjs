/**
 * The ready message of `kovo lab boot`, and what the closing message of `kovo setup` shares with it: where the user opens the lab on this computer, and which addresses the app's pages
 * may call that answer only inside the lab. Hermetic: a finished boot job in a temp home, no Docker and no network.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { harness } from './helpers/cli-setup-harness.ts'
import { keepStartedFiles } from './helpers/started-files.mjs'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const load = file => import(pathToFileURL(join(SRC, file)).href)
const { JOB_SCHEMA, publishJob } = await load('background-job.mjs')
const { labClerkWiring } = await load('lab-clerk.mjs')
const { LAB_MAIL_REPORT } = await load('lab-ext.mjs')
const { FIREBASE } = await load('lab-firebase.mjs')
const { serviceReports } = await load('lab-sign-in-services.mjs')
const { signInReports } = await load('lab-idp.mjs')
const { notCoveredReports } = await load('lab-repo-config.mjs')
const { supabaseReports } = await load('lab-supabase.mjs')
const { labJobName } = await load('setup-jobs.mjs')
const { cmdLabBoot } = await load('setup-lab-commands.mjs')
const { createContext } = await load('util.mjs')

const APP = 'http://app-a-web:3000'
const GATEWAY = 'http://app-a-supabase:8000'
const OPEN = ' Open it on this computer at http://127.0.0.1:3000.'
const ONLY_IN_LAB =
  " Pages that call any of these work only through Kovo's own browser, because they answer only inside the lab: "
const NO_SIGN_IN = signInReports({ kind: 'off' })
const SUPABASE = supabaseReports({
  kind: 'on',
  url: GATEWAY,
  postgres: '17',
  untested: ['realtime'],
  notes: [],
  settings: [],
})
const signIn = (...kinds) =>
  signInReports({
    kind: 'on',
    providers: kinds.map(kind => ({ kind, redirectUris: ['/callback'] })),
    accounts: [],
  })
const published = port => ({ kind: 'published', port, url: `http://127.0.0.1:${port}` })

/** The `kovo lab boot --json` message for a boot that finished ready with these vendor reports and host ports. */
async function readyMessage(t, vendors, ports) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-ready-message-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const repo = join(home, 'app-a')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, '.kovo', 'lab.compose.yml'), 'services: {}\n')
  const task = {
    ...{
      kind: 'lab_boot',
      repo,
      labSource: async () => ({ kind: 'host', path: repo }),
      source: 'host',
      composeFile: '.kovo/lab.compose.yml',
    },
    ...{ service: null, port: null, projectId: null, learnBuildHosts: false },
  }
  const result = {
    ...{
      kind: 'ready',
      origin: APP,
      projectId: '11111111-1111-4111-8111-111111111111',
      services: [],
    },
    ...{
      externalServices: [],
      warnings: [],
      blockedHosts: [],
      baseImageRegistries: [],
      credentialChecks: [],
    },
    ...{
      vendors: [LAB_MAIL_REPORT, ...vendors],
      buildHosts: { kind: 'not_built' },
      hostPorts: { kind: 'ports', ports },
    },
  }
  const record = {
    schema: JOB_SCHEMA,
    pid: process.pid,
    identity: null,
    task,
    startedAt: Date.now(),
  }
  publishJob(join(home, '.kovo'), labJobName(repo), { ...record, kind: 'finished', result })
  keepStartedFiles(join(home, '.kovo'), repo, result)
  let stdout = ''
  const ctx = createContext({
    env: {},
    homedir: home,
    cwd: repo,
    stderr: () => {},
    stdout: text => (stdout += text),
  })
  const unused = () => async () => assert.fail('the finished boot is reported, not started again')
  // The lab still runs: only then is a finished boot's "ready" handed out.
  const labLive = async () => ({ kind: 'live' })
  await cmdLabBoot(ctx, { repo, json: true }, { spawnJob: unused, labLive })
  const envelope = JSON.parse(stdout)
  assert.equal(envelope.status, 'ok', stdout)
  return envelope.data.message
}

test('a lab whose pages call nothing lab-only gets the plain line', async t => {
  const message = await readyMessage(t, NO_SIGN_IN, [published(3000)])
  assert.ok(message.includes(`${OPEN} Email:`), message)
  assert.ok(!message.includes(ONLY_IN_LAB), message)
})

test('each sign-in provider the lab turns on is named with its origin', async t => {
  const message = await readyMessage(t, signIn('google', 'oidc'), [published(3000)])
  const named =
    "the lab's fake Google sign-in (https://accounts.google.com), " +
    "the lab's fake OpenID Connect sign-in (http://mock-idp:8080)."
  assert.ok(message.includes(`${OPEN}${ONLY_IN_LAB}${named}`), message)
})

test('a Supabase lab names the gateway, and no sign-in provider it does not use', async t => {
  const message = await readyMessage(t, [...NO_SIGN_IN, ...SUPABASE], [published(3000)])
  assert.ok(message.includes(`${OPEN}${ONLY_IN_LAB}the Supabase gateway (${GATEWAY}). `), message)
})

test("the app's own lab address is named when only another port is published", async t => {
  const message = await readyMessage(t, NO_SIGN_IN, [published(4000)])
  assert.ok(message.includes(`${ONLY_IN_LAB}the app's lab address (${APP}).`), message)
})

test('a lab with no reachable published port gets no line', async t => {
  for (const ports of [[], [{ kind: 'not_forwarded', port: 3000, reason: 'in use' }]]) {
    const message = await readyMessage(t, SUPABASE, ports)
    assert.ok(
      !message.includes('Open it on this computer') && !message.includes(ONLY_IN_LAB),
      message,
    )
  }
})

test('each service the lab leaves out is named as untested, with why, and is no address to open', async t => {
  const left = notCoveredReports([
    { name: 'WhatsApp', why: 'off' },
    { name: 'supabase', why: 'hosted' },
  ])
  const message = await readyMessage(t, left, [published(3000)])
  assert.ok(message.includes(' WhatsApp is not in the lab (off), so untested.'), message)
  assert.ok(message.includes(' supabase is not in the lab (hosted), so untested.'), message)
  assert.ok(!message.includes(ONLY_IN_LAB), message)
})

test('the closing message of setup says what the lab does not cover in the words of the ready message, also in a later call', async t => {
  const on = {
    ...{ kind: 'on', projectId: 'demo-app', authDomain: 'demo-app.firebaseapp.com' },
    firestore: { kind: 'off' },
  }
  const firebase = serviceReports([{ entry: FIREBASE, on }], [], 'plain', 'none')
  const clerkReport = {
    vendor: 'clerk',
    use: 'test',
    decidedBy: 'user',
    untested: ['webhooks'],
    note: '',
    routes: [],
  }
  const keys = {
    kind: 'user_keys',
    frontendHost: null,
    publishableKey: null,
    notes: ['the webhook handler is not tested'],
  }
  const clerk = labClerkWiring(keys, [clerkReport], []).vendors
  const cases = [
    { left: firebase, says: /Not in the lab, so untested: sign-in with Google through Firebase, / },
    {
      left: clerk,
      says: / Clerk: using your Clerk development keys from \.kovo\/\.env\. the webhook handler is not tested\./,
    },
    { left: [], says: null },
  ]
  for (const { left, says } of cases) {
    const vendors = [...NO_SIGN_IN, ...left]
    // Setup has chosen no app there, so the commands in it name the folder.
    const boot = (await readyMessage(t, vendors, [])).replace(/ --repo \S+/g, '')
    const h = harness(t)
    const { labBoot } = h.setup
    h.setup.labBoot = async (...args) => ({
      ...(await labBoot(...args)),
      vendors: [LAB_MAIL_REPORT, ...vendors],
    })
    const first = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
    const later = await h.cli(['setup', '--json'])
    for (const { data } of [first, later]) {
      assert.equal(data.complete, true, data.message)
      // The stand-ins that leave nothing out stay with the ready message of the boot.
      assert.ok(!data.message.includes(LAB_MAIL_REPORT.note), data.message)
      for (const { note } of left)
        for (const message of [boot, data.message])
          assert.equal(message.split(` ${note}.`).length, 2, message)
      if (says === null) assert.doesNotMatch(data.message, /untested|not tested/)
      else assert.match(data.message, says)
    }
  }
})
