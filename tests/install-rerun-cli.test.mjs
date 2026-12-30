/**
 * Four CLI edges a full install on a real app showed (hermetic: a fake Docker runner, a 127.0.0.1 fake of the server
 * functions, temp dirs):
 *   - a tag an older CLI saved follows the new CLI's pin; only this command's `--tag` or KOVO_IMAGE overrides it, and the
 *     command that fixes a refused server is the envelope's own remediation;
 *   - a 403 on the checked page after a finished sign-in is the page refusing the account, never its credentials;
 *   - redaction keeps Kovo's own prose and still removes a real token;
 *   - automatic sign-in fakes are `decidedBy: kovo`, and lab services run without proxy variables.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { redactText } from '../packages/cli/src/fix-prompt.mjs'
import { egressOverride } from '../packages/cli/src/lab-egress.mjs'
import { signInReports } from '../packages/cli/src/lab-idp.mjs'
import { consentedKovoContainer } from '../packages/cli/src/lab-network.mjs'
import { cmdPersonaTest } from '../packages/cli/src/persona.mjs'
import { labBootFixes } from '../packages/cli/src/setup-job-report.mjs'
import { runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { enableLocalLab, readState, writeState } from '../packages/cli/src/stack.mjs'
import { cmdUp } from '../packages/cli/src/stack-up.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { parseInstallMetadata } from '../packages/cli/src/version.mjs'
import * as wire from '../packages/cli/src/wire.mjs'

const REPOSITORY = 'ghcr.io/kovo-sh/kovo'
const OLD_TAG = 'sha-aaaaaaa'
const NEW_TAG = 'sha-bbbbbbb'
const NEW_COMMIT = 'b'.repeat(40)
const install = parseInstallMetadata({
  json: JSON.stringify({
    ref: 'main',
    commit: NEW_COMMIT,
    server: { kind: 'exact', imageTag: NEW_TAG },
  }),
  ref: null,
})

function tempHome(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-rerun-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** The reinstalled CLI (it pins NEW_TAG) on a home an older CLI set up with OLD_TAG; every image is what its tag says. */
function reinstalled(t, env = {}) {
  const home = tempHome(t)
  writeState(home, { tag: OLD_TAG })
  const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
  const runner = async (_command, args) => {
    if (args[0] === 'version')
      return ok(JSON.stringify({ Server: { Version: '27.3.1', ApiVersion: '1.47' } }))
    if (args[0] === 'compose' && args.includes('version')) return ok('v2.29.1\n')
    if (args[0] === 'compose' && args.includes('ps')) return ok('kovoid\n')
    if (args[0] !== 'inspect') return ok()
    const pinFile = () => readFileSync(join(home, 'compose.kovo-cli.yml'), 'utf8')
    const image = args.at(-1) === 'kovoid' ? pinFile() : args.at(-1)
    const revision = image.includes(NEW_TAG) ? NEW_COMMIT : 'a'.repeat(40)
    return ok(JSON.stringify({ 'org.opencontainers.image.revision': revision }))
  }
  let stdout = ''
  const ctx = {
    ...createContext({
      env,
      homedir: home,
      runner,
      readTextFile: path => {
        throw Object.assign(new Error(`ENOENT: ${path}`), { code: 'ENOENT' })
      },
      sleep: async () => {},
      stdout: text => (stdout += text),
      stderr: () => {},
    }),
    request: async () => ({ status: 200, headers: {}, text: 'ok' }),
    installSource: () => install,
  }
  return { home, ctx, envelope: () => JSON.parse(stdout) }
}

test('a tag an older CLI saved follows the pin when a lab boot restarts Kovo after a reinstall', async t => {
  const { home, ctx } = reinstalled(t)
  assert.deepEqual(await enableLocalLab(ctx, home), { kind: 'enabled' })
  assert.equal(readState(home).tag, NEW_TAG)
})

test('only an explicit --tag or KOVO_IMAGE is named as an override of the pin', async t => {
  const tagged = reinstalled(t)
  assert.equal(
    await cmdUp(tagged.ctx, { dir: tagged.home, json: true, wait: false, tag: OLD_TAG }),
    1,
  )
  assert.match(tagged.envelope().data.message, new RegExp(`--tag ${OLD_TAG} overrides the pin`))

  const image = reinstalled(t, { KOVO_IMAGE: `${REPOSITORY}:${OLD_TAG}` })
  assert.equal(await cmdUp(image.ctx, { dir: image.home, json: true, wait: false }), 1)
  const { message } = image.envelope().data
  assert.match(message, /KOVO_IMAGE=\S+ overrides the pin/)
  assert.doesNotMatch(message, /--tag sha-/, "the saved tag is nobody's override")
})

test("a refused server's fix command is the remediation of the lab boot and of the start job", async t => {
  const { home, ctx } = reinstalled(t, { KOVO_IMAGE: `${REPOSITORY}:${OLD_TAG}` })
  const fix = `kovo up --dir ${home} --pull --json`
  const docker = async args => ({
    code: 0,
    stdout: args[0] === 'ps' ? 'kovoid\n' : '[]',
    stderr: '',
  })
  const looked = await consentedKovoContainer({ kovoProject: 'kovo', docker }, () =>
    enableLocalLab(ctx, home),
  )
  assert.equal(looked.kind, 'failed')
  assert.ok(looked.reason.includes(fix))
  const failed = { kind: 'failed', fixBy: 'kovo', fixes: looked.fixes }
  assert.deepEqual(
    labBootFixes(failed).map(f => f.command),
    [fix, 'kovo lab boot --json'],
  )
  // A job record an older CLI wrote has no `fixes`.
  assert.deepEqual(
    labBootFixes({ kind: 'failed', fixBy: 'kovo' }).map(f => f.command),
    ['kovo lab boot --json'],
  )

  const refusing = {
    runtime: () => ({
      ensureRunning: async () => ({
        kind: 'ready',
        engine: 'native',
        dockerArgv: a => ['docker', ...a],
        composeArgv: a => ['docker', 'compose', ...a],
      }),
    }),
    loadImages: async () => {},
    imageDownloads: async () => [],
    startStack: () => cmdUpError(ctx, home),
  }
  await runJobTask(ctx, home, 'start', { kind: 'start' }, refusing, 0)
  const { result } = JSON.parse(readFileSync(join(home, 'run', 'start.json'), 'utf8'))
  assert.equal(result.kind, 'error')
  assert.deepEqual(
    result.fixes.map(f => f.command),
    [fix],
  )
})

/** The error `kovo up` throws for a refused server (its text mode does not turn it into an envelope). */
const cmdUpError = (ctx, home) => cmdUp(ctx, { dir: home, wait: false })

const PROJECT = '11111111-1111-4111-8111-111111111111'
const ORIGIN = 'http://app-a-web:3000'
const login = {
  id: 'id-alice',
  handle: 'alice',
  roleLabel: 'member',
  tenantRef: 'org-a',
  privilege: 'member',
  authKind: 'login',
  loginConfig: { adapter: 'browser_session', email: 'alice@app-a.test' },
  originAllowlist: [ORIGIN],
  signInCheck: null,
}

/** The `kovo persona test alice --json` envelope for one answer of the server. */
async function personaTest(t, persona, answer) {
  const names = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const handlers = {
    projectData: () => ({ assets: [{ origin: ORIGIN, thirdParty: false }], personas: [persona] }),
    testPersonaAuthAction: () => ({
      origin: ORIGIN,
      path: '/admin',
      signIn: null,
      outcome: 'rejected',
      authHint: 'Rejected with auth error — verify credentials or session freshness',
      ...answer,
    }),
  }
  const server = createServer((req, res) => {
    req.resume().on('end', () => {
      const name = names.get(new URL(req.url, ORIGIN).pathname.split('/').at(-1))
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(wire.encodePayload({ result: handlers[name]() }).t))
    })
  })
  await new Promise(done => server.listen(0, '127.0.0.1', done))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const home = tempHome(t)
  let stdout = ''
  const ctx = createContext({
    env: {},
    homedir: home,
    cwd: home,
    stdout: text => (stdout += text),
    stderr: () => {},
  })
  const url = `http://127.0.0.1:${server.address().port}`
  await cmdPersonaTest(
    ctx,
    { dir: home, url, token: 'a'.repeat(64), project: PROJECT, json: true },
    ['alice'],
  )
  return JSON.parse(stdout)
}

test('a 403 after a finished sign-in is the page refusing the persona, never remove advice', async t => {
  const env = await personaTest(t, login, { status: 403 })
  assert.match(
    env.data.message,
    /Persona alice signed in; \S+\/admin \(HTTP 403\) refused this persona \(likely the role\)/,
  )
  assert.equal(env.data.check.outcome, 'page_refused')
  assert.doesNotMatch(JSON.stringify(env), /remove|rejected|verify credentials/i)
  assert.match(env.remediation[0].command, /^kovo persona test alice .*--verify-path '\/<path>'/)
})

test('a refusal of the credentials stays rejected, with the remove advice', async t => {
  const remove = `kovo persona remove alice --project ${PROJECT} --json`
  const refusedSignIn = {
    status: null,
    signIn: {
      step: 'completion',
      url: `${ORIGIN}/login`,
      httpStatus: 401,
      errorResponses: [],
      blockedRequests: [],
      providerControl: null,
      inputs: { identifier: true, password: true, oneTimeCode: false, ssoLink: false },
    },
  }
  // A stored token never signed in, so its 401 or 403 is about the token.
  const token = { ...login, authKind: 'header', loginConfig: null }
  for (const [persona, answer] of [
    [login, refusedSignIn],
    [token, { status: 401 }],
    [token, { status: 403 }],
  ]) {
    const env = await personaTest(t, persona, answer)
    assert.match(env.data.message, /did not sign in \(rejected\)/)
    assert.equal(env.data.check.outcome, 'rejected')
    assert.equal(env.remediation[0].command, remove)
  }
})

test("redaction keeps Kovo's own sentence and still removes a real token", () => {
  const prose =
    'an app whose own scripts send a token refuses it; or this account may not open that path.'
  assert.equal(redactText(prose), prose)
  assert.equal(
    redactText('Basic authentication, or a bearer credential.'),
    'Basic authentication, or a bearer credential.',
  )
  for (const secret of ['abc123def456', 'dXNlcjpwYXNz', 'opaque_session', 'aaaaaa.bbbbbb'])
    assert.equal(redactText(`sent token ${secret} to it`), 'sent token [redacted] to it')
  assert.equal(redactText('Authorization: Bearer onlyletters'), 'Authorization: [redacted]')
})

test('sign-in fakes nobody was asked about are decided by kovo', () => {
  const reports = signInReports({ kind: 'on', providers: [{ kind: 'google' }, { kind: 'oidc' }] })
  assert.deepEqual(
    reports.map(r => [r.vendor, r.decidedBy]),
    [
      ['google', 'kovo'],
      ['oidc', 'kovo'],
    ],
  )
})

test('lab services run without proxy variables, except one the lab file sets', () => {
  const model = {
    services: {
      web: { networks: { default: null } },
      own: { networks: { default: null }, environment: { HTTP_PROXY: 'http://squid:3128' } },
    },
    networks: { default: {} },
  }
  const net = {
    subnet: '10.9.8.0/24',
    ipRange: '10.9.8.0/25',
    gateway: '10.9.8.1',
    gate: '10.9.8.254',
  }
  const yaml = egressOverride('{"services":{}}', model, [], { default: net }, { kind: 'off' })
  const { web, own } = JSON.parse(yaml.replace(/!override (\[[^\]]*\])/g, '$1')).services
  const names = ['ALL_PROXY', 'HTTPS_PROXY', 'HTTP_PROXY', 'all_proxy', 'http_proxy', 'https_proxy']
  // Compose removes a null variable from the container; a missing key would let the engine client's own proxy in.
  assert.deepEqual(web.environment, Object.fromEntries(names.map(name => [name, null])))
  assert.equal('HTTP_PROXY' in own.environment, false)
})
