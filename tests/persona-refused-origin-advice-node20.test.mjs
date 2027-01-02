/**
 * `kovo persona test` still gives its verdict and advice on the oldest Node.js the CLI accepts (packages/cli/package.json `engines`:
 * >=20.11.0) when the app sends the sign-in to an origin the persona may not use, or keeps no session after it. Hermetic: the real
 * CLI process against a loopback fake of the server functions. `URL.parse` came with Node 22.1, so a preload removes it to stand in
 * for Node 20.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { labProjectName } from '../packages/cli/src/lab-engine.mjs'
import { recordPath } from '../packages/cli/src/lab-record.mjs'
import * as wire from '../packages/cli/src/wire.mjs'
import { listenDisposable, spawnDisposable } from './helpers/disposable.ts'

const CLI = fileURLToPath(new URL('../packages/cli/bin/kovo.mjs', import.meta.url))
const PROJECT = '11111111-1111-4111-8111-111111111111'
const ORIGIN = 'http://app-a-web:3000'
const ELSEWHERE = 'https://id.example.test'
const WITHOUT_URL_PARSE = ['--import', 'data:text/javascript,delete URL.parse']

const REFUSED = {
  ...{
    method: 'GET',
    resourceType: 'document',
    url: `${ELSEWHERE}/login`,
    code: 'origin',
    reason: 'not an origin of this persona',
  },
  ...{ needed: true, refusedBy: 'origin_limit', overHttps: false, ledNowhere: false },
}
const RETURNED = {
  ...{ responder: 'app', method: 'GET', url: `${ORIGIN}/callback`, status: 500, codes: [] },
  message: null,
}

/** The CLI process on a persona whose sign-in failed for `cause`, in the folder of a booted lab when `service` names its app. */
async function testPersona(t, cause, nodeArgs, service = null) {
  const signIn = {
    ...{
      step: 'open_sign_in',
      url: `${ORIGIN}/login`,
      httpStatus: 200,
      pageLoad: 'finished',
      inputs: null,
      errorResponses: [],
    },
    ...{ blockedRequests: [REFUSED], providerControl: null, notRunning: null, forms: null },
    cause,
  }
  const persona = {
    ...{
      id: 'id-ada',
      handle: 'ada',
      roleLabel: 'member',
      tenantRef: 'org-a',
      privilege: 'member',
      authKind: 'login',
    },
    ...{
      loginConfig: { adapter: 'browser_session', email: 'ada@app-a.test' },
      originAllowlist: [ORIGIN],
      signInCheck: null,
    },
  }
  const names = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const { port } = await listenDisposable(
    t,
    (req, res) => {
      req.resume()
      req.on('end', () => {
        const name = names.get(new URL(req.url, 'http://x').pathname.split('/').at(-1))
        const check = { outcome: 'failed', origin: ORIGIN, path: '/', status: null, signIn }
        const result = name === 'testPersonaAuthAction' ? check : { personas: [persona] }
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify(wire.encodePayload({ result }).t))
      })
    },
    { host: '127.0.0.1' },
  )
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-refused-origin-')))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  if (service !== null) {
    const file = recordPath(home, labProjectName(home))
    const restore = {
      ...{ args: [], override: 'o.yml', service, network: 'n', alias: 'app-a-web' },
      ...{ root: home, copied: false, composeFile: 'c.yml' },
    }
    mkdirSync(dirname(file), { recursive: true })
    writeFileSync(file, JSON.stringify({ projectId: PROJECT, origin: ORIGIN, restore }), {
      mode: 0o600,
    })
  }
  const args = [
    'persona',
    'test',
    'ada',
    '--project',
    PROJECT,
    '--url',
    `http://127.0.0.1:${port}`,
    '--dir',
    home,
    '--json',
  ]
  const { child } = spawnDisposable(t, process.execPath, [...nodeArgs, CLI, ...args], {
    cwd: home,
    env: { PATH: process.env.PATH, HOME: home, KOVO_TOKEN: 'a'.repeat(64) },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let stdout = ''
  let stderr = ''
  child.stdout.on('data', text => (stdout += text))
  child.stderr.on('data', text => (stderr += text))
  await new Promise((resolve, reject) => child.on('error', reject).on('close', resolve))
  return `${stdout}${stderr}`
}

for (const kind of ['origin_not_allowed', 'redirect_not_allowed']) {
  for (const [runtime, nodeArgs] of [
    ['this Node.js', []],
    ['a Node.js without URL.parse', WITHOUT_URL_PARSE],
  ]) {
    test(`${kind}: the advice names the origin to allow on ${runtime}`, async t => {
      const cause = { kind, refused: REFUSED, requests: 1, lost: 'sign_in' }
      const said = await testPersona(t, cause, nodeArgs)
      assert.doesNotMatch(said, /is not a function/)
      assert.match(said, /ada did not sign in \(failed\)/)
      assert.ok(said.includes(`--origin ${ELSEWHERE}`), said)
    })
  }
}

test('no_session_after_provider: the advice names the log of the app on a Node.js without URL.parse', async t => {
  const cause = { kind: 'no_session_after_provider', returned: RETURNED }
  const said = await testPersona(t, cause, WITHOUT_URL_PARSE, 'storefront')
  assert.doesNotMatch(said, /is not a function/)
  assert.match(said, /ada did not sign in \(failed\)/)
  assert.ok(said.includes('kovo lab logs storefront --json'), said)
})
