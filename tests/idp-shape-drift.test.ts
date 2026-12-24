/**
 * `scripts/idp-shape-drift.mts`, run for real against a loopback server holding the vendors' documents as recorded on
 * 2026-12-23 (key material shortened): what stops a release, and what is only reported.
 * The workflows that run it are parsed, never run.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { resolve } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { load } from 'js-yaml'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO = resolve(import.meta.dirname, '..')
const SCRIPT = resolve(REPO, 'scripts', 'idp-shape-drift.mts')
const GOOGLE = 'accounts.google.com/.well-known/openid-configuration'
const GOOGLE_KEYS = 'www.googleapis.com/oauth2/v3/certs'
const MICROSOFT = 'login.microsoftonline.com/common/v2.0/.well-known/openid-configuration'
const MICROSOFT_KEYS = 'login.microsoftonline.com/common/discovery/v2.0/keys'
const MS = 'https://login.microsoftonline.com/common'

const recorded = () => ({
  [GOOGLE]: {
    issuer: 'https://accounts.google.com',
    authorization_endpoint: 'https://accounts.google.com/o/oauth2/v2/auth',
    device_authorization_endpoint: 'https://oauth2.googleapis.com/device/code',
    token_endpoint: 'https://oauth2.googleapis.com/token',
    userinfo_endpoint: 'https://openidconnect.googleapis.com/v1/userinfo',
    revocation_endpoint: 'https://oauth2.googleapis.com/revoke',
    jwks_uri: 'https://www.googleapis.com/oauth2/v3/certs',
    response_types_supported: ['code', 'token', 'id_token', 'code token', 'code id_token', 'none'],
    response_modes_supported: ['query', 'fragment', 'form_post'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['RS256'],
    scopes_supported: ['openid', 'email', 'profile'],
    token_endpoint_auth_methods_supported: ['client_secret_post', 'client_secret_basic'],
    claims_supported: [
      ...['aud', 'email', 'email_verified', 'exp', 'family_name', 'given_name', 'iat', 'iss'],
      ...['name', 'picture', 'sub'],
    ],
    code_challenge_methods_supported: ['plain', 'S256'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
  },
  [GOOGLE_KEYS]: {
    keys: [
      { kid: '943a', kty: 'RSA', use: 'sig', alg: 'RS256', e: 'AQAB', n: 'pIpn' },
      { kid: '9e7b', kty: 'RSA', use: 'sig', alg: 'RS256', e: 'AQAB', n: '7O_x' },
    ],
  },
  [MICROSOFT]: {
    issuer: 'https://login.microsoftonline.com/{tenantid}/v2.0',
    authorization_endpoint: `${MS}/oauth2/v2.0/authorize`,
    token_endpoint: `${MS}/oauth2/v2.0/token`,
    userinfo_endpoint: 'https://graph.microsoft.com/oidc/userinfo',
    jwks_uri: `${MS}/discovery/v2.0/keys`,
    response_types_supported: ['code', 'id_token', 'code id_token', 'id_token token'],
    response_modes_supported: ['query', 'fragment', 'form_post'],
    subject_types_supported: ['pairwise'],
    id_token_signing_alg_values_supported: ['RS256'],
    scopes_supported: ['openid', 'profile', 'email', 'offline_access'],
    token_endpoint_auth_methods_supported: [
      ...['client_secret_post', 'private_key_jwt', 'client_secret_basic'],
      'self_signed_tls_client_auth',
    ],
    claims_supported: [
      ...['sub', 'iss', 'cloud_instance_name', 'aud', 'exp', 'iat', 'auth_time', 'acr', 'nonce'],
      ...['preferred_username', 'name', 'tid', 'ver', 'at_hash', 'c_hash', 'email'],
    ],
  },
  [MICROSOFT_KEYS]: { keys: [{ kid: 'Xqtg', kty: 'RSA', use: 'sig', e: 'AQAB', n: 'xflo' }] },
})
type Documents = ReturnType<typeof recorded>

async function drift(t: TestContext, documents: Partial<Documents>) {
  const byPath = new Map(Object.entries(documents).map(([at, doc]) => [`/${at}`, doc]))
  const server = http.createServer((req, res) => {
    const doc = byPath.get(String(req.url))
    res.writeHead(doc === undefined ? 404 : 200, { 'content-type': 'application/json' })
    res.end(JSON.stringify(doc ?? {}))
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const mirror = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const run = await spawnAsync(t, process.execPath, [SCRIPT, '--mirror', mirror], {
    cwd: REPO,
    signal: t.signal,
  })
  const { status: code, stdout, stderr } = run
  const findings: any[] = stdout === '' ? [] : JSON.parse(stdout).findings
  return { code, stdout, stderr, findings, breaking: findings.filter(f => f.breaking) }
}

test('the vendor documents the fake was shaped after pass', async t => {
  const run = await drift(t, recorded())
  assert.equal(run.code, 0, run.stderr)
  assert.deepEqual(run.breaking, [])
  assert.match(run.stderr, /idp-shape-drift: OK/)
})

test('a changed endpoint path fails and names both URLs', async t => {
  const documents = recorded()
  documents[GOOGLE].token_endpoint = 'https://oauth2.googleapis.com/v5/token'
  const run = await drift(t, documents)
  assert.equal(run.code, 1, run.stderr)
  assert.deepEqual(run.breaking, [
    {
      vendor: 'google',
      document: 'discovery',
      field: 'token_endpoint',
      change: 'changed',
      breaking: true,
      fake: 'https://oauth2.googleapis.com/token',
      live: 'https://oauth2.googleapis.com/v5/token',
    },
  ])
  assert.match(run.stderr, /BREAKING {2}google discovery token_endpoint/)
})

test('a new optional claim is reported and passes', async t => {
  const documents = recorded()
  documents[MICROSOFT].claims_supported.push('favourite_colour')
  const run = await drift(t, documents)
  assert.equal(run.code, 0, run.stderr)
  const claims = run.findings.find(
    f => f.vendor === 'microsoft' && f.field === 'claims_supported' && f.change === 'added',
  )
  assert.ok(claims.live.includes('favourite_colour'))
})

test('a removed claim, a new signing algorithm and a key of another algorithm each fail', async t => {
  const documents = recorded()
  documents[GOOGLE].claims_supported = documents[GOOGLE].claims_supported.filter(c => c !== 'email')
  documents[MICROSOFT].id_token_signing_alg_values_supported.push('ES256')
  documents[GOOGLE_KEYS].keys[1]!.alg = 'PS256'
  const run = await drift(t, documents)
  assert.equal(run.code, 1, run.stderr)
  assert.deepEqual(
    run.breaking.map(f => [f.vendor, f.field, f.change]),
    [
      ['google', 'claims_supported', 'removed'],
      ['google', 'alg', 'changed'],
      ['microsoft', 'id_token_signing_alg_values_supported', 'added'],
    ],
  )
})

test('a document that cannot be read is an error, never a pass', async t => {
  const { [MICROSOFT_KEYS]: _missing, ...documents } = recorded()
  const run = await drift(t, documents)
  assert.equal(run.code, 2)
  assert.equal(run.stdout, '')
  assert.match(run.stderr, /cannot read https:\/\/login\.microsoftonline\.com.*HTTP 404/)
})

const workflow = (name: string): any =>
  load(readFileSync(resolve(REPO, '.github', 'workflows', name), 'utf8'))

test('only a release asks for an unreadable vendor document to be a warning', () => {
  const { on } = workflow('idp-shape-drift.yml')
  const input = on.workflow_call.inputs.unreadable_is_warning
  assert.equal(input.type, 'boolean')
  assert.equal(input.default, false)
  assert.equal(on.workflow_dispatch, null, 'a manual run takes no inputs, so it stays red')
  const release = workflow('release.yml').jobs['idp-shape-drift']
  assert.equal(release.uses, './.github/workflows/idp-shape-drift.yml')
  assert.equal(release.with.unreadable_is_warning, true)
})

test('the workflow step passes exit 2 only when asked to, and always fails exit 1', () => {
  const job = workflow('idp-shape-drift.yml').jobs['idp-shape-drift']
  const step = job.steps.find((s: any) => s.name === 'Compare shapes')
  assert.equal(job['continue-on-error'], undefined)
  assert.equal(step['continue-on-error'], undefined)
  assert.deepEqual(step.env, { UNREADABLE_IS_WARNING: '${{ inputs.unreadable_is_warning }}' })
  const script: string = step.run
  assert.match(script, /^node scripts\/idp-shape-drift\.mts 2> summary\.txt \|\| code=\$\?$/m)
  const branch = script.match(
    /^if \[\[ "\$code" -eq 2 && "\$UNREADABLE_IS_WARNING" == 'true' \]\]; then\n([\s\S]*?)^fi$/m,
  )
  assert.ok(branch, 'one branch, taken for exit 2 with the input true')
  const body = branch[1]!
  assert.match(body, /echo "::warning::/)
  assert.match(body, />> "\$GITHUB_STEP_SUMMARY"/)
  assert.match(body, /^ +exit 0$/m)
  const rest = script.replace(branch[0], '')
  assert.deepEqual(
    rest.match(/\bexit [^)\n]+$/gm),
    ['exit "$code"'],
    'every other code is passed on',
  )
  assert.deepEqual(rest.match(/\bcode=.*$/gm), ['code=0', 'code=$?'])
  assert.ok(rest.trimEnd().endsWith('\nexit "$code"'))
})
