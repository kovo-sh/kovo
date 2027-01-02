/**
 * Persona session custody keeps every well-formed entry whole at any count or length, reports every entry it refuses,
 * and has one size limit: the whole snapshot, refused as a unit.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { registerBrowserSessionPersonaFromAction } from '../src/server/boundary/auth/browser-session-auth.ts'
import {
  normalizePersonaExtraHeaders,
  readPersonaExtraHeadersFile,
  writePersonaExtraHeadersFile,
} from '../src/server/boundary/custody/persona-extra-headers.ts'
import { decodeCapture } from '../src/server/boundary/custody/session-snapshot-codec.ts'
import { scopeToPersona } from '../src/server/boundary/custody/session-snapshot-scope.ts'
import {
  commitCapturedSession,
  commitPersonaSessionSnapshot,
  readPersonaCapture,
} from '../src/server/boundary/custody/session-snapshot-store.ts'
import {
  cleanCookieDomain,
  cookieAppliesToOrigin,
  frameForSessionOrigin,
  type MintedPersonaSession,
  normalizePersonaBundle,
  type PersonaCredentialBundle,
} from '../src/server/boundary/custody/vault-bundle.ts'
import { heldSessionOf } from './helpers/session-file-state.ts'
import { readProjectPersonaLoginConfig } from '../src/server/boundary/custody/vault.ts'
import { looksLikeCookieHeaderString } from '../src/server/boundary/custody/vault-secret-needles.ts'
import { PERSONA_SESSION_SNAPSHOT_BUDGET } from '../src/server/run-safety-budgets.ts'
import { Store } from '../src/server/store.ts'
import { writeCaptureCredential } from './helpers/persona-capture-file.ts'

const APP = requireCanonicalOrigin('https://app.custody.example')
const BEARER = `Bearer ${'t'.repeat(9_000)}`
const LONG_NAME = `X-${'n'.repeat(80)}`
const LIMIT = PERSONA_SESSION_SNAPSHOT_BUDGET.maxSerializedBytes

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-custody-caps-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function captureWarnings(t: TestContext): () => Array<Record<string, unknown>> {
  const warn = t.mock.method(console, 'warn', () => {})
  return () => warn.mock.calls.map(call => JSON.parse(String(call.arguments[0])))
}

const manyHeaders = (count: number): Record<string, string> =>
  Object.fromEntries(Array.from({ length: count }, (_, i) => [`X-Custom-${i}`, `value-${i}`]))

const cookie = (name: string, value: string, domain = 'app.custody.example') => ({
  name,
  value,
  domain,
  path: '/',
})

const sessionOf = (bundle: PersonaCredentialBundle): MintedPersonaSession => ({
  headerType: 'cookie',
  value: 'sid=abc',
  adapterUsed: 'test',
  bundle,
})

test('a 9 KB bearer, a 9 KB cookie and 41 headers survive disk and reach the wire together', async t => {
  const warnings = captureWarnings(t)
  const path = join(tempDir(t), 'persona.session')
  const sid = 's'.repeat(9_000)
  const headers = { ...manyHeaders(39), [LONG_NAME]: 'kept', Authorization: BEARER }
  const received: Array<Record<string, unknown>> = []
  const server = createServer({ maxHeaderSize: 64 * 1024 }, (req, res) => {
    received.push(req.headers)
    res.end()
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(async () => {
    server.closeAllConnections()
    await new Promise(resolve => server.close(resolve))
  })
  const origin = requireCanonicalOrigin(
    `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
  )

  commitPersonaSessionSnapshot(
    path,
    sessionOf({ cookies: [cookie('sid', sid, '127.0.0.1')], attachments: [{ origin, headers }] }),
  )
  const frame = frameForSessionOrigin(heldSessionOf(path), [origin], origin)
  assert.ok(frame)
  assert.deepEqual(frame.headers, { ...headers, Cookie: `sid=${sid}` })
  await (await fetch(origin, { headers: frame.headers })).arrayBuffer()
  assert.equal(received[0]?.authorization, BEARER)
  assert.equal(received[0]?.cookie, `sid=${sid}`)
  assert.equal(received[0]?.[LONG_NAME.toLowerCase()], 'kept')
  assert.equal(received[0]?.['x-custom-38'], 'value-38')
  assert.deepEqual(warnings(), [])
})

test('refused entries are reported by kind and reason, never by value or off-grammar name', t => {
  const warnings = captureWarnings(t)
  const bundle = normalizePersonaBundle({
    cookies: [cookie('ok', '1'), cookie('sid', 'secret;value')],
    headers: {
      'X-Ok': 'yes',
      'Authorization: Bearer pasted-secret': 'x',
      'X-Split': 'secret\r\nvalue',
      Host: 'other.example',
    },
  })
  assert.deepEqual(bundle?.headers, { 'X-Ok': 'yes' })
  assert.deepEqual(
    bundle?.cookies?.map(c => c.name),
    ['ok'],
  )
  const type = 'custody.entry.rejected'
  assert.deepEqual(warnings(), [
    { type, kind: 'cookie', reason: 'invalid_value', name: 'sid' },
    { type, kind: 'header', reason: 'invalid_name' },
    { type, kind: 'header', reason: 'invalid_value', name: 'X-Split' },
    { type, kind: 'header', reason: 'connection_header', name: 'Host' },
  ])
})

test('operator extra headers keep any count and length, and still reject bad syntax', t => {
  const path = join(tempDir(t), 'credential')
  const input = { ...manyHeaders(40), [LONG_NAME]: 'kept', 'X-Large': 'v'.repeat(9_000) }
  const headers = normalizePersonaExtraHeaders(input, { authKind: 'bearer' })
  assert.deepEqual({ ...headers }, input)
  writePersonaExtraHeadersFile(path, headers)
  assert.deepEqual(readPersonaExtraHeadersFile(path), { kind: 'declared', headers: input })
  for (const bad of [{ 'X Bad': 'v' }, { 'X-Bad': 'a\r\nb' }])
    assert.throws(() => normalizePersonaExtraHeaders(bad, { authKind: 'bearer' }), /Persona header/)
})

test('a glob rule gives an unmapped sibling origin nothing and still covers its own subdomains', () => {
  const other = requireCanonicalOrigin('https://other.example')
  const session = sessionOf({
    headers: { Authorization: BEARER },
    attachments: [{ origin: 'https://*.custody.example' }],
  })
  const allowlist = [APP, other]
  assert.equal(frameForSessionOrigin(session, allowlist, other), null)
  assert.equal(frameForSessionOrigin(session, allowlist, APP)?.headers.Authorization, BEARER)
})

test('IPv6 cookie domains are kept in URL form and scoped to exactly that host', () => {
  for (const raw of ['[::1]', '::1', '[0:0:0:0:0:0:0:1]', '.[::1]'])
    assert.equal(cleanCookieDomain(raw), '[::1]', raw)
  for (const raw of ['[::1', '::1]', 'app.example:8080', '[::1]:3000', ':::', '[fe80::1%eth0]'])
    assert.equal(cleanCookieDomain(raw), null, raw)
  const [kept] = normalizePersonaBundle({ cookies: [cookie('sid', '1', '[::1]')] })!.cookies!
  assert.equal(cookieAppliesToOrigin(kept!, new URL('http://[::1]:3000')), true)
  assert.equal(cookieAppliesToOrigin(kept!, new URL('http://[::2]:3000')), false)
})

test('long and bracketed cookie names read as cookie pairs; URLs and JSON do not', () => {
  for (const text of ['app[session]=abc', `${'n'.repeat(80)}=abc`, 'app[a]=1; b=2'])
    assert.equal(looksLikeCookieHeaderString(text), true, text)
  for (const text of ['https://app.example/cb?code=abc', '{"token":"a=b"}', 'a b=c'])
    assert.equal(looksLikeCookieHeaderString(text), false, text)
})

test('all 36 approved identity-provider origins are stored', t => {
  const store = new Store(tempDir(t))
  t.after(() => store.close())
  const project = store.createProject({
    requestId: randomUUID(),
    name: 'Custody caps',
    seeds: [APP],
  })
  const idpOrigins = Array.from({ length: 36 }, (_, i) => `https://idp-${i}.example.com`)
  const persona = registerBrowserSessionPersonaFromAction(store, {
    requestId: randomUUID(),
    projectId: project.id,
    handle: 'alice',
    roleLabel: 'member',
    originAllowlist: [APP],
    storageState: { cookies: [cookie('sid', 'abc')], origins: [] },
    idpOrigins,
  })
  const row = readProjectPersonaLoginConfig(store, project.id, persona.id)
  assert.deepEqual((row?.loginConfig as { idpOrigins?: string[] }).idpOrigins, idpOrigins)
})

test('a snapshot is stored whole up to the byte limit and refused whole one byte past it', t => {
  const warnings = captureWarnings(t)
  const bundleOf = (chars: number) => ({
    v: 2 as const,
    storageByOrigin: { [APP]: { localStorage: { cache: 'x'.repeat(chars) } } },
  })
  const room = LIMIT - Buffer.byteLength(JSON.stringify(bundleOf(0)))
  assert.deepEqual(normalizePersonaBundle(bundleOf(room)), bundleOf(room))
  assert.deepEqual(warnings(), [])
  assert.throws(() => normalizePersonaBundle(bundleOf(room + 1)), /snapshot \(persona_bundle\)/)
  assert.deepEqual(warnings(), [
    {
      type: 'custody.snapshot.budget_exceeded',
      plane: 'persona_bundle',
      bytes: LIMIT + 1,
      maxSerializedBytes: LIMIT,
    },
  ])
})

test('an oversized IndexedDB snapshot is refused and leaves the stored session as it was', t => {
  const warnings = captureWarnings(t)
  const path = join(tempDir(t), 'credential')
  const bundleOf = (value: string) => ({
    v: 1 as const,
    kind: 'browser_session' as const,
    targetOrigin: APP,
    capturedAt: 1,
    storageState: {
      cookies: [],
      origins: [
        {
          origin: APP,
          localStorage: [],
          indexedDB: [{ name: 'auth', version: 1, stores: [{ name: 's', records: [{ value }] }] }],
        },
      ],
    },
  })
  writeCaptureCredential(path, bundleOf('session'), APP)
  const store = (value: string) => {
    const capture = decodeCapture(bundleOf(value))
    commitCapturedSession(path, { capture, session: scopeToPersona(capture, [APP]) })
    return capture
  }
  const small = store('session')
  assert.throws(() => store('é'.repeat(LIMIT / 2)), /snapshot \(browser_storage\)/)
  assert.equal(warnings()[0]?.type, 'custody.snapshot.budget_exceeded')
  assert.deepEqual(readPersonaCapture(path).capture, small)
})

test('a capture keeps a page fingerprint whatever its first digit is, and refuses one that is not hex', () => {
  const capture = (authenticatedBodyFp: string) =>
    decodeCapture({
      ...{ v: 1, kind: 'browser_session', targetOrigin: APP },
      storageState: { cookies: [cookie('sid', 'abc')], origins: [] },
      livenessCalibration: {
        ...{ url: `${APP}/me`, expectedStatus: 200, anonymousStatus: 401 },
        authenticatedBodyFp,
      },
    }).livenessCalibration?.authenticatedBodyFp
  const rest = '0123456789abcdef0123456789abcde'
  const fingerprints = [...'0123456789abcdef'].map(first => first + rest)
  assert.deepEqual(
    fingerprints.filter(fp => {
      try {
        return capture(fp) !== fp
      } catch {
        return true
      }
    }),
    [],
  )
  for (const notHex of [`a${'z'.repeat(31)}`, `F${rest}`])
    assert.throws(() => capture(notHex), /Invalid browser session liveness calibration/)
})
