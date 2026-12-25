/**
 * Custody header-plane ADT: `CustodyHeaderMap` is minted only by `sanitizeHeaders` (drops off-grammar entries) and
 * `custodyHeaderMap` (fails closed), so every custody codec return is RFC 9110 token names + CR/LF/NUL-free values.
 * Also pins the parsed-URL attachment matcher and the header-free wire-truth credential pick.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import {
  cookieCodec,
  credentialOriginHeaders,
  promoteFlatSessionBundle,
} from '../src/server/boundary/auth/auth-credential-codec.ts'
import { selectWireTruthCredential } from '../src/server/boundary/auth/session-liveness.ts'
import {
  normalizePersonaRoutingHeaders,
  readPersonaRoutingHeadersFile,
  writePersonaRoutingHeadersFile,
} from '../src/server/boundary/custody/persona-routing-headers.ts'
import {
  custodyHeaderMap,
  frameForSessionOrigin,
  normalizePersonaBundle,
  originMatchesAttachment,
  sanitizeHeaders,
  type CustodyHeaderMap,
  type MintedPersonaSession,
} from '../src/server/boundary/custody/vault-bundle.ts'
import {
  loginHeaderTemplates,
  personaExtraHeaderSecrets,
  resolvePostLoginHeaders,
} from '../src/server/boundary/custody/vault-login-headers.ts'

const APP = requireCanonicalOrigin('https://app.custody.example')

test('custodyHeaderMap fails closed on off-grammar names and values and copies its input', () => {
  const source = { 'X-Workspace': 'ws-1' }
  const minted: CustodyHeaderMap = custodyHeaderMap(source)
  assert.deepEqual({ ...minted }, source)
  assert.notEqual(minted, source, 'the minted map never aliases the caller bag')
  assert.throws(() => custodyHeaderMap({ 'bad name': 'v' }), /not an HTTP token/)
  assert.throws(() => custodyHeaderMap({ ':authority': 'v' }), /not an HTTP token/)
  assert.throws(() => custodyHeaderMap({ 'X-Split': 'a\r\nInjected: 1' }), /CR, LF or NUL/)
  assert.throws(() => custodyHeaderMap({ 'X-Nul': 'a\0b' }), /CR, LF or NUL/)
  assert.throws(() => custodyHeaderMap({ 'X-Num': 7 }), /string value/)
  const err = (() => {
    try {
      custodyHeaderMap({ 'X-Secret': 'canary-value\n' })
    } catch (e) {
      return String(e)
    }
    return ''
  })()
  assert.ok(
    err.includes('X-Secret') && !err.includes('canary-value'),
    'errors name the header, never its value',
  )
})

test('sanitizeHeaders drops off-grammar entries instead of throwing and mints the brand', () => {
  const minted: CustodyHeaderMap = sanitizeHeaders({
    'X-Ok': 'yes',
    'bad name': 'v',
    'X-Split': 'a\r\nb',
    Host: 'evil.example',
    'X-Num': 3,
  })
  assert.deepEqual({ ...minted }, { 'X-Ok': 'yes' })
  assert.deepEqual({ ...sanitizeHeaders(null) }, {})
  assert.deepEqual({ ...sanitizeHeaders(['X-Ok']) }, {})
})

test('login header codecs return validated maps; a CR/LF primary credential fails closed', () => {
  const resolved = resolvePostLoginHeaders({
    extraHeaders: { 'X-Workspace': 'ws-$ref(capture:ws)' },
    captures: { ws: '42' },
    primaryHeaders: { Authorization: 'Bearer tok' },
  })
  assert.deepEqual({ ...resolved.headers }, { 'X-Workspace': 'ws-42', Authorization: 'Bearer tok' })
  assert.deepEqual({ ...resolved.secretHeaders }, { 'X-Workspace': 'ws-42' })
  assert.throws(
    () =>
      resolvePostLoginHeaders({
        extraHeaders: {},
        captures: {},
        primaryHeaders: { Authorization: 'Bearer tok\r\nX-Injected: 1' },
      }),
    /CR, LF or NUL/,
  )
  const templates: CustodyHeaderMap = loginHeaderTemplates({ 'X-Workspace': '$ref(capture:ws)' })
  assert.deepEqual({ ...templates }, { 'X-Workspace': '$ref(capture:ws)' })
  const secrets = personaExtraHeaderSecrets({
    authKind: 'header',
    extraHeaders: { 'X-Tenant-Key': 'k1' },
  })
  assert.deepEqual({ ...secrets.secretHeaders }, { 'X-Tenant-Key': 'k1' })
  assert.throws(
    () =>
      personaExtraHeaderSecrets({
        authKind: 'header',
        extraHeaders: { 'X-Tenant-Key': 'k1\nX: y' },
      }),
    /CR, LF or NUL/,
  )
})

test('credentialOriginHeaders mints Origin/Referer and rejects a CR/LF operator override', () => {
  assert.deepEqual(
    { ...credentialOriginHeaders(`${APP}/api/login?x=1`) },
    {
      Origin: APP,
      Referer: `${APP}/api/login?x=1`,
    },
  )
  assert.deepEqual(
    { ...credentialOriginHeaders(`${APP}/login`, { origin: 'https://op.custody.example' }) },
    {
      Origin: 'https://op.custody.example',
      Referer: `${APP}/login`,
    },
  )
  assert.deepEqual({ ...credentialOriginHeaders('ftp://files.custody.example/') }, {})
  assert.throws(
    () => credentialOriginHeaders(`${APP}/login`, { Origin: 'https://a.example\r\nX: 1' }),
    /CR, LF/,
  )
})

test('routing-header sidecar round-trips only validated maps', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-custody-adt-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const credentialPath = join(dir, 'persona-1')
  const primary = { authKind: 'bearer' }
  const routing = normalizePersonaRoutingHeaders({ 'X-Tenant-Id': 'default' }, primary, undefined)
  writePersonaRoutingHeadersFile(credentialPath, routing)
  const read: CustodyHeaderMap | undefined = readPersonaRoutingHeadersFile(credentialPath, primary)
  assert.deepEqual({ ...read }, { 'X-Tenant-Id': 'default' })
  assert.throws(
    () => normalizePersonaRoutingHeaders({ Authorization: 'x' }, primary, undefined),
    /carries credentials/,
  )
})

test('attachment matching reads the parsed request origin: exact, glob, scheme and port are all binding', () => {
  assert.equal(originMatchesAttachment(new URL(APP), APP), true)
  assert.equal(originMatchesAttachment(new URL(APP), 'https://*.custody.example'), true)
  assert.equal(
    originMatchesAttachment(new URL('https://custody.example'), 'https://*.custody.example'),
    true,
  )
  assert.equal(originMatchesAttachment(new URL('http://app.custody.example'), APP), false)
  assert.equal(originMatchesAttachment(new URL('https://app.custody.example:8443'), APP), false)
  assert.equal(
    originMatchesAttachment(
      new URL('https://app.custody.example.evil'),
      'https://*.custody.example',
    ),
    false,
  )
  assert.equal(originMatchesAttachment(new URL(APP), 'not a url'), false)

  const api = requireCanonicalOrigin('https://api.custody.example')
  const session: MintedPersonaSession = {
    headerType: 'cookie',
    value: '',
    adapterUsed: 'imported',
    bundle: {
      headers: { 'X-Default': 'd' },
      attachments: [{ origin: APP, headers: { 'X-App': 'a' } }],
      storageByOrigin: {
        [APP]: { localStorage: { k: 'v' } },
        'https://*.custody.example': { localStorage: { k: 'glob' } },
      },
    },
  }
  const frame = frameForSessionOrigin(session, [APP, api], APP)
  assert.deepEqual(frame?.headers, { 'X-Default': 'd', 'X-App': 'a' })
  assert.deepEqual(
    frame?.storage,
    { localStorage: { k: 'v' } },
    'web storage belongs to one exact origin; a glob names none',
  )
  assert.equal(
    frameForSessionOrigin(session, [APP, api], api),
    null,
    'a mapped bundle never covers an unmapped sibling',
  )
})

test('wire-truth credential picks carry the token only, never a copy of the observed header bag', () => {
  const picks = selectWireTruthCredential(
    {
      [APP]: { Authorization: 'Bearer opaque-token-0123456789', Cookie: 'sid=1' },
      'https://b.custody.example': { 'X-CSRF-Token': 'csrf' },
    },
    [
      {
        origin: 'https://c.custody.example',
        keyPath: 'auth.accessToken',
        value: 'storage-token',
        kind: 'access',
      },
    ],
  )
  assert.deepEqual(picks.get(APP), {
    origin: APP,
    source: 'wire_bearer',
    token: 'opaque-token-0123456789',
    tokenShape: 'opaque',
  })
  assert.deepEqual(picks.get('https://b.custody.example'), {
    origin: 'https://b.custody.example',
    source: 'wire_session',
  })
  assert.deepEqual(picks.get('https://c.custody.example'), {
    origin: 'https://c.custody.example',
    source: 'storage_token',
    token: 'storage-token',
    kind: 'access',
  })
  for (const pick of picks.values()) assert.equal('headers' in pick, false)
})

test('a flat Cookie header keeps long values and bracketed names whole through to the frame', () => {
  const token = 'tok-'.padEnd(5_000, 'x')
  const value = `app[session]=${token}; theme=dark`
  const bundle = promoteFlatSessionBundle(
    { headerType: 'cookie', value, adapterUsed: 'imported' },
    [APP],
  )!
  assert.deepEqual(
    normalizePersonaBundle(bundle)?.cookies?.map(c => [c.name, c.value]),
    [
      ['app[session]', token],
      ['theme', 'dark'],
    ],
  )
  const session: MintedPersonaSession = { headerType: 'cookie', value, adapterUsed: 'test', bundle }
  assert.equal(frameForSessionOrigin(session, [APP], APP)?.headers.Cookie, value)
})

test('off-grammar cookies are refused with a warning and a long value is kept whole', t => {
  const warn = t.mock.method(console, 'warn', () => {})
  const header = 'bad name=1; b\u0001d=1; ok=1; split=a\r\nb; nul=a\0b'
  assert.deepEqual(
    cookieCodec.parseCookieHeader(header, APP).map(c => c.name),
    ['ok'],
  )
  const cookie = (name: string, value: string) => ({
    name,
    value,
    domain: 'app.custody.example',
    path: '/',
  })
  const refused = [cookie('a;b', '1'), cookie('a=b', '1'), cookie('', '1'), cookie('v', '1; x=2')]
  assert.equal(normalizePersonaBundle({ cookies: refused }), undefined)
  const warnings = warn.mock.calls.map(call => String(call.arguments[0]))
  assert.ok(warnings.length >= refused.length)
  assert.ok(warnings.every(line => line.includes('custody.entry.rejected')))
  assert.ok(!warnings.some(line => line.includes('x=2')), 'the warning never carries the value')
  const big = 's'.repeat(8_193)
  assert.deepEqual(
    cookieCodec.parseCookieHeader(`sid=${big}; ok=1`, APP).map(c => [c.name, c.value]),
    [
      ['sid', big],
      ['ok', '1'],
    ],
  )
})
