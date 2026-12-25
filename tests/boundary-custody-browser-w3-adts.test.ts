/**
 * Read-only header planes for persona custody inputs:
 * - custody codecs (`resolvePostLoginHeaders`, `loginPersonaFrame`, `loginHeaderTemplates`, `personaExtraHeaderSecrets`)
 *   read operator bags through the shared `HeaderBag` plane, so an absent (`null`) bag reads as empty, never throws;
 * - credential bundle / per-origin attachment headers are read-only: a frozen declared bag frames without mutation and
 *   the minted frame never aliases it.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  frameForSessionOrigin,
  type MintedPersonaSession,
  type PersonaCredentialFrame,
} from '../src/server/boundary/custody/vault-bundle.ts'
import {
  loginHeaderTemplates,
  loginPersonaFrame,
  personaExtraHeaderSecrets,
  resolvePostLoginHeaders,
} from '../src/server/boundary/custody/vault-login-headers.ts'
import {
  scopeToPersona,
  captureSecrets,
  captureDocumentOf,
  decodeCapture,
  type CreateBrowserSessionPersonaInput,
  type UpdateBrowserSessionPersonaInput,
} from '../src/server/boundary/custody/vault.ts'

const APP = requireCanonicalOrigin('https://app.custody-w3.example')

test('custody login codecs read an absent header bag as empty', () => {
  const resolved = resolvePostLoginHeaders({
    extraHeaders: null,
    captures: {},
    primaryHeaders: { Authorization: 'Bearer tok' },
  })
  assert.deepEqual({ ...resolved.headers }, { Authorization: 'Bearer tok' })
  assert.deepEqual({ ...resolved.secretHeaders }, {})
  const noPrimary = resolvePostLoginHeaders({
    extraHeaders: Object.freeze({ 'X-Workspace': 'ws-$ref(capture:ws)' }),
    captures: { ws: '7' },
    primaryHeaders: null,
  })
  assert.deepEqual({ ...noPrimary.headers }, { 'X-Workspace': 'ws-7' })
  assert.deepEqual({ ...loginHeaderTemplates(null) }, {})
  assert.deepEqual(
    { ...personaExtraHeaderSecrets({ authKind: 'header', extraHeaders: null }).secretHeaders },
    {},
  )
  assert.deepEqual(
    {
      ...personaExtraHeaderSecrets({ authKind: 'login', extraHeaders: null, session: null })
        .secretHeaders,
    },
    {},
  )
  const session: MintedPersonaSession = { headerType: 'bearer', value: 'tok', adapterUsed: 'test' }
  const frame: PersonaCredentialFrame = {
    headers: { Authorization: 'Bearer tok' },
    cookies: [],
    storage: null,
  }
  assert.equal(
    loginPersonaFrame({ extraHeaders: null, headerName: null }, session, frame),
    frame,
    'no extra-header templates means the session frame passes through unchanged',
  )
})

test('frozen bundle and attachment headers frame without mutation and are never aliased', () => {
  const bundleHeaders = Object.freeze({ 'X-Default': 'd', Cookie: 'stale=1' })
  const attachmentHeaders = Object.freeze({ 'x-default': 'override', 'X-App': 'a' })
  const session: MintedPersonaSession = {
    headerType: 'cookie',
    value: '',
    adapterUsed: 'test',
    bundle: {
      v: 2,
      headers: bundleHeaders,
      cookies: [{ name: 'sid', value: 'abc', domain: 'app.custody-w3.example', path: '/' }],
      attachments: [{ origin: APP, headers: attachmentHeaders }],
    },
  }
  const frame = frameForSessionOrigin(session, [APP], APP)
  assert.deepEqual(frame?.headers, { 'x-default': 'override', 'X-App': 'a', Cookie: 'sid=abc' })
  assert.deepEqual({ ...bundleHeaders }, { 'X-Default': 'd', Cookie: 'stale=1' })
  assert.notEqual(frame?.headers, bundleHeaders)
  assert.notEqual(frame?.headers, attachmentHeaders)
  const nullHeaders: MintedPersonaSession = {
    headerType: 'cookie',
    value: '',
    adapterUsed: 'test',
    bundle: { v: 2, headers: null, attachments: [{ origin: APP, headers: null }] },
  }
  assert.equal(
    frameForSessionOrigin(nullHeaders, [APP], APP),
    null,
    'no headers, cookies or storage: no frame',
  )
})

test('browser-session persona inputs accept a read-only or absent observed header bag', () => {
  const observed = Object.freeze({ 'X-Csrf-Token': 'c' })
  const create: Pick<CreateBrowserSessionPersonaInput, 'observedHeaders'> = {
    observedHeaders: observed,
  }
  const update: Pick<UpdateBrowserSessionPersonaInput, 'observedHeaders'> = {
    observedHeaders: null,
  }
  assert.equal(create.observedHeaders, observed)
  assert.equal(update.observedHeaders, null)
})

const stateCookie = (name: string, value: string, domain = 'app.custody-w3.example') => ({
  name,
  value,
  domain,
  path: '/',
})
const pairs = (count: number) =>
  Array.from({ length: count }, (_, i) => ({ name: `k${i + 1}`, value: `v${i + 1}` }))

test('every cookie, storage key and origin of a large browser profile reaches the frame', () => {
  const origins = Array.from({ length: 70 }, (_, i) => `https://o${i + 1}.custody-w3.example`)
  const last = origins.at(-1)!
  const bundle = decodeCapture(
    {
      cookies: Array.from({ length: 300 }, (_, i) =>
        stateCookie(`c${i + 1}`, `v${i + 1}`, '.custody-w3.example'),
      ),
      origins: origins.map(origin => ({ origin, localStorage: pairs(300) })),
    },
    last,
  )
  const frame = frameForSessionOrigin(
    scopeToPersona(bundle, origins),
    origins,
    requireCanonicalOrigin(last),
  )
  assert.equal(frame?.cookies.length, 300)
  assert.match(frame?.headers.Cookie ?? '', /; c300=v300$/)
  assert.equal(Object.keys(frame?.storage?.localStorage ?? {}).length, 300)
  assert.equal(frame?.storage?.localStorage?.k300, 'v300')
})

test('large storage values frame whole, and only on their own origin', () => {
  const sibling = 'https://other.custody-w3.example'
  const token = 'tok-'.padEnd(12_000, 'x')
  const longKey = 'oidc.'.padEnd(400, 'k')
  const bundle = decodeCapture(
    {
      cookies: [],
      origins: [
        { origin: APP, localStorage: [{ name: longKey, value: token }] },
        { origin: sibling, localStorage: [{ name: 'k', value: 'v' }] },
      ],
    },
    APP,
  )
  const session = scopeToPersona(bundle, [APP, sibling])
  const storageOn = (origin: string) =>
    frameForSessionOrigin(session, [APP, sibling], requireCanonicalOrigin(origin))?.storage
  assert.deepEqual(storageOn(APP), { localStorage: { [longKey]: token } })
  assert.deepEqual(storageOn(sibling), { localStorage: { k: 'v' } })
  const inSession: MintedPersonaSession = {
    headerType: 'cookie',
    value: '',
    adapterUsed: 'test',
    bundle: { v: 2, storageByOrigin: { [APP]: { sessionStorage: { oidc: token } } } },
  }
  assert.equal(frameForSessionOrigin(inSession, [APP], APP)?.storage?.sessionStorage?.oidc, token)
})

test('IndexedDB is stored verbatim, redacts its JWTs, and alone makes a session a page can use', () => {
  const segment = (claims: object) => Buffer.from(JSON.stringify(claims)).toString('base64url')
  const jwt = `${segment({ alg: 'HS256', typ: 'JWT' })}.${segment({ sub: 'user-1' })}.c2lnbmF0dXJl`
  const rowId = '7f3c1a52-9d0e-4b8a-b1f4-2c6e8d5a9f10'
  const indexedDB = [
    {
      name: 'auth',
      version: 1,
      stores: [
        {
          name: 'users',
          autoIncrement: false,
          indexes: [],
          records: [{ key: 'me', value: { rowId, tokens: { access: jwt } } }],
        },
      ],
    },
  ]
  const state = (cookies: object[]) => ({
    cookies,
    origins: [{ origin: APP, localStorage: [], indexedDB }],
  })
  const stored = decodeCapture(state([stateCookie('sid', 'abc')]), APP)
  const reread = decodeCapture(JSON.stringify(captureDocumentOf(stored)))
  assert.deepEqual(reread.origins[APP]?.indexedDB, indexedDB)
  const secrets = captureSecrets(reread)
  assert.ok(secrets.includes(jwt))
  assert.ok(!secrets.includes(rowId), 'cached app data stays readable in evidence')

  const session = scopeToPersona(reread, [APP])
  assert.equal(frameForSessionOrigin(session, [APP], APP)?.headers.Cookie, 'sid=abc')

  const only = decodeCapture(state([]), APP)
  const held = scopeToPersona(only, [APP])
  assert.equal(held.value, '', 'no request can carry it')
  assert.deepEqual(frameForSessionOrigin(held, [APP], APP), {
    headers: {},
    cookies: [],
    storage: { indexedDB },
  })
  assert.throws(() => scopeToPersona(only, ['https://other.custody-w3.example']), /no usable/)
  const malformed = { cookies: [], origins: [{ origin: APP, localStorage: [], indexedDB: 'x' }] }
  assert.throws(() => decodeCapture(malformed, APP), /indexedDB for .* must be/)
})
