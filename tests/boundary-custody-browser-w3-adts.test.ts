/**
 * Read-only header planes for persona custody inputs and the branded HTTP/2 request section:
 * - custody codecs (`resolvePostLoginHeaders`, `loginPersonaFrame`, `loginHeaderTemplates`, `personaExtraHeaderSecrets`)
 *   read operator bags through the shared `HeaderBag` plane, so an absent (`null`) bag reads as empty, never throws;
 * - credential bundle / per-origin attachment headers are read-only: a frozen declared bag frames without mutation and
 *   the minted frame never aliases it;
 * - `stripHttp2HopByHopHeaders` mints `Http2RequestHeaders` (lowercase names, no pseudo / host / connection-specific /
 *   `Connection`-listed fields), the only way to obtain that brand.
 */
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
import type {
  CreateBrowserSessionPersonaInput,
  UpdateBrowserSessionPersonaInput,
} from '../src/server/boundary/custody/vault.ts'
import {
  stripHttp2HopByHopHeaders,
  type Http2RequestHeaders,
} from '../src/server/boundary/egress/gateway-headers.ts'

const APP = 'https://app.custody-w3.example'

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

test('stripHttp2HopByHopHeaders mints a lowercase HTTP/2 section without connection-specific fields', () => {
  const caller = Object.freeze({
    ':authority': 'evil.example',
    Host: 'evil.example',
    Connection: 'keep-alive, X-Drop-Me',
    'Keep-Alive': 'timeout=5',
    'Transfer-Encoding': 'chunked',
    Upgrade: 'h2c',
    'X-Drop-Me': '1',
    'X-Keep': 'k',
    Accept: 'application/json',
  })
  const section: Http2RequestHeaders = stripHttp2HopByHopHeaders(caller)
  assert.deepEqual({ ...section }, { 'x-keep': 'k', accept: 'application/json' })
  section['content-length'] = '2'
  assert.equal(section['content-length'], '2', 'the dial may add the framing fields it computes')
  assert.equal(Object.isFrozen(caller), true)
  assert.deepEqual({ ...stripHttp2HopByHopHeaders(null) }, {})
  assert.deepEqual({ ...stripHttp2HopByHopHeaders(undefined) }, {})
  // @ts-expect-error a raw caller bag is not a stripped HTTP/2 section
  const raw: Http2RequestHeaders = { 'x-keep': 'k' }
  assert.ok(raw)
})
