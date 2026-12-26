/**
 * The sign-in-by-hand `Secure`-cookie veto (`assertNoSessionLostToSecureCookie`) only refuses a capture that holds no
 * credential of the app. A session kept in an app origin's localStorage is a credential
 * (`scopeToPersona` admits it), so an unrelated dropped `Secure` cookie must not discard it; the clean
 * twin (no cookie, no header, no app-origin storage) still gets the dropped-cookie reason.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { assertNoSessionLostToSecureCookie } from '../src/server/boundary/auth/browser-session-auth-interactive.ts'
import type { InteractiveCaptureMetadata } from '../src/server/boundary/auth/browser-session-auth-types.ts'
import type { CapturedExchange } from '../src/server/boundary/auth/credential-provenance.ts'
import {
  type CaptureSnapshot,
  decodeCapture,
  type PlaywrightStorageOrigin,
} from '../src/server/boundary/custody/vault.ts'
import { interactivePolicy } from './helpers/auth-origin-policy-helpers.ts'

const APP = 'http://app-a.example.test'
const OTHER = 'http://cdn-b.example.test'

const meta: InteractiveCaptureMetadata = {
  verifyOrigin: APP,
  verifyPath: '/',
  capturedAppOrigins: [APP],
  capturedIdpOrigins: [],
}

const droppedSecure: CapturedExchange[] = [
  {
    requestBody: { kind: 'empty' },
    method: 'GET',
    url: `${APP}/`,
    requestHeaders: {},
    status: 200,
    responseHeaders: { 'set-cookie': ['prefs=dark; Path=/; Secure'] },
  },
]

const policy = interactivePolicy({
  allowLocalLab: false,
  targetOrigins: [APP],
  scopePolicy: undefined,
})

function bundleWith(origins: PlaywrightStorageOrigin[]): CaptureSnapshot {
  return decodeCapture({ cookies: [], origins }, APP)
}

test('a session held only in app-origin localStorage survives an unrelated dropped Secure cookie', () => {
  const bundle = bundleWith([
    { origin: APP, localStorage: [{ name: 'session', value: 'opaque-sess-0123456789' }] },
  ])
  assert.doesNotThrow(() => assertNoSessionLostToSecureCookie(bundle, meta, droppedSecure, policy))
})

test('a session held in the storage of an app origin other than verifyOrigin is an app credential', () => {
  const sibling = 'http://billing.example.test'
  const bundle = bundleWith([
    { origin: APP, localStorage: [{ name: 'session', value: 'opaque-sess-0123456789' }] },
  ])
  const endedOnSibling = { ...meta, verifyOrigin: sibling, capturedAppOrigins: [sibling, APP] }
  assert.doesNotThrow(() =>
    assertNoSessionLostToSecureCookie(bundle, endedOnSibling, droppedSecure, policy),
  )
})

test('clean twin: no app credential at all still reports the dropped Secure cookie', () => {
  assert.throws(
    () => assertNoSessionLostToSecureCookie(bundleWith([]), meta, droppedSecure, policy),
    /did not keep a session: http:\/\/app-a\.example\.test set a Secure cookie/,
  )
})

test('clean twin: localStorage of a non-app origin or an empty app entry is not an app credential', () => {
  const bundle = bundleWith([
    { origin: OTHER, localStorage: [{ name: 'session', value: 'opaque-sess-0123456789' }] },
    { origin: APP, localStorage: [] },
  ])
  assert.throws(
    () => assertNoSessionLostToSecureCookie(bundle, meta, droppedSecure, policy),
    /set a Secure cookie over plain HTTP/,
  )
})
