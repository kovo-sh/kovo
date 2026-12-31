import type { AuthBrowserPage } from '../src/server/boundary/auth/auth-browser-driver.ts'
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { createSignInBlockRecorder } from '../src/server/boundary/auth/sign-in-blocked-requests.ts'
import { blockedSignInReason } from './helpers/sign-in-cause.ts'

function pageAnnouncing(
  requests: ReadonlyArray<{ url: string; resourceType: string }>,
): AuthBrowserPage {
  return {
    on(event: string, listener: (raw: unknown) => void) {
      if (event !== 'request') return
      for (const r of requests) listener({ url: () => r.url, resourceType: () => r.resourceType })
    },
  } as unknown as AuthBrowserPage
}

test('of refused changes in Firestore each place is told, and one tried again after the sign-in is not told anew', () => {
  const recorder = createSignInBlockRecorder()
  const url =
    'https://firestore.googleapis.com/v1/projects/app-a/databases/(default)/documents:commit'
  const refuse = (reason: string, during: boolean): void =>
    recorder.onRefusedWrite({
      ...{ kind: 'write', method: 'POST', url, origin: new URL(url).origin, reason },
      ...{ code: 'scope_denied', lostSignIn: during, makesNothing: false },
    })
  refuse('it was for another document in teams', true)
  refuse('it was for another document in teams', true)
  refuse('it was for another document in logs', true)
  refuse('the sign-in was over', false)
  assert.deepEqual(
    recorder.blockedRequests([]).map(({ reason }) => reason),
    ['it was for another document in teams', 'it was for another document in logs'],
  )
  const later = createSignInBlockRecorder()
  later.onRefusedWrite({
    ...{ kind: 'write', method: 'POST', url, origin: new URL(url).origin },
    ...{ reason: 'the sign-in was over', code: 'scope_denied' },
    ...{ lostSignIn: false, makesNothing: false },
  })
  assert.equal(later.blockedRequests([]).length, 1, 'alone it is told')
})

test('a refused HTTPS tunnel to a font host is presentational, never a Kovo-caused sign-in failure', () => {
  const recorder = createSignInBlockRecorder()
  recorder.attach(
    pageAnnouncing([{ url: 'https://fonts.example.test/a.woff2', resourceType: 'font' }]),
  )
  recorder.onDenied({
    url: 'https://fonts.example.test',
    origin: 'https://fonts.example.test',
    code: 'proxy_connect_denied',
    reason: 'CONNECT port 443 is not permitted.',
  })
  const blocked = recorder.blockedRequests([])
  assert.equal(blocked.length, 1)
  assert.equal(blocked[0]?.resourceType, 'font')
  assert.equal(blocked[0]?.needed, false)
  assert.equal(blockedSignInReason(blocked), null)
})

test('a refused HTTPS tunnel nothing on the page announced fails closed to not needed', () => {
  const recorder = createSignInBlockRecorder()
  recorder.attach(pageAnnouncing([]))
  recorder.onDenied({
    url: 'https://pixel.example.test',
    origin: 'https://pixel.example.test',
    code: 'scope_denied',
    reason: 'denied',
  })
  const blocked = recorder.blockedRequests([])
  assert.equal(blocked[0]?.resourceType, null)
  assert.equal(blocked[0]?.needed, false)
  assert.equal(blockedSignInReason(blocked), null)
})

test('a refused HTTPS tunnel that carried a page script is named as the needed request', () => {
  const recorder = createSignInBlockRecorder()
  recorder.attach(
    pageAnnouncing([
      { url: 'https://cdn.example.test/logo.png', resourceType: 'image' },
      { url: 'https://cdn.example.test/app.js?v=1', resourceType: 'script' },
    ]),
  )
  recorder.onDenied({
    url: 'https://cdn.example.test',
    origin: 'https://cdn.example.test',
    code: 'proxy_connect_denied',
    reason: 'CONNECT port 443 is not permitted.',
  })
  const blocked = recorder.blockedRequests([])
  assert.equal(blocked[0]?.resourceType, 'script')
  assert.equal(blocked[0]?.url, 'https://cdn.example.test/app.js')
  assert.equal(blocked[0]?.needed, true)
  assert.match(blockedSignInReason(blocked) ?? '', /a script .*\/app\.js/)
})

test('a plain-HTTP refusal joins its own request URL exactly', () => {
  const recorder = createSignInBlockRecorder()
  recorder.attach(
    pageAnnouncing([{ url: 'http://app.example.test/api/login', resourceType: 'fetch' }]),
  )
  recorder.onDenied({
    url: 'http://app.example.test/api/login',
    origin: 'http://app.example.test',
    code: 'scope_denied',
    reason: 'denied',
  })
  const [only] = recorder.blockedRequests([])
  assert.equal(only?.resourceType, 'fetch')
  assert.equal(only?.needed, true)
})
