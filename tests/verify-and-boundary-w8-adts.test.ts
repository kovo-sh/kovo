/**
 * Wave-8 verify & boundary-leaf ADTs: the warm-specialist wake outcome is a discriminated union (a woken member always
 * carries its durable sessionId); storage token candidates, browser session hydration and interactive-action screening
 * derive the branded `CanonicalOrigin` from a URL on the scope origin and fail closed on opaque origins; recorded /
 * prepared / sandbox / KIS header fields and captured login exchanges read the shared `HeaderBag` plane. The scanner
 * pin keeps the burned shapes gone.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import { scanSource } from '../scripts/check-adt-primitive-debt.mts'
import { WarmSpecialistController } from '../src/server/board-tools.ts'
import { collectStorageTokenCandidates } from '../src/server/boundary/auth/session-wire-truth.ts'
import { hydrateContextSession } from '../src/server/boundary/browser/scoped-browser-context-capture.ts'
import type { PlaywrightContext } from '../src/server/boundary/browser/scoped-browser-types.ts'
import { validateVisitActions } from '../src/server/boundary/browser/scoped-browser-visit-validation.ts'
import { BrokerDenied, type Grant } from '../src/server/boundary/transport/broker.ts'

const b64u = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url')
const jwt = (claims: Record<string, unknown>): string =>
  `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u({ ...claims, jti: randomBytes(8).toString('hex') })}.` +
  randomBytes(24).toString('base64url')

const APP = 'http://127.0.0.1:13191'

function recordingGrant(): { grant: Grant; denied: string[] } {
  const denied: string[] = []
  const grant = {
    tier: 2,
    canRead: (o: string) => o === APP,
    audit: (kind: string, origin: string) => {
      if (kind === 'denied') denied.push(origin)
    },
  } as unknown as Grant
  return { grant, denied }
}

test('warm wake outcome: a woken member carries its sessionId, a refusal names unknown vs retired', () => {
  const controller = new WarmSpecialistController({ maxTurnsCeiling: 5 })
  const unknown = controller.resume('ghost')
  assert.deepEqual(unknown, {
    ok: false,
    state: 'retired',
    sessionId: null,
    keptSession: false,
    reason: 'unknown',
  })

  controller.register('authz', { sessionId: 'sess-w8', state: 'working' })
  controller.pause('authz')
  const woken = controller.resume('authz')
  assert.ok(woken.ok)
  const sessionId: string = woken.sessionId // narrowed: a woken member always has its durable session
  assert.equal(sessionId, 'sess-w8')
  assert.equal(woken.keptSession, true)
  assert.equal(woken.reason, null)

  controller.retire('authz', 'closure')
  const retired = controller.resume('authz')
  assert.equal(retired.ok, false)
  assert.equal(retired.reason, 'retired')
  assert.equal(retired.sessionId, 'sess-w8', 'retired member keeps its session identity for audit')
})

test('storage token candidates carry the canonical origin of the storage URL; opaque origins yield none', () => {
  const token = jwt({ sub: 'u1', scope: 'read' })
  const entries = [['auth', JSON.stringify({ accessToken: token })]] as const
  const picked = collectStorageTokenCandidates('HTTPS://App.Example:443/dashboard?tab=1', entries)
  assert.deepEqual(
    picked.map(c => [c.origin, c.value]),
    [['https://app.example', token]],
  )
  assert.deepEqual(collectStorageTokenCandidates('about:blank', entries), [])
  assert.deepEqual(collectStorageTokenCandidates('file:///tmp/x.html', entries), [])
  assert.deepEqual(collectStorageTokenCandidates('not a url', entries), [])
})

test('browser session hydration seeds on the canonical visit origin and fails closed without one', async () => {
  const seeded: Array<{ name: string }> = []
  const context = {
    addCookies: async (cookies: Array<{ name: string }>) => {
      seeded.push(...cookies)
    },
  } as unknown as PlaywrightContext
  const bundle = {
    cookies: [{ name: 'sid', value: 'w8-session', domain: '127.0.0.1', path: '/' }],
  }
  await hydrateContextSession(context, null, 'about:blank')
  assert.equal(seeded.length, 0, 'no bundle: nothing to seed, scope unread')
  await assert.rejects(
    hydrateContextSession(context, bundle, 'about:blank'),
    /http\(s\) visit origin/,
  )
  assert.equal(seeded.length, 0, 'opaque visit origin: no cookie is bound')
  await hydrateContextSession(context, bundle, `${APP}/deep/path`)
  assert.deepEqual(
    seeded.map(c => c.name),
    ['sid'],
  )
})

test('interactive-action screening audits the canonical scope origin and denies an opaque scope', () => {
  const { grant, denied } = recordingGrant()
  validateVisitActions([{ type: 'click', selector: '#go' }], `${APP}/page`, grant, () => false)
  assert.deepEqual(denied, [])

  assert.throws(
    () =>
      validateVisitActions([{ type: 'click', selector: '  ' }], `${APP}/page`, grant, () => false),
    BrokerDenied,
  )
  assert.deepEqual(denied, [APP], 'denial audited against the canonical origin, never the raw URL')

  assert.throws(() => validateVisitActions([], 'about:blank', grant, () => false), BrokerDenied)
  assert.deepEqual(denied, [APP, 'about:blank'])
})

test('scanner pin: burned wave-8 verify / boundary-leaf shapes stay ADT-typed', () => {
  const CP = 'src/server/verify/coding-prove'
  const B = 'src/server/boundary'
  const burned: Record<string, readonly string[]> = {
    'src/server/board-tools.ts': ['WarmWakeResult.ok'],
    [`${B}/auth/credential-provenance.ts`]: ['CapturedExchange.requestHeaders'],
    [`${B}/auth/session-wire-truth.ts`]: ['collectStorageTokenCandidates(origin)'],
    [`${B}/browser/scoped-browser-context-capture.ts`]: ['hydrateContextSession(origin)'],
    [`${B}/browser/scoped-browser-file-inputs.ts`]: ['validateSetInputFilesAction(origin)'],
    [`${B}/browser/scoped-browser-visit-validation.ts`]: ['validateVisitActions(origin)'],
    [`${CP}/prove-explore.ts`]: [
      'ExploreRecordedExchange.requestHeaders',
      'ExploreRecordedExchange.responseHeaders',
    ],
    [`${CP}/prove-host-dispatch.ts`]: [
      'PreparedExchange.rawHeaders',
      'PreparedExchange.resolvedHeaders',
    ],
    [`${CP}/prove-sandbox-api.ts`]: [
      'ProveHttpRequest.headers',
      'parseStructuredProveResponse(headers)',
    ],
    'src/server/verify/replay/kernel-input-snapshot.ts': [
      'KisFact.requestHeaders',
      'KisFact.responseHeaders',
    ],
  }
  for (const [rel, symbols] of Object.entries(burned)) {
    const hits = scanSource(rel, readFileSync(rel, 'utf8'))
    for (const symbol of symbols)
      assert.ok(
        !hits.some(h => h.symbol === symbol),
        `${rel}: ${symbol} regressed to a primitive shape`,
      )
    assert.deepEqual(hits, [], `${rel}: no primitive-debt hits remain`)
  }
})
