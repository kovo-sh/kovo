/**
 * Structural anti-forgery form-field harvest (rung-1, <5s, $0).
 *
 * Failure class: the HTML CSRF extractor matched hidden inputs against a field-name allowlist plus a first-stem-wins
 * fallback, so an admin form's `adm_csrf_token` lost to an earlier unrelated `*_token` input and a `nonce` carrier was
 * never harvested. Neither was registered as a run secret, so both stayed unscrubbed in recorded bodies. The harvest
 * is now structural: the name's head segment must denote the token value, an explicit CSRF/XSRF marker outranks a
 * generic token / nonce carrier, and identifier-headed (`*_id`, `*_uuid`, `guid`) or unmarked fields (whatever their
 * UUID value) are never harvested. Harvesting one as a carrier would rewrite object references on every echoed submit.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type RequestListener } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { extractCsrfFromBody } from '../src/server/core/http/csrf-extract.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

/** Double-quoted attribute reader (the broker's own reader is a protected member). */
function attr(tag: string, name: string): string | null {
  for (const m of tag.matchAll(/([A-Za-z_:][-\w:.]*)\s*=\s*"([^"]*)"/g)) {
    if (m[1]!.toLowerCase() === name.toLowerCase()) return m[2]!
  }
  return null
}

const hidden = (name: string, value: string): string =>
  `<input type="hidden" name="${name}" value="${value}">`
const harvest = (html: string) => extractCsrfFromBody('text/html', html, attr)

const ADM_TOKEN = 'Zq8vR2mXk4LpT9wYc1NbG7hD'
const NONCE = 'a91f0c3e7b'
const RFC_UUID = '550e8400-e29b-41d4-a716-446655440000'

describe('structural anti-forgery hidden-input harvest', () => {
  it('harvests adm_csrf_token over an earlier generic *_token hidden input', () => {
    const html =
      '<form>' +
      hidden('invite_token', 'inv-7Hq2') +
      hidden('adm_csrf_token', ADM_TOKEN) +
      '</form>'
    assert.deepEqual(harvest(html), {
      value: ADM_TOKEN,
      sourceKind: 'hidden_input',
      detectedName: 'adm_csrf_token',
      formField: { value: ADM_TOKEN, detectedName: 'adm_csrf_token' },
    })
  })

  it('harvests a bare nonce / _wpnonce hidden carrier', () => {
    assert.equal(harvest(hidden('nonce', NONCE))?.formField?.detectedName, 'nonce')
    assert.equal(harvest(hidden('nonce', NONCE))?.value, NONCE)
    assert.equal(harvest(hidden('_wpnonce', NONCE))?.formField?.value, NONCE)
  })

  it('splits camelCase / bracketed names into segments', () => {
    assert.equal(
      harvest(hidden('__RequestVerificationToken', 'rv-Q2'))?.formField?.detectedName,
      '__RequestVerificationToken',
    )
    const nested = hidden('item_token', 'it-9') + hidden('user[adm_csrf_token]', ADM_TOKEN)
    assert.equal(harvest(nested)?.formField?.detectedName, 'user[adm_csrf_token]')
  })

  it('never harvests entity identifier fields as CSRF carriers (0-FP pin)', () => {
    const ids =
      hidden('user_uuid', RFC_UUID) +
      hidden('record_id', '4182') +
      hidden('recordId', 'ckq3x9z0a0000lmn8') +
      hidden('csrf_token_id', 'r7') +
      hidden('uuid', RFC_UUID) +
      hidden('owner_guid', '{' + RFC_UUID.toUpperCase() + '}') +
      hidden('owner', RFC_UUID) +
      hidden('page_token', '40') +
      hidden('page_nonce', '-17') +
      hidden('token_type', 'bearer')
    assert.equal(harvest(ids), null)
    const mixed = ids + hidden('nonce', NONCE)
    assert.deepEqual(harvest(mixed)?.formField, { value: NONCE, detectedName: 'nonce' })
  })

  it('generic carriers must be hidden; UUID-rendered per-form tokens stay carriers', () => {
    assert.equal(harvest('<input type="text" name="invite_token" value="x9">'), null)
    assert.equal(harvest(hidden('_csrf', RFC_UUID))?.value, RFC_UUID)
    assert.deepEqual(harvest(hidden('form_token', RFC_UUID))?.formField, {
      value: RFC_UUID,
      detectedName: 'form_token',
    })
  })

  it('meta harvest skips carrier descriptors and non-CSRF metas', () => {
    const rails =
      '<meta name="csrf-param" content="authenticity_token">' +
      '<meta name="_csrf_header" content="X-CSRF-TOKEN">' +
      '<meta name="csp-nonce" content="n0nce">' +
      '<meta name="csrf-token" content="m-live">'
    assert.deepEqual(harvest(rails), {
      value: 'm-live',
      sourceKind: 'meta',
      detectedName: 'csrf-token',
    })
    assert.equal(harvest('<meta name="csrf-token-expiry" content="3600">'), null)
  })
})

async function startServer(t: TestContext, handler: RequestListener): Promise<string> {
  const server = createServer(handler)
  t.after(
    () =>
      new Promise<void>(resolve => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  )
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

/** GET the page twice through a real broker jar; the second recorded body reflects the harvested run secrets. */
async function recordedBody(t: TestContext, page: string): Promise<string> {
  const origin = await startServer(t, (_req, res) => {
    res.writeHead(200, { 'content-type': 'text/html' })
    res.end(page)
  })
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const grant = makeLabGrant(origin, { tier: 3 }) as unknown as Grant
  const runId = `run-${randomUUID()}`
  const send = () =>
    broker.executeHttp(
      { origin, method: 'GET', pathAndQuery: '/admin', session: 'r1-admin', runId },
      grant,
      AbortSignal.timeout(4_000),
    )
  await send()
  return (await send()).body
}

describe('broker jar scrubs structurally harvested carriers', () => {
  it('adm_csrf_token is registered and scrubbed; the entity id stays verbatim', async t => {
    const page =
      '<html><body><form method="post">' +
      hidden('invite_token', 'inv-7Hq2') +
      hidden('record_id', '4182') +
      hidden('user_uuid', RFC_UUID) +
      hidden('adm_csrf_token', ADM_TOKEN) +
      '</form></body></html>'
    const body = await recordedBody(t, page)
    assert.ok(!body.includes(ADM_TOKEN), 'the live adm_csrf_token never lands in the recorded body')
    assert.ok(
      body.includes('value="4182"'),
      'the record id is not a carrier, so it is not scrubbed',
    )
    assert.ok(body.includes(RFC_UUID), 'the user uuid is not a carrier, so it is not scrubbed')
  })

  it('a nonce carrier is registered and scrubbed', async t => {
    const body = await recordedBody(
      t,
      `<html><body><form>${hidden('nonce', NONCE)}</form></body></html>`,
    )
    assert.ok(!body.includes(NONCE), 'the live nonce never lands in the recorded body')
  })
})
