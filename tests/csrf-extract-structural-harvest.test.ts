/**
 * Anti-forgery form-field harvest without name-keyword ranking (rung-1, <5s, $0).
 *
 * Failure classes: (1) canonical framework field names (Laravel `_token`) lost their exact-name precedence, so an
 * earlier unrelated hidden `invite_token` shadowed the real field and urlencoded submits echoed the wrong token (false
 * 403 denials); (2) substring keyword lists (`csrf|xsrf|token|nonce` on the head, `authenticity|requestverification`
 * anywhere) guessed which field is a secret, admitting unseparated names like `tokentype`. Canonical names are now an
 * exact wire-name table; the only generic fallback is a hidden field whose final syntactic segment is exactly `token`
 * with a non-ordinal value. Single-use nonces ride the jar's structural same-`<form>` companion custody instead.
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
const LARAVEL_TOKEN = 'Lq7Vw2nXk9PzR4tYb8McH3sD'
const RFC_UUID = '550e8400-e29b-41d4-a716-446655440000'

describe('anti-forgery hidden-input harvest', () => {
  it('a canonical framework field (_token) wins over earlier generic hidden token carriers', () => {
    const html =
      '<form>' +
      hidden('invite_token', 'inv-7Hq2') +
      hidden('_wpnonce', NONCE) +
      hidden('_token', LARAVEL_TOKEN) +
      '</form>'
    assert.deepEqual(harvest(html), {
      value: LARAVEL_TOKEN,
      sourceKind: 'hidden_input',
      detectedName: '_token',
      formField: { value: LARAVEL_TOKEN, detectedName: '_token' },
    })
    for (const canonical of ['_csrf', 'csrfmiddlewaretoken', 'authenticity_token', 'csrftoken']) {
      const page = hidden('invite_token', 'inv-7Hq2') + hidden(canonical, 'c-1')
      assert.equal(harvest(page)?.formField?.detectedName, canonical)
    }
    assert.equal(
      harvest(hidden('item_token', 'it-9') + hidden('__RequestVerificationToken', 'rv-Q2'))
        ?.formField?.detectedName,
      '__RequestVerificationToken',
    )
  })

  it('generic carriers are not ranked by name keywords: first hidden *token field in document order', () => {
    const html = hidden('invite_token', 'inv-7Hq2') + hidden('adm_csrf_token', ADM_TOKEN)
    assert.equal(harvest(html)?.formField?.detectedName, 'invite_token')
    assert.equal(harvest(hidden('formToken', 'ft-1'))?.formField?.detectedName, 'formToken')
    assert.equal(harvest(hidden('user[adm_csrf_token]', ADM_TOKEN))?.value, ADM_TOKEN)
  })

  it('never guesses nonce / unseparated keyword names as carriers', () => {
    for (const name of ['nonce', '_wpnonce', 'tokentype', 'csrftokenexpiry', 'xsrfstate']) {
      assert.equal(harvest(hidden(name, NONCE)), null, name)
    }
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
      hidden('token_type', 'bearer')
    assert.equal(harvest(ids), null)
    const mixed = ids + hidden('form_token', NONCE)
    assert.deepEqual(harvest(mixed)?.formField, { value: NONCE, detectedName: 'form_token' })
  })

  it('generic carriers must be hidden; UUID-rendered per-form tokens stay carriers', () => {
    assert.equal(harvest('<input type="text" name="invite_token" value="x9">'), null)
    assert.equal(harvest(hidden('_csrf', RFC_UUID))?.value, RFC_UUID)
    assert.deepEqual(harvest(hidden('form_token', RFC_UUID))?.formField, {
      value: RFC_UUID,
      detectedName: 'form_token',
    })
  })

  it('meta harvest takes exact anti-forgery meta names only', () => {
    const rails =
      '<meta name="csrf-param" content="authenticity_token">' +
      '<meta name="_csrf_header" content="X-CSRF-TOKEN">' +
      '<meta name="csp-nonce" content="n0nce">' +
      '<meta name="adm-csrf-token" content="adm">' +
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

describe('broker jar scrubs the canonical anti-forgery field', () => {
  it('_token is registered and scrubbed over an earlier invite_token; the entity id stays verbatim', async t => {
    const page =
      '<html><body><form method="post">' +
      hidden('invite_token', 'inv-7Hq2Zk') +
      hidden('record_id', '4182') +
      hidden('user_uuid', RFC_UUID) +
      hidden('_token', LARAVEL_TOKEN) +
      '</form></body></html>'
    const body = await recordedBody(t, page)
    assert.ok(!body.includes(LARAVEL_TOKEN), 'the live _token never lands in the recorded body')
    assert.ok(body.includes('inv-7Hq2Zk'), 'the shadowing invite_token is not the harvested field')
    assert.ok(
      body.includes('value="4182"'),
      'the record id is not a carrier, so it is not scrubbed',
    )
    assert.ok(body.includes(RFC_UUID), 'the user uuid is not a carrier, so it is not scrubbed')
  })
})
