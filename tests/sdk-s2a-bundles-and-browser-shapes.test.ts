/**
 * SDK DevEx S2a regressions (<5s, no browser, no network):
 *   - `kovo.fetchPageBundles` rejects unknown `opts` keys fail-closed before any wire call;
 *   - the browser grant binder echoes the canonical camelCase step `kind` and surfaces `domHtml`,
 *     `domHtmlTruncated` and `exchangesOmitted` beside the legacy `domText`;
 *   - `kovo.bind` key tables are the single source of the rendered `.d.ts` `KovoBindSlots` and the
 *     settlement-param errors no longer point at the nonexistent `kovo.configure`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { createBrowserPort } from '../src/server/boundary/browser/port.ts'
import { bindScopedBrowserGrant } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import type {
  BrowserVisitRequest,
  BrowserVisitResult,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { CONFIGURE_PARAM_KINDS } from '../src/server/verify/coding-prove/prove-bind-param-kinds.ts'
import {
  ARRAY_SLOTS,
  SINGLE_SLOTS,
} from '../src/server/verify/coding-prove/prove-explicit-binding-keys.ts'
import { normalizeConfigureInput } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { kovoFetchPageBundles } from '../src/server/verify/coding-prove/prove-page-bundles.ts'
import { frameProveHttpResponse } from '../src/server/verify/coding-prove/prove-web-response.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { unexpectedHandleLivePage } from './helpers/live-page-test-fakes.ts'
import { QUIESCED_VISIT_OUTCOME } from './helpers/browser-visit-outcome.ts'

const APP = 'https://app.example'

describe('kovo.fetchPageBundles opts', () => {
  test('an unknown opts key fails closed listing the valid keys, before any wire call', async () => {
    let gets = 0
    const fetchBundles = kovoFetchPageBundles(async () => {
      gets += 1
      return frameProveHttpResponse(
        {
          method: 'GET',
          status: 200,
          origin: APP,
          pathAndQuery: '/',
          responseHeaders: {},
          exchangeId: 'gx-1',
        },
        '<html></html>',
        t => t,
      )
    }, null)
    await assert.rejects(
      fetchBundles('owner', '/', { pattern: /apiKey/ } as never),
      (err: Error) =>
        err instanceof ProveSandboxApiMisuseError &&
        /unknown opts key\(s\) pattern/.test(err.message) &&
        /match, maxBundles, contextChars/.test(err.message),
    )
    assert.equal(gets, 0)
    const ok = await fetchBundles('owner', '/', { match: 'x', maxBundles: 1, contextChars: 4 })
    assert.equal(gets, 1)
    assert.deepEqual(ok.matches, [])
  })
})

describe('browser grant result shape', () => {
  const xhr = (origin: string) => ({
    method: 'GET',
    url: `${origin}/api/x`,
    origin,
    status: 200,
    resourceType: 'xhr',
  })

  function runtimeFor(result: Partial<BrowserVisitResult>) {
    const port = createBrowserPort({
      openBrowser: async () => ({
        browser: {
          openLivePage: unexpectedHandleLivePage,
          visitPage: async (req: BrowserVisitRequest) =>
            ({
              ...QUIESCED_VISIT_OUTCOME,
              status: 200,
              finalUrl: `${APP}/`,
              title: 't',
              domSnippet: '<p>hi</p>',
              xhrRequests: [],
              consoleMessages: [],
              actionResults: (req.actions ?? []).map(a => ({ type: a.type, ok: true })),
              ...result,
            }) as unknown as BrowserVisitResult,
        },
        close: async () => undefined,
      }),
    })
    const grant = {
      canRead: (origin: string) => origin === APP,
      audit: () => undefined,
      scopePolicy: undefined,
      secrets: [],
    } as unknown as Grant
    return bindScopedBrowserGrant({ port, grant, allowedOrigins: [APP], maxConcurrent: 1 })
  }

  test('step kinds echo the canonical camelCase input kinds', async () => {
    const r = await runtimeFor({}).runSession(
      'owner',
      `${APP}/`,
      [
        { kind: 'fill', selector: '#q', value: 'v' },
        { kind: 'selectOption', selector: '#s', value: 'a' },
        { kind: 'click', selector: '#go' },
        { kind: 'waitForSelector', selector: '#done' },
        { kind: 'waitForXhr' },
        { kind: 'navigate', url: `${APP}/next` },
      ],
      { requestGuard: UNGUARDED_REQUESTS, signal: undefined },
    )
    assert.deepEqual(
      r.steps.map(s => s.kind),
      ['fill', 'selectOption', 'click', 'waitForSelector', 'waitForXhr', 'navigate'],
    )
  })

  test('domHtml aliases domText and truncation / omitted-exchange telemetry is surfaced', async () => {
    const full = await runtimeFor({}).visitPage('owner', `${APP}/`, {
      requestGuard: UNGUARDED_REQUESTS,
      signal: undefined,
    })
    assert.equal(full.domHtml, '<p>hi</p>')
    assert.equal(full.domText, full.domHtml)
    assert.equal(full.domHtmlTruncated, false)
    assert.equal(full.exchangesOmitted, 0)

    const clipped = await runtimeFor({
      domSnippetTruncated: true,
      xhrRequests: [xhr(APP), xhr('https://other.example')] as never,
      listTruncation: { xhrRequests: { shown: 2, total: 5, totalIsLowerBound: false } },
    }).visitPage('owner', `${APP}/`, { requestGuard: UNGUARDED_REQUESTS, signal: undefined })
    assert.equal(clipped.domHtmlTruncated, true)
    assert.equal(clipped.exchanges.length, 1)
    // 1 off-scope record + 3 past the report window.
    assert.equal(clipped.exchangesOmitted, 4)
  })
})

describe('kovo.bind key tables', () => {
  test('the rendered .d.ts KovoBindSlots lists every binder slot and param', () => {
    const dts = renderKovoSdkDts()
    // Slots in `KovoBindSlots`; the top-level param keys in the `KovoBindParamKeys` it extends.
    const slots =
      /interface KovoBindSlots extends KovoBindParamKeys, [^{]+\{([\s\S]*?)\n\}/.exec(dts)?.[1] ??
      ''
    const params = /interface KovoBindParamKeys \{([\s\S]*?)\n\}/.exec(dts)?.[1] ?? ''
    const lines = new Set(`${slots}\n${params}`.split('\n').map(l => l.trim()))
    // Single slots: `Partial<Record<KovoBindSlot, ..>>` = every `KovoExchangeRole` minus the excluded non-slot tags.
    const union = (src: string | undefined) =>
      (src ?? '').split(' | ').map(t => JSON.parse(t) as string)
    const roles = union(/^type KovoExchangeRole = (.+)$/m.exec(dts)?.[1])
    const nonSlot = new Set(
      union(/^type KovoBindSlot = Exclude<KovoExchangeRole, (.+)>$/m.exec(dts)?.[1]),
    )
    assert.deepEqual(new Set(roles.filter(r => !nonSlot.has(r))), SINGLE_SLOTS)
    for (const k of ['superiorControl', 'twinProbe', 'switchDenied', 'probe'])
      assert.ok(SINGLE_SLOTS.has(k), k)
    for (const k of ARRAY_SLOTS.keys()) assert.ok(lines.has(`${k}?: readonly KovoExchangeRef[]`), k)
    for (const k of CONFIGURE_PARAM_KINDS.keys()) {
      assert.ok(
        [...lines].some(l => l.startsWith(`${k}?: `)),
        k,
      )
    }
    assert.match(slots, /params\?: KovoBindParams/)
  })

  test('param errors name kovo.bind, never the nonexistent kovo.configure', () => {
    assert.throws(
      () => normalizeConfigureInput(null),
      (err: Error) =>
        err instanceof ProveSandboxApiMisuseError &&
        err.message.startsWith('kovo.bind params:') &&
        !JSON.stringify(err).includes('kovo.configure') &&
        !err.message.includes('kovo.configure'),
    )
  })
})
