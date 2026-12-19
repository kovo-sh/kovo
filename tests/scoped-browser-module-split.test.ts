/**
 * `boundary/browser/scoped-browser.ts` facade contract after the sub-module split: the runtime
 * surface is exactly the pre-split one, every moved export is re-exported by identity, and
 * `ScopedBrowser.close()` aborts in-flight isolated visits (each owns its Chromium) and refuses new ones.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import * as facade from '../src/server/boundary/browser/scoped-browser.ts'
import * as contextCapture from '../src/server/boundary/browser/scoped-browser-context-capture.ts'
import * as launchGuards from '../src/server/boundary/browser/scoped-browser-launch-guards.ts'
import * as requestPolicy from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import * as wireVault from '../src/server/boundary/browser/scoped-browser-wire-vault.ts'
import * as sessionBundle from '../src/server/boundary/browser/scoped-browser-session-bundle.ts'
import * as visitValidation from '../src/server/boundary/browser/scoped-browser-visit-validation.ts'
import * as interactive from '../src/server/boundary/browser/scoped-browser-interactive.ts'
import * as probeSnapshot from '../src/server/boundary/browser/scoped-browser-probe-snapshot.ts'
import * as isolatedVisit from '../src/server/boundary/browser/scoped-browser-isolated-visit.ts'
import type { PlaywrightBrowserLike } from '../src/server/boundary/browser/scoped-browser.ts'
import type { Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type {
  BrowserXhrRecord,
  PlaywrightPage,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import { UNGUARDED_REQUESTS } from '../src/server/boundary/browser/wire-tap-request-guard.ts'

const FACADE_RUNTIME_EXPORTS = [
  'BROWSER_AUTH_HEADER_PLACEHOLDER_PREFIX',
  'BROWSER_HTTPONLY_COOKIE_PLACEHOLDER_PREFIX',
  'BrowserWirePlaceholderVault',
  'KOVO_EXECUTION_ATTESTATION_BINDING',
  'ScopedBrowser',
  'buildDomSinkHookScript',
  'buildVerifiedTraceSinks',
  'classifyBrowserHttpRequest',
  'createHostExecutionAttestor',
  'filterCookiesForOrigin',
  'formatChromiumSandboxError',
  'installScopedBrowserEgressGuards',
  'isAssetOriginAllowed',
  'isBrowserConnectPortAllowed',
  'isChromiumSandboxFailure',
  'isInsecureNoSandboxEnabled',
  'isReadOnlyGraphqlOperation',
  'launchChromium',
  'mintExecutionAttestationNonce',
  'originLockInitScript',
  'resolvePersonaForBrowserRequest',
]

const SUB_MODULES: ReadonlyArray<Record<string, unknown>> = [
  contextCapture,
  launchGuards,
  requestPolicy,
  wireVault,
  sessionBundle,
  visitValidation,
  interactive,
  probeSnapshot,
  isolatedVisit,
]

const fakeBroker = {} as RequestBroker

/** A browser whose context creation stays pending until the browser is closed (like Playwright on teardown). */
function wedgedBrowser(): PlaywrightBrowserLike & {
  closed: number
  contextRequested: Promise<void>
} {
  let onClose = (): void => undefined
  let markRequested = (): void => undefined
  const contextRequested = new Promise<void>(resolve => {
    markRequested = resolve
  })
  const browser = {
    closed: 0,
    contextRequested,
    newContext: () => {
      markRequested()
      return new Promise<never>((_resolve, reject) => {
        onClose = () => reject(new Error('Target browser has been closed'))
      })
    },
    close: async () => {
      browser.closed += 1
      onClose()
    },
  }
  return browser
}

async function waitFor(cond: () => boolean): Promise<void> {
  for (let i = 0; i < 200 && !cond(); i++) await new Promise(resolve => setTimeout(resolve, 5))
  assert.ok(cond(), 'condition never held')
}

describe('scoped-browser facade surface', () => {
  test('runtime exports are exactly the pre-split public surface', () => {
    assert.deepEqual(Object.keys(facade).sort(), FACADE_RUNTIME_EXPORTS)
  })

  test('every moved runtime export is re-exported from its sub-module by identity', () => {
    const facadeRecord = facade as Record<string, unknown>
    let reexported = 0
    for (const mod of SUB_MODULES) {
      for (const [name, value] of Object.entries(mod)) {
        if (!(name in facadeRecord)) continue
        assert.equal(facadeRecord[name], value, `${name} must be the sub-module binding`)
        reexported += 1
      }
    }
    assert.equal(reexported, 11)
  })

  test('sub-module helpers keep their pre-split behavior through the facade', () => {
    const vault = new facade.BrowserWirePlaceholderVault()
    assert.equal(vault.hasPlaceholder('nothing registered'), false)
    assert.equal(facade.isReadOnlyGraphqlOperation('{ viewer { id } }'), true)
  })
})

function fakeGrant(tier: number, audits: string[] = []): Grant {
  return {
    tier,
    canRead: (origin: string) => origin === 'https://app.example',
    audit: (decision: string, origin: string) => {
      audits.push(`${decision}:${origin}`)
    },
  } as unknown as Grant
}

describe('ScopedBrowser entry points validate before any Chromium launch', () => {
  test('Tier 0 refuses the isolated entry point', async () => {
    const browser = new facade.ScopedBrowser(fakeBroker, {
      launchBrowser: async () => assert.fail('must not launch in Tier 0'),
    })
    const signal = new AbortController().signal
    const req = {
      origin: 'https://app.example',
      pathAndQuery: '/',
      requestGuard: UNGUARDED_REQUESTS,
    }
    await assert.rejects(browser.visitPage(req, fakeGrant(0), signal), /disabled in Tier 0/)
  })

  test('close() aborts an in-flight isolated visit, closes its Chromium, and refuses new visits', async () => {
    const launched: Array<ReturnType<typeof wedgedBrowser>> = []
    const broker = {
      getRegisteredSecrets: () => [],
      getStorage: () => undefined,
    } as unknown as RequestBroker
    const browser = new facade.ScopedBrowser(broker, {
      launchBrowser: async () => {
        const b = wedgedBrowser()
        launched.push(b)
        return b
      },
    })
    const req = {
      origin: 'https://app.example',
      pathAndQuery: '/',
      requestGuard: UNGUARDED_REQUESTS,
    }
    const visit = browser.visitPage(req, fakeGrant(1), new AbortController().signal)
    const settled = assert.rejects(visit)
    await waitFor(() => launched.length === 1)
    await launched[0]!.contextRequested
    await browser.close()
    await settled
    assert.ok(launched[0]!.closed >= 1, 'the in-flight visit Chromium is closed by close()')
    await browser.close()
    await assert.rejects(
      browser.visitPage(req, fakeGrant(1), new AbortController().signal),
      /was closed/,
    )
    assert.equal(launched.length, 1, 'no Chromium launches after close()')
  })

  test('isolated visit rejects unsafe input with an audit and no launch', async () => {
    const browser = new facade.ScopedBrowser(fakeBroker, {
      launchBrowser: async () => assert.fail('must not launch for rejected input'),
    })
    const signal = new AbortController().signal
    const audits: string[] = []
    await assert.rejects(
      browser.visitPage(
        {
          requestGuard: UNGUARDED_REQUESTS,
          origin: 'https://app.example',
          pathAndQuery: '//evil.example/',
        },
        fakeGrant(1, audits),
        signal,
      ),
      /Invalid browser visit path/,
    )
    await assert.rejects(
      browser.visitPage(
        { requestGuard: UNGUARDED_REQUESTS, origin: 'https://other.example', pathAndQuery: '/' },
        fakeGrant(1, audits),
        signal,
      ),
      /outside the current assignment scope/,
    )
    await assert.rejects(
      browser.visitPage(
        {
          requestGuard: UNGUARDED_REQUESTS,
          origin: 'https://app.example',
          pathAndQuery: '/',
          sameSiteFetch: {
            origin: 'https://app.example',
            pathAndQuery: '/x',
            method: 'POST' as unknown as 'GET',
          },
        },
        fakeGrant(1, audits),
        signal,
      ),
      /read-only GET\/HEAD\/OPTIONS/,
    )
    assert.deepEqual(audits, [
      'denied:https://app.example',
      'denied:https://other.example',
      'denied:https://app.example',
    ])
  })

  test('visit actions are bounded and visit timeouts clamped', () => {
    const many = Array.from({ length: visitValidation.maxInteractiveActions + 5 }, () => ({
      type: 'dom_xss_sink_hook' as const,
    }))
    assert.equal(
      visitValidation.boundedVisitActions(many).length,
      visitValidation.maxInteractiveActions,
    )
    assert.equal(visitValidation.resolveVisitTimeoutMs({ timeoutMs: 1 }), 2_000)
    assert.equal(visitValidation.resolveVisitTimeoutMs({}), visitValidation.maxBrowserTimeoutMs)
  })
})

describe('shared interactive action runner', () => {
  test('falls back to in-page evaluation, matches observed XHRs, and records redacted failures', async () => {
    const evaluated: unknown[] = []
    const page = {
      evaluate: async (_fn: unknown, arg: unknown) => {
        evaluated.push(arg)
        return undefined
      },
      click: async (selector: string) => {
        throw new Error(`click failed on ${selector} with sekret-token`)
      },
    } as unknown as PlaywrightPage
    const xhr: BrowserXhrRecord = {
      method: 'GET',
      url: 'https://app.example/api/items',
      origin: 'https://app.example',
      resourceType: 'xhr',
      status: 200,
    }
    const { actionResults } = await interactive.runInteractiveActions(
      page,
      [
        { type: 'fill', selector: '#q', value: 'hello' },
        { type: 'wait_for_xhr', urlPattern: '/api/items' },
        { type: 'click', selector: '#go' },
        { type: 'dom_xss_sink_hook' },
        { type: 'evaluate_builtin', builtinCheck: 'dom_sinks' },
      ],
      {
        deadline: new AbortController().signal,
        budgetMs: 10_000,
        startedAt: Date.now(),
        xhrRequests: [xhr],
        xhrWaiters: [],
        secrets: [{ value: 'sekret-token', placeholder: '[TOKEN]' }],
        canaryToken: null,
      },
    )
    assert.deepEqual(evaluated, [{ selector: '#q', value: 'hello' }])
    assert.deepEqual(
      actionResults.map(r => [r.type, r.ok]),
      [
        ['fill', true],
        ['wait_for_xhr', true],
        ['click', false],
        ['dom_xss_sink_hook', true],
        ['evaluate_builtin', false],
      ],
    )
    assert.equal(actionResults[1]!.detail, 'Matched XHR GET https://app.example/api/items')
    assert.equal(actionResults[2]!.detail?.includes('sekret-token'), false)
    // The retired builtin inspector fails closed: no in-page evaluate, no result payload.
    assert.equal(actionResults[4]!.data, undefined)
    assert.match(actionResults[4]!.detail ?? '', /evaluate_builtin is retired/)
  })
})
