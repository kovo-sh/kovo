/**
 * Facade contract for the `browser-session-auth.ts` module split: the facade keeps exporting the
 * exact runtime surface (same function identities as the sub-modules), and the extracted
 * interactive-capture runner still routes proxy, context guards, and operator navigation through
 * the live scope/egress policy, with unchanged input clamping and guaranteed cleanup.
 */
import type { CaptureCdpSession } from '../src/server/boundary/auth/browser-session-auth-capture-input.ts'
import {
  asAuthBrowserDriver,
  type AuthBrowserPageFake,
  type AuthBrowserContextFake,
} from './helpers/auth-browser-driver-fake.ts'
import type {
  AuthBrowserContext,
  AuthBrowserDriver,
  AuthBrowserPage,
  AuthBrowserRoute,
  AuthBrowserWebSocketRoute,
} from '../src/server/boundary/auth/auth-browser-driver.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import * as facade from '../src/server/boundary/auth/browser-session-auth.ts'
import type {
  BrowserSessionChromiumLaunchOptions,
  BrowserSessionRefreshBlockedCode,
  CaptureSnapshot,
  CaptureKeyInput,
  CaptureMouseInput,
  CaptureSessionState,
  CaptureStreamEvent,
  CaptureSummary,
  EscrowedCapture,
  InteractiveCaptureMetadata,
  InteractiveLoginCaptureSession,
  PlaywrightStorageCookie,
  PlaywrightStorageOrigin,
  PlaywrightStorageState,
  RefreshBrowserSessionOptions,
  RefreshedBrowserSession,
  ScreencastFrame,
  StartInteractiveCaptureOptions,
} from '../src/server/boundary/auth/browser-session-auth.ts'
import * as interactive from '../src/server/boundary/auth/browser-session-auth-interactive.ts'
import * as origins from '../src/server/boundary/auth/auth-origin-policy.ts'
import * as refresh from '../src/server/boundary/auth/browser-session-auth-refresh.ts'
import * as types from '../src/server/boundary/auth/browser-session-auth-types.ts'
import type { ScopePolicy } from '../src/server/core/scope/policy.ts'

// Compile-time pin: every pre-split type export still resolves through the facade.
type PreSplitFacadeTypes = [
  BrowserSessionChromiumLaunchOptions,
  BrowserSessionRefreshBlockedCode,
  CaptureSnapshot,
  CaptureKeyInput,
  CaptureMouseInput,
  CaptureSessionState,
  CaptureStreamEvent,
  CaptureSummary,
  EscrowedCapture,
  InteractiveCaptureMetadata,
  InteractiveLoginCaptureSession,
  AuthBrowserDriver,
  AuthBrowserContext,
  AuthBrowserPage,
  AuthBrowserRoute,
  PlaywrightStorageCookie,
  PlaywrightStorageOrigin,
  PlaywrightStorageState,
  AuthBrowserWebSocketRoute,
  RefreshBrowserSessionOptions,
  RefreshedBrowserSession,
  ScreencastFrame,
  StartInteractiveCaptureOptions,
]

const FACADE_VALUE_EXPORTS = [
  'BrowserCaptureManager',
  'BrowserSessionRefreshBlockedError',
  'CaptureEscrowStore',
  'admitRefreshTarget',
  'classifyInteractiveCapturedOrigins',
  'formatChromiumSandboxLaunchError',
  'formatInteractiveNavigationError',
  'getCaptureEscrowStore',
  'isVerifyPathModifiedByRun',
  'refreshBrowserSession',
  'registerBrowserSessionPersonaFromAction',
  'startInteractiveLoginCapture',
  'summarizeCapture',
  'updateBrowserSessionPersonaFromAction',
  'wwwSiblingOrigin',
]

const TARGET = 'https://app.example.com'

interface FakeCaptureStack {
  launch: (opts: BrowserSessionChromiumLaunchOptions) => Promise<AuthBrowserDriver>
  cdpSends: Array<{ method: string; params?: Record<string, unknown> }>
  gotoUrls: string[]
  closed: string[]
  routes: string[]
  emitFrame: (payload: Record<string, unknown>) => void
}

function createFakeCaptureStack(opts: { failNewPage?: boolean } = {}): FakeCaptureStack {
  const cdpSends: FakeCaptureStack['cdpSends'] = []
  const gotoUrls: string[] = []
  const closed: string[] = []
  const routes: string[] = []
  let frameListener: ((payload: Record<string, unknown>) => void) | undefined
  let currentUrl = 'about:blank'
  const page: AuthBrowserPageFake = {
    async goto(url) {
      gotoUrls.push(url)
      currentUrl = url
      return null
    },
    async waitForTimeout() {},
    url: () => currentUrl,
    title: async () => 'Sign in',
    on() {},
    async close() {
      closed.push('page')
    },
  }
  const cdp: CaptureCdpSession = {
    async send(method, params) {
      cdpSends.push({ method, ...(params ? { params } : {}) })
      return undefined
    },
    on(event, listener) {
      if (event === 'Page.screencastFrame') frameListener = listener
    },
    async detach() {
      closed.push('cdp')
    },
  }
  const context: AuthBrowserContextFake = {
    async newPage() {
      if (opts.failNewPage) throw new Error('newPage exploded')
      return page
    },
    newCDPSession: async () => cdp,
    async addInitScript() {},
    async route(pattern) {
      routes.push(`http:${pattern}`)
    },
    async routeWebSocket(pattern) {
      routes.push(`ws:${pattern}`)
    },
    storageState: async () => ({
      cookies: [
        {
          name: 'sid',
          value: 'opaque-session',
          domain: 'app.example.com',
          path: '/',
          expires: -1,
          httpOnly: true,
          secure: true,
          sameSite: 'Lax',
        },
      ],
      origins: [],
    }),
    async close() {
      closed.push('context')
    },
  }
  const browser = asAuthBrowserDriver({
    newContext: async () => context,
    async close() {
      closed.push('browser')
    },
  })
  return {
    launch: async () => browser,
    cdpSends,
    gotoUrls,
    closed,
    routes,
    emitFrame: payload => frameListener?.(payload),
  }
}

const scopePolicy: ScopePolicy = {
  mode: 'staging_isolated',
  targetOrigins: [TARGET],
  authOrigins: [],
  routeDenylist: ['/admin'],
}

function startCapture(
  stack: FakeCaptureStack,
  extra: Partial<StartInteractiveCaptureOptions> = {},
) {
  return facade.startInteractiveLoginCapture({
    projectId: 'proj-split',
    targetOrigin: TARGET,
    scopePolicy,
    launchBrowser: stack.launch,
    resolveHost: async () => ['93.184.216.34'],
    ...extra,
  })
}

describe('browser-session-auth facade split', () => {
  test('facade exports exactly its runtime surface, bound to the sub-module implementations', () => {
    assert.deepEqual(Object.keys(facade).sort(), FACADE_VALUE_EXPORTS)
    assert.equal(
      facade.formatInteractiveNavigationError,
      interactive.formatInteractiveNavigationError,
    )
    assert.equal(facade.summarizeCapture, interactive.summarizeCapture)
    assert.equal(facade.wwwSiblingOrigin, origins.wwwSiblingOrigin)
    assert.equal(facade.isVerifyPathModifiedByRun, refresh.isVerifyPathModifiedByRun)
    assert.equal(facade.BrowserSessionRefreshBlockedError, types.BrowserSessionRefreshBlockedError)
  })

  test('capture runner clamps geometry/input, admits navigation via facade guards, and cleans up', async () => {
    const stack = createFakeCaptureStack()
    const session = await startCapture(stack, {
      viewport: { width: 9_999, height: 10 },
      jpegQuality: 1,
    })
    try {
      assert.match(session.id, /^cap_[0-9a-f]{32}$/)
      assert.deepEqual(session.viewport, { width: 1920, height: 240 })
      assert.deepEqual(stack.gotoUrls, [`${TARGET}/`])
      assert.ok(stack.routes.includes('http:**/*') && stack.routes.includes('ws:**/*'))
      const start = stack.cdpSends.find(s => s.method === 'Page.startScreencast')
      assert.equal(start?.params?.quality, 25)

      const events: CaptureStreamEvent[] = []
      session.subscribe(e => events.push(e))
      stack.emitFrame({ sessionId: 7, data: 'jpeg-bytes', metadata: { deviceWidth: 800 } })
      assert.ok(
        stack.cdpSends.some(
          s => s.method === 'Page.screencastFrameAck' && s.params?.sessionId === 7,
        ),
      )
      assert.equal(session.latestFrame()?.width, 800)
      assert.equal(session.latestFrame()?.height, 240)
      assert.equal(session.latestFrame()?.title, 'Sign in')
      assert.ok(events.some(e => e.type === 'frame'))

      await session.dispatchMouse({ type: 'mousePressed', x: 5_000, y: -3, clickCount: 9 })
      const mouse = stack.cdpSends.find(s => s.method === 'Input.dispatchMouseEvent')?.params
      assert.deepEqual(mouse, {
        type: 'mousePressed',
        x: 1920,
        y: 0,
        button: 'left',
        modifiers: 0,
        clickCount: 3,
      })
      await session.dispatchKey({ type: 'insertText', text: 'k'.repeat(5_000) })
      const typed = stack.cdpSends.find(s => s.method === 'Input.insertText')?.params?.text
      assert.equal(typeof typed === 'string' ? typed.length : -1, 4096)

      await assert.rejects(
        session.navigate('http://app.example.com/'),
        /Plaintext HTTP Navigation URL is blocked/,
      )
      await assert.rejects(session.navigate('https://u:p@app.example.com/'), /embedded credentials/)
      await assert.rejects(session.navigate(`${TARGET}/admin/users`), /denylisted route/)
      assert.deepEqual(await session.navigate(`${TARGET}/login`), { url: `${TARGET}/login` })
      assert.equal(session.lastError(), null)

      const bundle = await session.completeCapture()
      assert.equal(bundle.targetOrigin, TARGET)
      assert.equal(bundle.cookies[0]?.name, 'sid')
      assert.equal(session.state, 'completed')
      assert.ok(stack.cdpSends.some(s => s.method === 'Page.stopScreencast'))
      assert.deepEqual(stack.closed, ['cdp', 'page', 'context', 'browser'])
      await assert.rejects(
        session.dispatchKey({ type: 'keyDown', key: 'a' }),
        /no longer active \(completed\)/,
      )
    } finally {
      await session.dispose()
    }
  })

  test('capture launch failure closes partially opened resources and rethrows', async () => {
    const stack = createFakeCaptureStack({ failNewPage: true })
    await assert.rejects(startCapture(stack), /newPage exploded/)
    assert.deepEqual(stack.closed, ['context', 'browser'])
  })
})
