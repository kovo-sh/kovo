/**
 * The browser side of a cross-site page (Mode 2), for a test that says itself what Chromium does. Chromium is an outside
 * program, so a stand-in for it is fine, but each one here has every member of its type: it needs no cast, a new member does
 * not compile until it is listed, and one that the test gave no script throws and says which it is. What Kovo itself adds on
 * top is the real part: the wrapped page a script gets, and the attestor that judges what runs in it.
 */
import assert from 'node:assert/strict'
import type { CdpWitnessBus } from '../../src/server/boundary/browser/browser-witness-cdp.ts'
import {
  crossSiteHostNow,
  type CdpWitnessSession,
} from '../../src/server/boundary/browser/browser-witness-wire-ledger.ts'
import type { CrossSiteCdpWitness } from '../../src/server/boundary/browser/cross-site-cdp-witness.ts'
import {
  wrapCrossSiteLivePage,
  type CrossSiteOriginPageSession,
} from '../../src/server/boundary/browser/cross-site-origin-server.ts'
import { createHostExecutionAttestor } from '../../src/server/boundary/browser/scoped-browser-attestor.ts'
import { LiveFailureLatch } from '../../src/server/boundary/browser/scoped-browser-live-locator.ts'
import { NO_PRIOR_NONCES } from '../../src/server/boundary/browser/scoped-browser-nonce-ledger.ts'
import { requireCanonicalOrigin } from '../../src/server/core/ports/floor-and-load.ts'
import { FakeCdpBrowserPage } from './scoped-browser-port-fake.ts'

const unscripted = (member: string) => (): never => {
  throw new Error(`The test gave the stand-in browser no script for ${member}.`)
}

type WrapPorts = Parameters<typeof wrapCrossSiteLivePage>[0]
type BrowserPage = WrapPorts['page']

/** A page of the browser, as the wrapped page of a cross-site origin uses it. */
export const browserPageStandIn = (script: Partial<BrowserPage> = {}): BrowserPage => ({
  locator: unscripted('page.locator'),
  getByRole: unscripted('page.getByRole'),
  getByText: unscripted('page.getByText'),
  getByLabel: unscripted('page.getByLabel'),
  getByPlaceholder: unscripted('page.getByPlaceholder'),
  getByTestId: unscripted('page.getByTestId'),
  frameLocator: unscripted('page.frameLocator'),
  title: unscripted('page.title'),
  goBack: unscripted('page.goBack'),
  goForward: unscripted('page.goForward'),
  consoleMessages: unscripted('page.consoleMessages'),
  pageErrors: unscripted('page.pageErrors'),
  // Kovo listens to every page for dialogs; this one opens none.
  on: (): any => undefined,
  goto: unscripted('page.goto'),
  reload: unscripted('page.reload'),
  url: unscripted('page.url'),
  content: unscripted('page.content'),
  waitForURL: unscripted('page.waitForURL'),
  waitForLoadState: unscripted('page.waitForLoadState'),
  waitForResponse: unscripted('page.waitForResponse'),
  waitForRequest: unscripted('page.waitForRequest'),
  waitForEvent: unscripted('page.waitForEvent'),
  keyboard: {
    down: unscripted('page.keyboard.down'),
    insertText: unscripted('page.keyboard.insertText'),
    press: unscripted('page.keyboard.press'),
    type: unscripted('page.keyboard.type'),
    up: unscripted('page.keyboard.up'),
  },
  isClosed: () => false,
  close: unscripted('page.close'),
  ...script,
})

/** The real wrapped root page of the cross-site origin `origin` over `page`; `ports` are what a test cares about. */
export const crossSitePageOver = (
  origin: string,
  page: BrowserPage,
  ports: Partial<WrapPorts> = {},
) =>
  wrapCrossSiteLivePage({
    ...{ page, root: true, crossSiteOrigin: requireCanonicalOrigin(origin) },
    grant: { secrets: [], canRead: () => false, audit: () => undefined },
    ...{ onPopup: async () => undefined, closeRoot: async () => undefined },
    ...{ observers: new WeakMap(), latch: new LiveFailureLatch(), click: async () => undefined },
    ...{ onInput: () => undefined, settleBodies: async () => undefined },
    registeredSecrets: () => [],
    ...ports,
  })

/** What the host watched in one page through CDP. */
export const witnessStandIn = (script: Partial<CrossSiteCdpWitness> = {}): CrossSiteCdpWitness => ({
  requests: unscripted('witness.requests'),
  messageLog: unscripted('witness.messageLog'),
  omitted: unscripted('witness.omitted'),
  hitTest: unscripted('witness.hitTest'),
  dispatchClick: unscripted('witness.dispatchClick'),
  dispatchedClicks: unscripted('witness.dispatchedClicks'),
  dialogEventsCount: unscripted('witness.dialogEventsCount'),
  frameSurvival: unscripted('witness.frameSurvival'),
  drain: unscripted('witness.drain'),
  sealSurvival: unscripted('witness.sealSurvival'),
  ...script,
})

/** An open cross-site page, signed in as nobody and without an armed attestor unless `script` says otherwise. */
export const pageSessionStandIn = (
  script: Partial<CrossSiteOriginPageSession> = {},
): CrossSiteOriginPageSession => ({
  ...{ browserContextId: 'ctx-1', persona: null, authenticated: false, sessionCookies: [] },
  page: crossSitePageOver('http://kovo-xs-00000000.invalid', browserPageStandIn()),
  witness: witnessStandIn(),
  witnesses: unscripted('session.witnesses'),
  attestation: { kind: 'unarmed' },
  wireLog: unscripted('session.wireLog'),
  webSockets: unscripted('session.webSockets'),
  dispatchedInputs: unscripted('session.dispatchedInputs'),
  setBeforeClickHook: unscripted('session.setBeforeClickHook'),
  drain: unscripted('session.drain'),
  close: unscripted('session.close'),
  ...script,
})

/** The CDP session of one target a witness listens to. */
export const cdpTargetStandIn = (script: Partial<CdpWitnessSession> = {}): CdpWitnessSession => ({
  ...{ target: 'page', key: 'page', targetId: 'T-0', url: 'about:blank', frameId: null },
  ...{ run: 'running', send: unscripted('target.send'), on: unscripted('target.on') },
  ...script,
})

/** The CDP channel of one page, with the frames that have a process of their own. */
export const witnessBusStandIn = (script: Partial<CdpWitnessBus> = {}): CdpWitnessBus => ({
  page: cdpTargetStandIn(),
  children: unscripted('bus.children'),
  join: unscripted('bus.join'),
  hops: unscripted('bus.hops'),
  wireLog: unscripted('bus.wireLog'),
  omitted: unscripted('bus.omitted'),
  attachesSettled: unscripted('bus.attachesSettled'),
  drain: unscripted('bus.drain'),
  settleBodies: unscripted('bus.settleBodies'),
  ...script,
})

/**
 * The real attestor, armed with `nonce`, on a page of `origin` whose frame `frame` shows `embed`, a page of the target app.
 * `execute(nonce)` is a script of that frame calling the host's binding.
 */
export async function armedEmbedder(at: {
  readonly nonce: string
  readonly origin: string
  readonly embed: string
  readonly frame: string
}) {
  const expectedOrigin = new URL(at.embed).origin
  const fake = new FakeCdpBrowserPage({ url: `${at.origin}/`, securityOrigin: at.origin })
  fake.addFrame({ id: at.frame, parentId: 'main', url: at.embed, securityOrigin: expectedOrigin })
  const attestor = createHostExecutionAttestor({
    ...{ nonce: at.nonce, expectedOrigin, priorNonces: NO_PRIOR_NONCES, now: crossSiteHostNow },
  })
  assert.deepEqual(await attestor.attachToPage(fake.page()), { kind: 'attached' })
  return {
    ...{ fake, attestor },
    execute: (nonce: string) =>
      void fake.run(at.frame, `__kovoAttestExecution(${JSON.stringify(nonce)})`),
  }
}
