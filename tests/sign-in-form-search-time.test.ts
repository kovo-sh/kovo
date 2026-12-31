/**
 * The search for the control that opens a sign-in form, on a machine where a new browser opens slowly. Every control is
 * tried in a browser of its own, so a form already found is gone when the next control is tried. The clock here moves only
 * when the scripted browser does something, so the order of events is the same on every machine.
 */
import assert from 'node:assert/strict'
import { elementOf } from './helpers/auth-browser-driver-fake.ts'
import { test, type TestContext } from 'node:test'
import type {
  AuthBrowserLocator,
  AuthBrowserPage,
} from '../src/server/boundary/auth/auth-browser-driver.ts'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import { createSignInBlockRecorder } from '../src/server/boundary/auth/sign-in-blocked-requests.ts'
import { reachSignInForm } from '../src/server/boundary/auth/sign-in-form-control.ts'
import { signInByHand } from '../src/server/boundary/auth/sign-in-proof.ts'

const APP = 'http://app-a-web:3000'
const [EMAIL, PASSWORD] = ['#email', '#password']
const CLICK_MS = 100
/** The limit of a real sign-in step. */
const LIMIT_MS = 15_000

interface Script {
  readonly limitMs?: number
  /** How long the page takes to open in a new browser. */
  readonly openMs: number
  /** How often "Sign in" shows its form before it no longer does. */
  readonly showsForm: number
  /** A window lies over every page but the first one. */
  readonly windowLater?: true
}

/** A control's element with a window over it, as the page finds it there. */
const COVERED = {
  ...{ scrollIntoView: () => {}, closest: () => null, matches: () => false },
  getBoundingClientRect: () => ({ x: 0, y: 0, width: 10, height: 10 }),
  ownerDocument: {
    elementFromPoint: () => ({
      ...{
        id: 'news',
        tagName: 'DIV',
        getAttribute: (name: string) => (name === 'id' ? 'news' : null),
      },
      ...{ closest: () => null, contains: () => false, querySelector: () => null },
    }),
    querySelectorAll: () => [],
  },
}

/** A home page with the buttons "Sign in", which opens a form, and "Later", which does nothing. */
function searchOn(t: TestContext, { limitMs = LIMIT_MS, openMs, showsForm, windowLater }: Script) {
  t.mock.timers.enable({ apis: ['Date'], now: 1_000_000 })
  const pass = async (ms: number): Promise<void> => {
    t.mock.timers.tick(ms)
    // What waits for the page hears of it before the driver goes on.
    await new Promise(done => setImmediate(done))
  }
  const controls = ['Sign in', 'Later']
  const pressed: string[] = []
  let [opened, shown] = [0, 0]
  const newTab = () => {
    const form = Promise.withResolvers<void>()
    let formShown = false
    const over = windowLater && opened > 0 ? [COVERED] : []
    const control = (name: string) => ({
      ...{ id: '', tagName: 'BUTTON', innerText: name },
      ...{ getAttribute: () => null, querySelector: () => null },
    })
    const field = { getAttribute: () => null, form: { innerText: 'Go' } }
    const locator = (selector: string): AuthBrowserLocator => {
      const nth = selector.split(' >> nth=')[1]
      const isField = [EMAIL, PASSWORD, `${EMAIL}, ${PASSWORD}`].includes(selector)
      const isButtons = selector.startsWith(':is(button:enabled')
      const elements = isField && formShown ? [field] : isButtons ? controls.map(control) : []
      const self: Partial<AuthBrowserLocator> = {
        first: () => self as AuthBrowserLocator,
        filter: () => self as AuthBrowserLocator,
        count: async () => elements.length,
        waitFor: async () => (isButtons ? undefined : await form.promise),
        // Nothing lies over a control: the page finds no other element there.
        evaluateAll: async fn => fn((nth === undefined ? elements : over) as unknown as Element[]),
        elementHandle: async () =>
          elementOf({
            click: async ({ timeout }) => {
              await pass(Math.min(timeout, CLICK_MS))
              if (timeout < CLICK_MS) throw new Error('the click did not land in time')
              const name = controls[Number(nth)] ?? assert.fail(selector)
              pressed.push(name)
              if (name !== 'Sign in' || ++shown > showsForm) return
              formShown = true
              form.resolve()
            },
          }),
      }
      return self as AuthBrowserLocator
    }
    const page = { url: () => `${APP}/`, locator, waitForTimeout: pass, evaluate: async () => ({}) }
    return {
      page: page as unknown as AuthBrowserPage,
      context: { storageState: async () => ({ cookies: [], origins: [] }) },
      isApp: (origin: string) => origin === APP,
      activity: {
        begin: () => undefined,
        quiet: async (_over: AbortSignal, _limit: number, ms = 0) => await pass(ms),
        networkIdle: async () => undefined,
      },
    }
  }
  const startedMs = Date.now()
  const ended = reachSignInForm(newTab(), {
    ...{ loginUrl: `${APP}/`, timeoutMs: limitMs, blocks: createSignInBlockRecorder() },
    signIn: {
      ...{ idpOrigins: [], assetOrigins: [], listedOrigins: [], publicHeaders: [] },
      gateway: { kind: 'none' },
      ...{ emailCode: { kind: 'none' }, vendorRoutes: { kind: 'none' } },
    },
    assertLive: () => undefined,
    openSignInPage: async () => {
      opened++
      await pass(openMs)
      return newTab()
    },
    ...{ identifier: EMAIL, password: PASSWORD, typesPassword: true },
    starts: [EMAIL, PASSWORD].map(selector => ({ selector, state: 'visible' })),
    ...{ handOff: { kind: 'none' }, pressesControls: true, noForm: 'There is no form.' },
    byHand: signInByHand(true),
    pageLost: new Promise<void>(() => undefined),
  }).then(
    async ({ tab, by }) => ({ by, form: (await tab.page.locator(PASSWORD).count()) > 0 }),
    (error: unknown) => error,
  )
  return { ended, pressed, opened: () => opened, tookMs: () => Date.now() - startedMs }
}

/** The search failed, and says what became of the form that "Sign in" opened. */
function lostForm(ended: unknown): string {
  assert.ok(ended instanceof PersonaAuthError, String(ended))
  assert.equal(ended.code, 'AUTH_FAILED')
  assert.match(ended.message, /"Sign in" opens a sign-in form/)
  assert.doesNotMatch(ended.message, /none opened a sign-in form/)
  return ended.message
}

test('with time for it, every control is tried and the form is opened again', async t => {
  const search = searchOn(t, { openMs: 100, showsForm: 2 })
  assert.deepEqual(await search.ended, { by: 'pressed', form: true })
  assert.deepEqual(search.pressed, ['Sign in', 'Later', 'Sign in'])
})

test('a form found is not given up when the page was too slow for two more browsers', async t => {
  const search = searchOn(t, { limitMs: 5_000, openMs: 1_400, showsForm: 1 })
  assert.deepEqual(await search.ended, { by: 'pressed', form: true })
  assert.deepEqual(search.pressed, ['Sign in'])
  assert.equal(search.opened(), 0)
})

test('when a new browser opens slowly, the form found is opened in it before the time is over', async t => {
  const search = searchOn(t, { openMs: 7_000, showsForm: 2 })
  assert.deepEqual(await search.ended, { by: 'pressed', form: true })
  assert.deepEqual(search.pressed, ['Sign in', 'Sign in'], 'no time was left for "Later"')
  assert.equal(search.opened(), 1)
  assert.ok(search.tookMs() <= LIMIT_MS, `${search.tookMs()} ms`)
})

test('a form there was no time to open again is not told as one that no control opens', async t => {
  const search = searchOn(t, { openMs: LIMIT_MS, showsForm: 2 })
  const said = lostForm(await search.ended)
  assert.match(said, /time was over before it could open that form again/)
  assert.ok(said.endsWith(`If not, ${signInByHand(true)}`), said)
  assert.deepEqual(search.pressed, ['Sign in'])
})

test('a control that shows its form only once is told as that', async t => {
  const search = searchOn(t, { openMs: 100, showsForm: 1 })
  const message = lostForm(await search.ended)
  assert.match(message, /did not show again in a new browser/)
  assert.doesNotMatch(message, /time was over/)
})

test('a window over the page the search ran out of time on is named', async t => {
  // The page looks for the hit through shadow roots, which Node does not have.
  const globals = globalThis as { ShadowRoot?: unknown }
  globals.ShadowRoot = class {}
  t.after(() => delete globals.ShadowRoot)
  const slow = { openMs: LIMIT_MS, showsForm: 0 }
  const search = searchOn(t, { ...slow, windowLater: true })
  const ended = await search.ended
  assert.ok(ended instanceof PersonaAuthError, String(ended))
  assert.match(ended.message, /Its time was over before it had tried them all\./)
  assert.match(ended.message, /<div id="news"> lies over the control/)
  assert.deepEqual(search.pressed, ['Sign in'])
})
