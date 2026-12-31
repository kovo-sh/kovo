/**
 * Rung 1 (<5s, `$0`, no browser): what the search for the sign-in form does next depends on the page it has open: as that
 * opened, or pressed on and showing a form or none. Each test drives one order of events through the real search on a scripted
 * browser, and reads what the search did in order: its presses, the browsers it opened, and when it forgot what was refused.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { elementOf } from './helpers/auth-browser-driver-fake.ts'
import type {
  AuthBrowserLocator,
  AuthBrowserPage,
} from '../src/server/boundary/auth/auth-browser-driver.ts'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import { createSignInBlockRecorder } from '../src/server/boundary/auth/sign-in-blocked-requests.ts'
import { reachSignInForm } from '../src/server/boundary/auth/sign-in-form-control.ts'

const APP = 'http://app-a-web:3000'
const PROVIDER = 'http://login-a:4000'
const [EMAIL, PASSWORD] = ['#email', '#password']

/** What a page shows: `both` asks for an address and a password, `address` for the address alone. */
type Form = 'none' | 'both' | 'address'

class ScriptedTab {
  form: Form = 'none'
  url = `${APP}/`
  cookies: object[] = []
  readonly #waiting: (() => void)[] = []
  #onRequest: (request: unknown) => void = () => {}
  readonly number: number

  constructor(number: number) {
    this.number = number
  }

  show(form: Form): void {
    this.form = form
    for (const go of this.#waiting.splice(0)) go()
  }
  formShown = async (): Promise<void> => {
    if (this.form === 'none') await new Promise<void>(go => this.#waiting.push(go))
  }
  listen = (_event: string, listener: (request: unknown) => void): void => {
    this.#onRequest = listener
  }
  /** The page's own script writes something. */
  writes(): void {
    this.#onRequest({
      ...{ url: () => `${APP}/api`, method: () => 'POST', isNavigationRequest: () => false },
      ...{ redirectedFrom: () => null, frame: () => null },
    })
  }
}

interface Control {
  /** A link is tried after every button, on a page nothing was pressed on. */
  readonly isLink?: true
  /** Throws when the click does not land. */
  readonly click?: (tab: ScriptedTab) => void
  /** Whether a window lies over it when the search looks. */
  readonly covered?: (tab: ScriptedTab) => boolean
}

const WINDOW = {
  ...{ id: 'news', tagName: 'DIV', closest: () => null, contains: () => false },
  ...{ getAttribute: (name: string) => (name === 'id' ? 'news' : null), querySelector: () => null },
}
const UNDER_WINDOW = {
  ...{ scrollIntoView: () => {}, closest: () => null, matches: () => false },
  getBoundingClientRect: () => ({ x: 0, y: 0, width: 10, height: 10 }),
  ownerDocument: { elementFromPoint: () => WINDOW, querySelectorAll: () => [] },
}

async function searchOn(
  t: TestContext,
  script: {
    readonly controls: Readonly<Record<string, Control>>
    readonly onOpen?: (tab: ScriptedTab) => void
    readonly typesPassword?: boolean
    readonly mayHandOff?: true
  },
) {
  const { controls, onOpen = () => {}, typesPassword = true, mayHandOff } = script
  t.mock.timers.enable({ apis: ['Date'], now: 1_000_000 })
  // The page looks for the hit through shadow roots, which Node does not have.
  const globals = globalThis as { ShadowRoot?: unknown }
  globals.ShadowRoot = class {}
  t.after(() => delete globals.ShadowRoot)
  const did: string[] = []
  t.mock.method(console, 'info', (line: string) => {
    const { type, ended } = JSON.parse(line) as { type: string; ended?: string }
    if (type === 'auth.sign_in_form.opened') did.push(`chosen, ${ended}`)
  })
  const pass = async (ms: number): Promise<void> => {
    t.mock.timers.tick(ms)
    await new Promise(done => setImmediate(done))
  }
  let [tabs, checkpoints] = [0, 0]
  const newTab = () => {
    const tab = new ScriptedTab(tabs++)
    onOpen(tab)
    const button = (innerText: string) => ({
      ...{ id: '', tagName: 'BUTTON', innerText },
      ...{ getAttribute: () => null, querySelector: () => null },
    })
    const field = () => ({ getAttribute: () => null, form: { innerText: tab.form } })
    const locator = (selector: string): AuthBrowserLocator => {
      const nth = selector.split(' >> nth=')[1]
      const isButtons = selector.startsWith(':is(button:enabled')
      const isControls = isButtons || selector.startsWith(':is(a[href]')
      const names = Object.keys(controls).filter(one => !controls[one]?.isLink === isButtons)
      const name = names[Number(nth)] ?? ''
      const isField =
        tab.form !== 'none' &&
        (selector.startsWith(EMAIL) || (selector === PASSWORD && tab.form === 'both'))
      const elements = isField ? [field()] : isControls ? names.map(button) : []
      const self: Partial<AuthBrowserLocator> = {
        first: () => self as AuthBrowserLocator,
        filter: () => self as AuthBrowserLocator,
        count: async () => elements.length,
        waitFor: async () => (isControls ? undefined : await tab.formShown()),
        evaluateAll: async <T>(look: (found: Element[]) => T): Promise<T> => {
          // Only `mailFormOn` looks at the address fields alone: whose form they belong to.
          if (selector === EMAIL)
            return [
              { at: 0, form: 0, shown: true, password: tab.form === 'both' ? 'shown' : 'none' },
            ] as T
          const over = controls[name]?.covered?.(tab) === true ? [UNDER_WINDOW] : []
          return look((nth === undefined ? elements : over) as unknown as Element[])
        },
        elementHandle: async () =>
          elementOf({
            click: async () => {
              await pass(100)
              did.push(`press ${name} in ${tab.number}`)
              controls[name]?.click?.(tab)
            },
          }),
      }
      return self as AuthBrowserLocator
    }
    const page = {
      ...{ url: () => tab.url, locator, waitForTimeout: pass, evaluate: async () => ({}) },
      ...{ on: tab.listen, goto: async () => void did.push(`load ${tab.number} again`) },
    }
    return {
      ...{ tab, page: page as unknown as AuthBrowserPage },
      context: {
        storageState: async () => ({ cookies: tab.cookies as never[], origins: [] }),
      },
      isApp: (origin: string) => origin === APP,
      activity: {
        begin: () => undefined,
        quiet: async (_over: AbortSignal, _limit: number, ms = 0) => await pass(ms),
        networkIdle: async () => undefined,
      },
    }
  }
  const blocks = createSignInBlockRecorder()
  const ended = await reachSignInForm(newTab(), {
    ...{ loginUrl: `${APP}/`, timeoutMs: 60_000 },
    blocks: {
      ...blocks,
      checkpoint: () => {
        const press = ++checkpoints
        return () => void did.push(`forget ${press}`)
      },
    },
    signIn: {
      ...{ idpOrigins: [PROVIDER], assetOrigins: [], listedOrigins: [], publicHeaders: [] },
      gateway: { kind: 'none' },
      ...{ emailCode: { kind: 'none' }, vendorRoutes: { kind: 'none' } },
    },
    assertLive: () => undefined,
    openSignInPage: async () => {
      did.push(`open ${tabs}`)
      await pass(100)
      return newTab()
    },
    ...{ identifier: EMAIL, password: PASSWORD, typesPassword },
    starts: [EMAIL, PASSWORD].map(selector => ({ selector, state: 'visible' })),
    handOff: mayHandOff ? { kind: 'one_button', shown: async () => false } : { kind: 'none' },
    ...{ pressesControls: true, noForm: 'There is no form.', byHand: 'sign in by hand.' },
    pageLost: new Promise<void>(() => undefined),
  }).then(
    ({ tab, by }) => `${by} in ${tab.tab.number}, shows ${tab.tab.form}`,
    (error: unknown) => {
      assert.ok(error instanceof PersonaAuthError, String(error))
      return error.message
    },
  )
  return { ended, did }
}

const showsBoth: Control = { click: tab => tab.show('both') }
const covered: Control = { covered: () => true }

test('a covered control leaves the page as it opened: the next one is pressed on it, and its form is kept', async t => {
  const { ended, did } = await searchOn(t, { controls: { News: covered, 'Sign in': showsBoth } })
  assert.equal(ended, 'pressed in 0, shows both')
  assert.deepEqual(did, ['press Sign in in 0', 'chosen, all_tried'])
})

test('a form found stays chosen when the next control is covered: that new page is pressed on', async t => {
  const { ended, did } = await searchOn(t, { controls: { 'Sign in': showsBoth, News: covered } })
  assert.equal(ended, 'pressed in 1, shows both')
  assert.deepEqual(did, [
    ...['press Sign in in 0', 'forget 1', 'open 1'],
    ...['chosen, all_tried', 'press Sign in in 1'],
  ])
})

test('a press that shows nothing forgets its refusals at once, and again when its page is left', async t => {
  const { ended, did } = await searchOn(t, { controls: { Later: {}, 'Sign in': showsBoth } })
  assert.equal(ended, 'pressed in 1, shows both')
  assert.deepEqual(did, [
    ...['press Later in 0', 'forget 1', 'forget 1', 'open 1'],
    ...['press Sign in in 1', 'chosen, all_tried'],
  ])
})

test('the page shows another form than the chosen one: that one is opened again', async t => {
  const Newsletter: Control = { click: tab => tab.show('address') }
  const { ended, did } = await searchOn(t, { controls: { 'Sign in': showsBoth, Newsletter } })
  assert.equal(ended, 'pressed in 2, shows both')
  assert.deepEqual(did, [
    ...['press Sign in in 0', 'forget 1', 'open 1', 'press Newsletter in 1'],
    ...['chosen, all_tried', 'forget 2', 'open 2', 'press Sign in in 2'],
  ])
})

/** A window comes over the control between the look at it and the click. */
const coveredLate = (isLink?: true): Control => {
  let isOver = false
  return {
    ...(isLink && { isLink }),
    covered: () => isOver,
    click: () => {
      isOver = true
      throw new Error('the window took the click')
    },
  }
}

test('a window that takes the click leaves a pressed page: its refusals are forgotten only once it is left', async t => {
  const first = await searchOn(t, { controls: { News: coveredLate(), 'Sign in': showsBoth } })
  assert.equal(first.ended, 'pressed in 1, shows both')
  assert.deepEqual(first.did, [
    ...['press News in 0', 'forget 1', 'open 1'],
    ...['press Sign in in 1', 'chosen, all_tried'],
  ])
})

test('a window that takes the last click: the search fails on that page and forgets nothing', async t => {
  const { ended, did } = await searchOn(t, { controls: { News: coveredLate(true) } })
  assert.match(ended, /<div id="news"> lies over the control/)
  assert.deepEqual(did, ['press News in 0'])
})

const Guest: Control = {
  click: tab => {
    tab.writes()
    tab.cookies = [{ name: 'guest', value: '1', domain: 'app-a-web', path: '/' }]
    tab.url = `${APP}/home`
  },
}

test('a control that signs somebody in ends the search, and a form found before is opened in a new browser', async t => {
  const controls = { 'Sign in': showsBoth, Guest, Later: {} }
  const { ended, did } = await searchOn(t, { controls })
  assert.equal(ended, 'pressed in 2, shows both')
  assert.deepEqual(did, [
    ...['press Sign in in 0', 'forget 1', 'open 1', 'press Guest in 1', 'load 1 again', 'forget 2'],
    ...['chosen, signed_in', 'forget 2', 'open 2', 'press Sign in in 2'],
  ])
})

test('a page that leads on to the provider before the click is returned as it is, with its refusals', async t => {
  const leadsOn: Control = {
    covered: tab => {
      tab.url = `${PROVIDER}/authorize`
      return false
    },
  }
  const { ended, did } = await searchOn(t, { controls: { Later: {}, 'Sign in': leadsOn } })
  assert.equal(ended, 'itself in 1, shows none')
  assert.deepEqual(did, ['press Later in 0', 'forget 1', 'forget 1', 'open 1'])
})

for (const [what, control, did, tab] of [
  [
    'pressed on is left for a new one',
    { isLink: true },
    ['press Later in 0', 'forget 1', 'forget 1', 'open 1'],
    1,
  ],
  ['nothing was pressed on is used itself', covered, [], 0],
] as const) {
  test(`no control opens a form for the address alone: a page ${what}`, async t => {
    const search = await searchOn(t, {
      ...{ controls: { Later: control }, typesPassword: false },
      onOpen: opened => opened.show('both'),
    })
    assert.equal(search.ended, `itself in ${tab}, shows both`)
    assert.deepEqual(search.did, did)
  })

  test(`no control leads anywhere, but the page goes on by itself later: one ${what}`, async t => {
    const search = await searchOn(t, {
      controls: {
        Later: {
          ...control,
          // The page nothing was pressed on shows its form right after the search looked at its last control.
          covered: looked => {
            if (control === covered) looked.show('both')
            return control === covered
          },
        },
      },
      mayHandOff: true,
      onOpen: opened => {
        if (opened.number > 0) opened.show('both')
      },
    })
    assert.equal(search.ended, `itself in ${tab}, shows both`)
    assert.deepEqual(search.did, did)
  })
}
