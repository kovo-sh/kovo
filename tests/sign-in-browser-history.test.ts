/**
 * Back, Forward and the address of the sign-in browser, on its real panel. Only the wire is scripted: `fetch` answers when the test
 * says so, and the live stream says what the test sends (no browser, no network, <5s).
 */
import assert from 'node:assert/strict'
import test, { type TestContext } from 'node:test'
import type { PersonaCaptureFormBindings } from '../src/components/project/usePersonaCaptureBrowser.ts'
import { settle } from './helpers/web-page.ts'

const { act, createElement } = await import('react')
const { createRoot } = await import('react-dom/client')
const { Dialog } = await import('../src/components/ui/dialog.tsx')
const { PersonaCaptureBrowserPanel } =
  await import('../src/components/project/PersonaCaptureBrowserPanel.tsx')
const { usePersonaCaptureBrowser, usePersonaCaptureStream } =
  await import('../src/components/project/usePersonaCaptureBrowser.ts')

const APP = 'https://app.example.com'
const url = (page: string): string => `${APP}/${page}`

const nothing = (): void => {}
const form: PersonaCaptureFormBindings = {
  ...{ project: { id: 'project-1' }, origins: APP, idpOriginsText: '', capturedToken: '' },
  ...{ effectiveStartOrigin: url('1'), defaultProjectOrigins: [] },
  ...{ setAdvancedOpen: nothing, setOrigins: nothing, setVerifyOrigin: nothing },
  ...{ setSelectedStartOrigin: nothing, setVerifyPath: nothing, setIdpOriginsText: nothing },
  ...{ setCapturedToken: nothing, setImportedStorageStateJson: nothing },
  ...{ setImportJsonText: nothing, setCapturedSummary: nothing },
}

function Screen() {
  const capture = usePersonaCaptureBrowser(form)
  usePersonaCaptureStream(capture)
  const { activeCapture } = capture
  const start = { onClick: () => void capture.handleStartInteractiveCapture() }
  return createElement(
    Dialog,
    { open: true },
    createElement('button', start, 'Start'),
    createElement('p', { id: 'outside' }, capture.captureError),
    activeCapture &&
      createElement(PersonaCaptureBrowserPanel, { capture, activeCapture, roleLabel: 'User' }),
  )
}

/** A request the page has sent and the test has not answered yet. */
interface Sent {
  readonly path: string
  readonly body: { readonly kind?: string; readonly url?: string }
  readonly answer: (status: number, body: object) => Promise<void>
}

/** The sign-in browser, open on page 1. */
async function openBrowser(t: TestContext) {
  const sent: Sent[] = []
  let started = 0
  let stream = new EventTarget()
  const before = { fetch: globalThis.fetch, EventSource: globalThis.EventSource }
  class Stream extends EventTarget {
    static CLOSED = 2
    readyState = 1
    constructor() {
      super()
      stream = this
    }
    close(): void {}
  }
  const fetch = (path: string, init: { body?: string }): Promise<Response> => {
    if (path.endsWith('/start')) {
      started += 1
      return Promise.resolve(Response.json({ captureId: `cap-${started}`, currentUrl: url('1') }))
    }
    if (path.endsWith('/cancel')) return Promise.resolve(Response.json({ ok: true }))
    const { promise, resolve } = Promise.withResolvers<Response>()
    const answer = async (status: number, body: object): Promise<void> => {
      resolve(Response.json(body, { status }))
      await settle()
    }
    sent.push({ path, body: JSON.parse(init.body ?? '{}'), answer })
    return promise
  }
  Object.assign(globalThis, { fetch, EventSource: Stream })
  const host = document.createElement('div')
  document.body.append(host)
  const root = createRoot(host)
  await act(async () => root.render(createElement(Screen)))
  t.after(async () => {
    await act(async () => root.unmount())
    host.remove()
    Object.assign(globalThis, before)
  })

  const button = (label: string): HTMLButtonElement => {
    const found = [...host.querySelectorAll('button')].find(
      b => b.getAttribute('aria-label') === label || b.textContent?.trim() === label,
    )
    assert.ok(found, `no button "${label}"`)
    return found
  }
  const bar = (): HTMLInputElement => {
    const found = host.querySelector<HTMLInputElement>('input[name="browserAddressBar"]')
    assert.ok(found, 'no address bar')
    return found
  }
  const fire = async (on: Element, name: string, more: object = {}): Promise<void> => {
    const event = Object.assign(new window.Event(name, { bubbles: true }), more)
    await act(async () => void on.dispatchEvent(event))
    await settle()
  }
  const press = (label: string) => fire(button(label), 'click')
  const type = async (text: string): Promise<void> => {
    await fire(bar(), 'focusin')
    // As a person types: React must not see who set the value.
    Reflect.set(Object.getPrototypeOf(bar()), 'value', text, bar())
    await fire(bar(), 'input')
  }
  const next = (): Sent => {
    const first = sent.shift()
    assert.ok(first, 'the page sent nothing')
    return first
  }
  const page = {
    press,
    type,
    next,
    leaveBar: () => fire(bar(), 'focusout'),
    escape: () => fire(bar(), 'keydown', { key: 'Escape' }),
    waiting: (): number => sent.length,
    /** The live stream says which page the browser shows. */
    shows: async (name: string): Promise<void> => {
      const data = JSON.stringify({ url: url(name) })
      await act(async () => void stream.dispatchEvent(new MessageEvent('url', { data })))
      await settle()
    },
    address: (): string => bar().value,
    error: (): string =>
      host.querySelector('[data-testid="capture-nav-error"] span')?.textContent ?? '',
    outside: (): string => host.querySelector('#outside')?.textContent ?? '',
    isOpen: (): boolean => host.querySelector('canvas') !== null,
    can: (label: 'Back' | 'Forward'): boolean => !button(label).hasAttribute('disabled'),
    /** Presses `label` and says which page the browser is asked for. */
    asks: async (label: string): Promise<Sent> => {
      await press(label)
      return next()
    },
    /** Types an address, and the browser opens it. */
    visit: async (name: string): Promise<void> => {
      await type(url(name))
      await press('Go')
      await next().answer(200, { url: url(name) })
    },
  }
  await press('Start')
  assert.equal(page.address(), url('1'))
  return page
}

test('after a failed Back, the next page is recorded behind the page the browser never left', async t => {
  const page = await openBrowser(t)
  await page.visit('2')
  const back = await page.asks('Back')
  assert.equal(back.body.url, url('1'))
  await back.answer(502, { error: 'The page did not load.' })
  assert.equal(page.error(), 'The page did not load.')

  await page.shows('3')
  assert.equal(page.address(), url('3'))
  assert.deepEqual([page.can('Back'), page.can('Forward')], [true, false])
  assert.equal((await page.asks('Back')).body.url, url('2'))
})

test('Back and Forward walk the pages, and a new page replaces what was ahead', async t => {
  const page = await openBrowser(t)
  await page.visit('2')
  await page.shows('3')
  await (await page.asks('Back')).answer(200, { url: url('2') })
  assert.equal(page.address(), url('2'))
  assert.deepEqual([page.can('Back'), page.can('Forward')], [true, true])
  const forward = await page.asks('Forward')
  assert.equal(forward.body.url, url('3'))
  await forward.answer(200, { url: url('3') })
  await (await page.asks('Back')).answer(200, { url: url('2') })
  await page.shows('4')
  assert.deepEqual([page.can('Back'), page.can('Forward')], [true, false])
  assert.equal((await page.asks('Back')).body.url, url('2'))
})

test('pages the stream shows on the way to an address are not recorded', async t => {
  const page = await openBrowser(t)
  await page.type(url('2'))
  await page.press('Go')
  await page.shows('hop')
  await page.shows('2')
  await page.next().answer(200, { url: url('2') })
  await page.shows('2')
  assert.equal((await page.asks('Back')).body.url, url('1'))
})

test('a Back that fails after the browser has moved leaves the history on the page it moved to', async t => {
  const page = await openBrowser(t)
  await page.visit('2')
  const back = await page.asks('Back')
  await page.shows('1')
  await back.answer(400, { error: 'The page took too long.' })
  assert.deepEqual([page.can('Back'), page.can('Forward')], [false, true])
  assert.equal(page.error(), 'The page took too long.')
})

test('the late answer to an older step changes nothing', async t => {
  const page = await openBrowser(t)
  await page.visit('2')
  const back = await page.asks('Back')
  await page.type(url('3'))
  await page.press('Go')
  assert.equal(page.waiting(), 0, 'the second step waits for its turn')
  await back.answer(502, { error: 'The older step failed.' })
  assert.deepEqual([page.error(), page.address()], ['', url('3')])
  const go = page.next()
  assert.equal(go.body.url, url('3'))
  await go.answer(200, { url: url('3') })
  assert.equal((await page.asks('Back')).body.url, url('2'))
})

test('a step of a closed browser is not sent to the next one, and its answer does not close it', async t => {
  const page = await openBrowser(t)
  const old = await page.asks('Reload')
  await page.press('Reload')
  await page.press('Cancel')
  assert.equal(page.isOpen(), false)
  await page.press('Start')
  await old.answer(404, { error: 'Capture session not found or expired.' })
  assert.deepEqual([page.isOpen(), page.outside(), page.waiting()], [true, '', 0])
  assert.match((await page.asks('Reload')).path, /cap-2/)
})

test('a step that finds the session gone closes the browser and says so', async t => {
  const page = await openBrowser(t)
  await (await page.asks('Reload')).answer(404, { error: 'The session is over.' })
  assert.deepEqual([page.isOpen(), page.outside()], [false, 'The session is over.'])
})

test('an answer that names no page ends the step and says so', async t => {
  const page = await openBrowser(t)
  await page.type(url('2'))
  await page.press('Go')
  await page.next().answer(200, {})
  assert.match(page.error(), /did not say which page/)
  await page.shows('3')
  assert.equal((await page.asks('Back')).body.url, url('1'))
})

test('a page that moves on does not overwrite an address somebody is typing', async t => {
  const page = await openBrowser(t)
  await page.type('half an addr')
  await page.shows('2')
  assert.equal(page.address(), 'half an addr')
  await page.escape()
  assert.equal(page.address(), url('2'))

  await page.type('left behind')
  await page.leaveBar()
  assert.equal(page.address(), 'left behind')
  await page.shows('3')
  assert.equal(page.address(), url('3'))
})

test('a failed address stays in the bar, and Reload asks for the page that is open', async t => {
  const page = await openBrowser(t)
  await page.type(url('typo'))
  await page.press('Go')
  await page.next().answer(502, {})
  assert.deepEqual([page.error(), page.address()], ['Navigation failed (HTTP 502).', url('typo')])
  assert.equal(page.can('Back'), false)
  const reload = await page.asks('Reload')
  assert.equal(reload.body.url, url('1'))
  assert.equal(page.error(), '')
  await reload.answer(200, { url: url('1') })
  assert.equal(page.address(), url('1'))
})
