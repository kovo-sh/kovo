/**
 * A browser for one-form pages over real HTTP (no Chromium, no script): it follows redirects hop by hop, keeps the cookies
 * and posts the page's form when Enter is pressed in its field.
 */
import type { AuthBrowserDriver } from '../../src/server/boundary/auth/auth-browser-driver.ts'
import { evaluateFieldOf } from './auth-browser-driver-fake.ts'
import { fakeRoleButtons } from './fake-sign-in-page.ts'

/** The attribute in a selector of the driver that says which field it looks for. */
const FIELDS = ['autocomplete="one-time-code"', 'type="password"', 'type="email"']

export async function formPageBrowser(): Promise<AuthBrowserDriver> {
  const listeners = new Map<string, ((value: unknown) => void)[]>()
  const emit = (event: string, value: unknown) => {
    for (const listener of listeners.get(event) ?? []) listener(value)
  }
  const on = (event: string, listener: (value: unknown) => void) =>
    void listeners.set(event, [...(listeners.get(event) ?? []), listener])
  const jar = new Map<string, string>()
  let [at, html, filled] = ['about:blank', '', '']

  const navigate = async (target: string, form: string | null = null): Promise<unknown> => {
    let [url, method, body] = [target, form === null ? 'GET' : 'POST', form]
    for (;;) {
      const cookie = [...jar].map(pair => pair.join('=')).join('; ')
      const headers: Record<string, string> = {
        ...(cookie === '' ? {} : { cookie }),
        ...(body === null ? {} : { 'content-type': 'application/x-www-form-urlencoded' }),
      }
      const [sentTo, sentBy, sent] = [url, method, body]
      const request = {
        ...{ url: () => sentTo, method: () => sentBy, resourceType: () => 'document' },
        ...{ headers: () => headers, allHeaders: async () => headers, frame: () => null },
        ...{ postData: () => sent, isNavigationRequest: () => false },
        postDataBuffer: () => (sent === null ? null : Buffer.from(sent)),
      }
      emit('request', request)
      const res = await fetch(url, { method, headers, body, redirect: 'manual' })
      const text = await res.text()
      const answered = Object.fromEntries(res.headers)
      const response = {
        ...{ url: () => sentTo, status: () => res.status, request: () => request },
        ...{ headers: () => answered, allHeaders: async () => answered },
        ...{ text: async () => text, frame: () => null },
      }
      emit('response', response)
      emit('requestfinished', request)
      for (const line of res.headers.getSetCookie()) {
        const pair = line.split(';')[0] ?? ''
        jar.set(pair.slice(0, pair.indexOf('=')), pair.slice(pair.indexOf('=') + 1))
      }
      const location = res.headers.get('location')
      if (location === null) {
        ;[at, html] = [url, text]
        return response
      }
      ;[url, method, body] = [new URL(location, url).href, 'GET', null]
    }
  }
  const submit = async (): Promise<void> => {
    const action = /action="([^"]+)"/.exec(html)?.[1] ?? ''
    const name = /name="([^"]+)"/.exec(html)?.[1] ?? ''
    await navigate(new URL(action, at).href, new URLSearchParams({ [name]: filled }).toString())
  }
  const locator = (selector: string) => {
    const shown = () => FIELDS.some(field => selector.includes(field) && html.includes(field))
    const self = {
      count: async () => (shown() ? 1 : 0),
      ...{ first: () => self, and: () => self, filter: () => self },
      isVisible: async () => shown(),
      waitFor: async ({ state }: { state: string }) => {
        if (shown() !== (state === 'visible')) throw new Error(`not ${state}`)
      },
      fill: async (value: string) => void (filled = value),
      evaluateAll: evaluateFieldOf({}),
      pressSequentially: async (value: string) => void (filled += value),
      ...{ click: submit, press: submit },
    }
    return self
  }
  const page = {
    ...{ goto: (url: string) => navigate(url), url: () => at, on, locator },
    ...{ waitForTimeout: async () => {}, waitForLoadState: async () => {} },
    ...{ getByRole: () => fakeRoleButtons(), mainFrame: () => null, frames: () => [] },
    ...{ evaluate: async () => [], close: async () => {} },
  }
  const cookies = async () =>
    [...jar].map(([name, value]) => ({
      ...{ name, value, domain: new URL(at).hostname, path: '/', expires: -1 },
      ...{ httpOnly: true, secure: false, sameSite: 'Lax' },
    }))
  const context = {
    ...{ route: async () => {}, addInitScript: async () => {}, routeWebSocket: async () => {} },
    ...{ on, storageState: async () => ({ cookies: [], origins: [] }) },
    ...{ newPage: async () => page, cookies, close: async () => {} },
  }
  return {
    newContext: async () => context,
    close: async () => {},
  } as unknown as AuthBrowserDriver
}
