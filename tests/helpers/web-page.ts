/**
 * The dashboard's own pages without a browser: linkedom is the document, and the wire to the server is scripted per server
 * function with `answer`. Everything between the two is the real page: router, route, React. Import pages with `await import`, after this file.
 */
import { readFileSync } from 'node:fs'
import { registerHooks } from 'node:module'
import type { TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { parseHTML } from 'linkedom'
import ts from 'typescript-v6'

const { window, document } = parseHTML('<!doctype html><html><body></body></html>')

type Answer = (data: never) => unknown
const answers = new Map<unknown, Answer>()
const copied: string[] = []

/** Watches nothing: linkedom lays nothing out. */
class IdleObserver {
  observe(): void {}
  unobserve(): void {}
  disconnect(): void {}
}

/** A live stream that never says anything. */
class QuietEventSource {
  static CLOSED = 2
  readyState = 1
  close(): void {}
}

/** Every style of an element is empty. */
const noStyle = new Proxy({}, { get: (_, name) => (name === 'getPropertyValue' ? () => '' : '') })

const saved = new Map<string, string>()
const storage = {
  getItem: (key: string) => saved.get(key) ?? null,
  setItem: (key: string, value: string) => void saved.set(key, value),
  removeItem: (key: string) => void saved.delete(key),
}

// React looks for this name to learn that `input` events work here.
Object.assign(document, { oninput: null })
Object.assign(window.HTMLElement.prototype, { scrollIntoView: () => {}, scrollTo: () => {} })
Object.assign(window, {
  ...{ localStorage: storage, sessionStorage: storage },
  scrollTo: () => {},
  getComputedStyle: () => noStyle,
  matchMedia: () => ({ matches: false, addEventListener() {}, removeEventListener() {} }),
  location: new URL('http://127.0.0.1/'),
  origin: 'http://127.0.0.1',
  setTimeout,
  clearTimeout,
  setInterval,
  clearInterval,
})
Object.assign(globalThis, {
  ...{
    window,
    self: window,
    document,
    EventSource: QuietEventSource,
    IS_REACT_ACT_ENVIRONMENT: true,
  },
  ...{ HTMLElement: window.HTMLElement, HTMLIFrameElement: class {}, Element: window.Element },
  ...{ Node: window.Node, requestAnimationFrame: (fn: () => void) => setTimeout(fn, 0) },
  ...{ cancelAnimationFrame: clearTimeout, ResizeObserver: IdleObserver },
  CSS: { escape: (text: string) => text, supports: () => false },
  ...{ IntersectionObserver: IdleObserver, MutationObserver: window.MutationObserver },
  kovoTestWire: async (fn: unknown, data: never) => {
    const answer = answers.get(fn)
    if (answer === undefined) throw new Error('This test scripts no answer for a server function.')
    return answer(data)
  },
})
for (const name of ['localStorage', 'sessionStorage'])
  Object.defineProperty(globalThis, name, { configurable: true, value: storage })
Object.defineProperty(globalThis, 'navigator', {
  configurable: true,
  value: {
    userAgent: 'node',
    platform: 'node',
    clipboard: { writeText: async (text: string) => void copied.push(text) },
  },
})

/** What `createServerFn` compiles to for a browser: a call over the wire, never the handler. */
const START = `
  const chain = end => { const b = new Proxy({}, { get: (_, name) => name === 'handler' ? end : () => b }); return b }
  export const createServerFn = () => chain(() => { const call = o => globalThis.kovoTestWire(call, o?.data); return call })
  export const createMiddleware = () => chain(() => undefined)`

registerHooks({
  resolve: (specifier, context, next) =>
    specifier === '@tanstack/react-start'
      ? { url: 'kovo-test:react-start', shortCircuit: true }
      : next(
          specifier,
          // The router asks this entry whether it runs in a browser; Node alone would answer no.
          specifier === '@tanstack/router-core/isServer'
            ? { ...context, conditions: ['browser', ...context.conditions] }
            : context,
        ),
  load(url, context, next) {
    if (url === 'kovo-test:react-start')
      return { format: 'module', source: START, shortCircuit: true }
    if (!url.endsWith('.tsx')) return next(url, context)
    // Node strips types but does not compile JSX, and `import.meta.env` is Vite's.
    const source = readFileSync(fileURLToPath(url), 'utf8').replaceAll(
      'import.meta.env.SSR',
      'false',
    )
    const { outputText } = ts.transpileModule(source, {
      compilerOptions: {
        jsx: ts.JsxEmit.ReactJSX,
        module: ts.ModuleKind.ESNext,
        target: ts.ScriptTarget.ES2022,
      },
    })
    return { format: 'module', source: outputText, shortCircuit: true }
  },
})

const { act, createElement } = await import('react')
const { createRoot } = await import('react-dom/client')
const { createMemoryHistory, createRootRoute, createRouter, RouterProvider } =
  await import('@tanstack/react-router')

/** What the server answers from now on when the page calls `fn`; a throw is a failed call. Returns the answer it replaces. */
export function answer(fn: (...args: never[]) => unknown, reply: Answer): Answer | undefined {
  const before = answers.get(fn)
  answers.set(fn, reply)
  return before
}

/** Lets the page take in what has arrived. */
export const settle = (ms = 20): Promise<void> =>
  act(async () => void (await new Promise(resolve => setTimeout(resolve, ms))))

/** Opens `path` of one real route; `state` is what the page that linked here passed on. */
export async function openPage(
  t: TestContext,
  route: { readonly update: (options: never) => unknown },
  path: string,
  url: string,
  state: object = {},
) {
  const root = createRootRoute()
  const page = route.update({ id: path, path, getParentRoute: () => root } as never)
  const history = createMemoryHistory({ initialEntries: ['/'] })
  history.replace(url, state)
  const router = createRouter({ routeTree: root.addChildren([page as never]), history })
  const host = document.createElement('div')
  document.body.append(host)
  const reactRoot = createRoot(host)
  await act(async () => reactRoot.render(createElement(RouterProvider, { router } as never)))
  await settle()
  t.after(async () => {
    await act(async () => reactRoot.unmount())
    host.remove()
  })
  const text = (): string => host.textContent ?? ''
  return {
    text,
    /** The text of the one element `selector` names, or `null` without it. */
    textOf: (selector: string): string | null => host.querySelector(selector)?.textContent ?? null,
    async click(label: string): Promise<void> {
      const button = [...host.querySelectorAll('button')].find(
        b =>
          b.textContent?.includes(label) ||
          [b.getAttribute('aria-label'), b.getAttribute('title')].includes(label),
      )
      if (!button) throw new Error(`No button "${label}" in: ${text()}`)
      await act(async () => void button.dispatchEvent(new window.Event('click', { bubbles: true })))
      await settle()
    },
  }
}

/** The tab comes back to the front. */
export async function showTab(): Promise<void> {
  await act(async () => void document.dispatchEvent(new window.Event('visibilitychange')))
  await settle()
}

/** What was copied since the last call. */
export const takeCopied = (): string[] => copied.splice(0)
