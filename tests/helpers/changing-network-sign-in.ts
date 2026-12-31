/**
 * One sign-in in real Chromium while the network changes under it, run as a program inside a network namespace of its own
 * (`changing-network.ts` starts it): the interfaces that appear here exist nowhere else.
 *
 * The moment is made and never waited for by the clock. Right before the chosen request may leave, the browser's idle
 * connections are ended by a first change, and the loopback interface stops delivering. Once the browser stands at its new
 * connection, a second change comes, and the loopback interface delivers again.
 */
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import type { AuthBrowserDriver } from '../../src/server/boundary/auth/auth-browser-driver.ts'
import { PersonaAuthError } from '../../src/server/boundary/auth/persona-auth-types.ts'
import { launchDefaultChromium } from '../../src/server/boundary/auth/persona-auth.ts'
import { SEEN, type SeenSignIn } from './changing-network.ts'
import { ACCOUNT, FORM, LANDED, ON_SUBMIT, signInAt } from './form-login-driver.ts'
import { signInFlowApp, type FlowAnswer, type FlowRoute } from './sign-in-flow-app.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

interface Scene {
  readonly routes: Readonly<Record<string, FlowRoute>>
  /** `METHOD /path` of the request whose first sending meets the change. */
  readonly dropped: string
  /** Where that request is then; without it, right before it leaves. */
  readonly at?: 'in_the_app' | 'answer_before_the_page'
  /** The limit of each step. A sign-in that is to fail waits it out, any other one ends long before. */
  readonly timeoutMs: number
}

const FORM_BY_SCRIPT = `<div id="app"></div><script src="/form.js"></script>`
/** It has no password field until the server was asked about the typed name. */
const ASKS_WHILE_TYPING = `<form id="login" method="post" action="/login"><input name="username" autocomplete="username">
  <span id="rest"></span><button type="submit" onclick="return document.querySelector('[type=password]') !== null">Go</button></form>
  <script>document.querySelector('[name=username]').oninput = () => fetch('/known').then(answer => answer.text())
    .then(rest => { document.getElementById('rest').innerHTML = rest })</script>`

/** It asks the server about the typed name, and shows the password field once that failed. */
const ASKS_IN_VAIN = `<form id="login"><input name="username" autocomplete="username">
  <span id="rest"></span><button type="submit">Go</button></form>
  <script>
    const form = document.getElementById('login')
    const PASSWORD = '<input name="password" type="password">'
    document.querySelector('[name=username]').oninput = () => fetch('/known').catch(() =>
      setTimeout(() => { document.getElementById('rest').innerHTML = PASSWORD }, 200))
    form.onsubmit = event => {
      event.preventDefault()
      if (form.password) fetch('/login', { method: 'POST', body: new URLSearchParams(new FormData(form)) })
    }
  </script>`

/** The same, but the field comes at the last moment there is: with the press itself, after Kovo looked for it. */
const SHOWS_AT_PRESS = ASKS_IN_VAIN.replace(
  // Behind the button, which so stays under the pointer.
  '<span id="rest"></span><button type="submit">Go</button>',
  '<button type="submit">Go</button><span id="rest"></span>',
)
  .replace(
    'setTimeout(() => {',
    "form.querySelector('button').addEventListener('pointerdown', () => {",
  )
  .replace('}, 200)', '}, { once: true })')

/** The app refuses the password while the network changes. The page left the browser a second, idle connection. */
const changesDuringPassword = (at: NonNullable<Scene['at']>) => {
  const both = Promise.withResolvers<void>()
  let warm = 0
  const warmed = async (): Promise<FlowAnswer> => {
    if (++warm === 2) both.resolve()
    await both.promise
    return {}
  }
  return {
    routes: {
      'GET /login': {
        body: `<div id="app"></div><script>Promise.all([fetch('/one'), fetch('/two')]).then(() => {
          document.getElementById('app').innerHTML = ${JSON.stringify(FORM)}
          document.getElementById('login').onsubmit = event => {
            event.preventDefault()
            fetch('/login', { method: 'POST', body: new URLSearchParams(new FormData(event.target)) })
          }
        })</script>`,
      },
      ...{ 'GET /one': warmed, 'GET /two': warmed },
      'POST /login': { status: 401, json: { error: 'Wrong password' } },
    },
    ...{ dropped: 'POST /login', at, timeoutMs: 5_000 },
  }
}

/** Its server wants a token with the form. The page asks for it once the name is typed, and sends the form in any case. */
const ASKS_FOR_TOKEN = `<form id="login"><input name="username" autocomplete="username">
  <input name="password" type="password"><button type="submit">Go</button></form>
  <script>
    const form = document.getElementById('login')
    let token = ''
    document.querySelector('[name=username]').onchange = () =>
      fetch('/token').then(answer => answer.text()).then(text => { token = text }).catch(() => {})
    form.onsubmit = event => {
      event.preventDefault()
      const body = new URLSearchParams(new FormData(form))
      if (token) body.set('token', token)
      fetch('/login', { method: 'POST', body })
    }
  </script>`
const noToken = (status: number, error: string) => ({
  routes: {
    'GET /login': { body: ASKS_FOR_TOKEN },
    'GET /token': { body: 'token-1' },
    'POST /login': { status, json: { error } },
  },
  dropped: 'GET /token',
  timeoutMs: 5_000,
})

/** Once the app has answered the password, the page asks it for something more, and the change costs only that. */
const askedAfter = (answer: FlowRoute) => ({
  routes: {
    'GET /login': {
      body: `${FORM}${ON_SUBMIT("write('/login', fields).then(() => fetch('/more')).catch(() => {})")}`,
    },
    'GET /more': {},
    'POST /login': answer,
  },
  dropped: 'GET /more',
  timeoutMs: 5_000,
})

export const SCENES = {
  password_refused_before_drop: askedAfter({ status: 403, json: { error: 'no_entry' } }),
  /** What was dropped may have been what signs the account in. */
  password_taken_before_drop: askedAfter({ json: { next: '/more' } }),
  token_dropped: noToken(403, 'invalid_form_token'),
  /** The app looks at the password first. */
  token_dropped_password_named: noToken(400, 'password_incorrect'),
  /** The request with the password is lost itself, and the page sends it once more. */
  password_sent_again: {
    routes: {
      'GET /login': {
        body: `${FORM}${ON_SUBMIT("write('/login', fields).catch(() => write('/login', fields))")}`,
      },
      'POST /login': { status: 403, json: { error: 'no_entry' } },
    },
    dropped: 'POST /login',
    timeoutMs: 5_000,
  },
  page_dropped: {
    routes: { 'GET /login': { body: FORM }, 'POST /login': LANDED },
    dropped: 'GET /login',
    timeoutMs: 15_000,
  },
  script_dropped: {
    routes: {
      'GET /login': { body: FORM_BY_SCRIPT },
      'GET /form.js': {
        headers: { 'content-type': 'text/javascript' },
        body: Buffer.from(`document.getElementById('app').innerHTML = ${JSON.stringify(FORM)}`),
      },
      'POST /login': LANDED,
    },
    dropped: 'GET /form.js',
    timeoutMs: 15_000,
  },
  dropped_while_typing: {
    routes: {
      'GET /login': { body: ASKS_WHILE_TYPING },
      'GET /known': { body: '<input name="password" type="password">' },
      'POST /login': LANDED,
    },
    dropped: 'GET /known',
    timeoutMs: 5_000,
  },
  /** The page reports its lost request, which Kovo's gate refuses: nobody knows what became of the sign-in. */
  dropped_after_sending: {
    routes: {
      'GET /login': {
        body: `${FORM}${ON_SUBMIT("write('/login', fields).catch(() => write('/report', 'lost'))")}`,
      },
      'POST /login': LANDED,
      'POST /report': {},
    },
    dropped: 'POST /login',
    timeoutMs: 5_000,
  },
  /** The page does without what it lost, and the app then judges the password. */
  password_refused_after_drop: {
    routes: {
      'GET /login': { body: ASKS_IN_VAIN },
      'GET /known': {},
      'POST /login': { status: 401, json: { error: 'Wrong password' } },
    },
    dropped: 'GET /known',
    timeoutMs: 5_000,
  },
  password_field_at_press: {
    routes: {
      'GET /login': { body: SHOWS_AT_PRESS },
      'GET /known': {},
      'POST /login': { status: 401, json: { error: 'Wrong password' } },
    },
    dropped: 'GET /known',
    timeoutMs: 5_000,
  },
  change_with_password_in_the_app: changesDuringPassword('in_the_app'),
  change_before_the_page_has_the_answer: changesDuringPassword('answer_before_the_page'),
  /** Once the page opens at last, its answer leads to an address that Kovo's gate refuses. */
  refused_after_drop: {
    routes: {
      'GET /login': { status: 302, headers: { location: 'https://other.example.test/welcome' } },
    },
    dropped: 'GET /login',
    timeoutMs: 15_000,
  },
} satisfies Record<string, Scene>

const ip = (...args: string[]) => execFileSync('ip', args)
let interfaces = 0
function changeNetwork(): void {
  const name = `changed${++interfaces}`
  ip('link', 'add', name, 'type', 'dummy')
  ip('addr', 'add', `10.9.${interfaces}.1/24`, 'dev', name)
  ip('link', 'set', name, 'up')
}

/** The states (`include/net/tcp_states.h`) of this namespace's connections to `port`. */
const connectionsTo = (port: number): string[] =>
  readFileSync('/proc/net/tcp', 'utf8')
    .split('\n')
    .slice(1)
    .map(line => line.trim().split(' ').filter(Boolean))
    .filter(([, , remote]) =>
      remote?.endsWith(`:${port.toString(16).toUpperCase().padStart(4, '0')}`),
    )
    .map(([, , , state = '']) => state)
const [ESTABLISHED, SYN_SENT] = ['01', '02']
const until = async (done: () => boolean): Promise<void> => {
  while (!done()) await sleep(5)
}

let proxyPort = 0
/** The network changes, and the browser has seen that: it ended a connection that was idle. */
async function changeWhileUnderWay(): Promise<void> {
  changed = true
  const open = (): number => connectionsTo(proxyPort).filter(state => state === ESTABLISHED).length
  const before = open()
  changeNetwork()
  await until(() => open() < before)
}

/** The production browser, whose first sending of `dropped` meets a change of the network. */
async function launchOnChangingNetwork(
  { dropped, at }: Scene,
  ...pinned: Parameters<typeof launchDefaultChromium>
): Promise<AuthBrowserDriver> {
  const browser = await launchDefaultChromium(...pinned)
  const driver = browser as unknown as {
    newContext(options: { proxy: { server: string } }): Promise<unknown>
    newBrowserCDPSession(): Promise<{
      send(method: string, params?: { requestId?: string }): Promise<unknown>
      on(event: string, listener: (hop: PausedHop) => void): unknown
    }>
  }
  interface PausedHop {
    readonly requestId: string
    readonly request: { readonly method: string; readonly url: string }
  }
  const [newContext, newSession] = [
    driver.newContext.bind(browser),
    driver.newBrowserCDPSession.bind(browser),
  ]
  driver.newContext = async options => {
    proxyPort = Number(new URL(options.proxy.server).port)
    return await newContext(options)
  }
  driver.newBrowserCDPSession = async () => {
    const session = await newSession()
    const chosen = new Set<string>()
    session.on('Fetch.requestPaused', ({ requestId, request }) => {
      if (`${request.method} ${new URL(request.url).pathname}` === dropped) chosen.add(requestId)
    })
    const send = session.send.bind(session)
    session.send = async (method, params) => {
      const isChosen = chosen.has(params?.requestId ?? '')
      if (
        isChosen &&
        !changed &&
        at === 'answer_before_the_page' &&
        method === 'Fetch.continueResponse'
      )
        await changeWhileUnderWay()
      const meets = at === undefined && method === 'Fetch.continueRequest' && isChosen
      if (!meets || changed) return await send(method, params)
      changed = true
      changeNetwork()
      await until(() => !connectionsTo(proxyPort).includes(ESTABLISHED))
      execFileSync('tc', ['qdisc', 'add', 'dev', 'lo', 'root', 'netem', 'loss', '100%'])
      const sent = await send(method, params)
      await until(() => connectionsTo(proxyPort).includes(SYN_SENT))
      changeNetwork()
      await until(() => !connectionsTo(proxyPort).includes(SYN_SENT))
      execFileSync('tc', ['qdisc', 'del', 'dev', 'lo', 'root'])
      return sent
    }
    return session
  }
  return browser
}
let changed = false

const [, , name = ''] = process.argv
if (name in SCENES)
  test(name, async t => {
    ip('link', 'set', 'lo', 'up')
    const scene: Scene = SCENES[name as keyof typeof SCENES]
    const { routes, dropped, at, timeoutMs } = scene
    const asked: string[] = []
    let passwords = 0
    const counted = Object.entries(routes).map(([route, answer]): [string, FlowRoute] => [
      route,
      async (req, body) => {
        asked.push(route)
        if (body.includes(ACCOUNT.password)) passwords++
        if (at === 'in_the_app' && route === dropped && !changed) await changeWhileUnderWay()
        return typeof answer === 'function' ? await answer(req, body) : answer
      },
    ])
    const app = await signInFlowApp(t, Object.fromEntries(counted))
    const ended = await signInAt(app.origin, {
      timeoutMs,
      launchBrowser: async (...pinned) => await launchOnChangingNetwork(scene, ...pinned),
    })
    const seen: SeenSignIn = {
      ...{ changed, asked, passwords, writes: app.writes },
      ended:
        ended instanceof PersonaAuthError
          ? {
              kind: 'failed',
              code: ended.code,
              message: ended.message,
              cause: ended.observation?.cause.kind ?? null,
            }
          : ended instanceof Error
            ? { kind: 'failed', code: ended.name, message: ended.message, cause: null }
            : { kind: 'signed_in' },
    }
    process.stdout.write(`\n${SEEN}${JSON.stringify(seen)}\n`)
  })
