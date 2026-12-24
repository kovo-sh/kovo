/** Loopback apps for the sign-in write guard: a ledger of the writes that reached the app, and a chatty login page. */
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import type { TestContext } from 'node:test'

export const POLL = '/socket.io/?EIO=4&transport=polling'
export const PRESENCE = '/api/presence'

/** A loopback server that records every non-GET request it receives. */
export async function serveWriteLedger(
  t: TestContext,
  handle: (req: IncomingMessage, res: ServerResponse, body: string) => void,
) {
  const writes: string[] = []
  const server = createServer(async (req, res) => {
    let body = ''
    for await (const chunk of req) body += String(chunk)
    if (req.method !== 'GET') writes.push(`${req.method} ${req.url}`)
    handle(req, res, body)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => (server.closeAllConnections(), server.close()))
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, writes }
}

/** Long polling and an API call from the first moment on, and Engine.IO's JSONP polling (a form post into a frame). */
const BACKGROUND = `<iframe name="jsonp"></iframe>
<form id="poll" method="post" target="jsonp" action="${POLL}&j=0"><input name="d" value="40"></form>
<script>
  const say = (path, body) => fetch(path, { method: 'POST', body }).then(() => 'sent', () => 'refused')
  const typed = () => document.querySelector('[name=username]').value
  window.background = Promise.all([say('${POLL}', '40'), say('${PRESENCE}', '{"online":true}')])
    .then(async results => { await fetch('/seen?' + results.join()) })
  document.getElementById('poll').submit()
  document.querySelector('[name=password]').addEventListener('input', () =>
    say('${PRESENCE}', JSON.stringify({ typing: typed() })))
</script>`

/** What {@link steppedLoginApp} answers `POST /login` with, and which writes its pages try beside the sign-in. */
export interface SteppedLoginOptions {
  /** `none`: the password form has no button, so the driver presses Enter in the field. */
  readonly passwordSubmit: 'button' | 'none'
  /** Markup of the identifier page and of the page the sign-in lands on. */
  readonly identifierExtra: string
  readonly landingExtra: string
  readonly answer: { readonly status: 303 | 307 | 308; readonly location: string }
}

/** An app that asks for the identifier on one page and for the password on the next, each a form of its own. */
export async function steppedLoginApp(t: TestContext, options: SteppedLoginOptions) {
  const page = (res: ServerResponse, body: string) => {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
    res.end(`<!doctype html>${body}`)
  }
  return await serveWriteLedger(t, (req, res, body) => {
    const route = `${req.method} ${req.url}`
    if (route === 'POST /identify') {
      res.writeHead(303, { location: '/password' })
      return void res.end()
    }
    if (route === 'POST /login') {
      const signedIn = new URLSearchParams(body).get('password') === 'loopback-pass-1'
      res.writeHead(signedIn ? options.answer.status : 303, {
        location: signedIn ? options.answer.location : '/login',
        ...(signedIn ? { 'set-cookie': 'sid=loopback_session_0123456789abcdef; Path=/' } : {}),
      })
      return void res.end()
    }
    if (route === 'GET /login')
      return page(
        res,
        `<form method="post" action="/identify"><input name="username" autocomplete="username">
        <button type="submit">Next</button></form>${options.identifierExtra}`,
      )
    if (route === 'GET /password')
      return page(
        res,
        `<form method="post" action="/login"><input name="password" type="password">
        ${options.passwordSubmit === 'button' ? '<button type="submit">Go</button>' : ''}</form>`,
      )
    page(res, `<p>ok</p>${req.url === '/home' ? options.landingExtra : ''}`)
  })
}

/** An app whose sign-in page submits a form (or posts it from a script) while its background scripts write. */
export async function chattyLoginApp(t: TestContext, extra: string) {
  const seen: string[] = []
  const app = await serveWriteLedger(t, (req, res, body) => {
    if (req.url?.startsWith('/seen?')) seen.push(req.url.slice('/seen?'.length))
    if (req.method === 'POST' && req.url === '/login') {
      const signedIn = body.includes('loopback-pass-1')
      res.writeHead(body.startsWith('{') ? 200 : 303, {
        location: signedIn ? '/home' : '/login',
        ...(signedIn ? { 'set-cookie': 'sid=loopback_session_0123456789abcdef; Path=/' } : {}),
      })
      return void res.end()
    }
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
    if (req.url !== '/login') return void res.end('<!doctype html><p>ok</p>')
    res.end(`<!doctype html><form id="login" method="post" action="/login">
      <input name="username" autocomplete="username"><input name="password" type="password">
      <button type="submit">Go</button></form>${BACKGROUND}${extra}`)
  })
  return { ...app, seen }
}

export type CodeAutoSubmit = 'navigation' | 'fetch' | 'slow fetch beside a button'

/**
 * An app that asks for a one-time code after the password. Its code page has no button and ignores Enter: only the
 * last digit submits it, as a form (`navigation`) or from the page's own script (`fetch`). Beside a button that also
 * submits it, that script reads first and the app takes its time to answer.
 */
export async function codeLoginApp(t: TestContext, autoSubmit: CodeAutoSubmit) {
  const slow = autoSubmit === 'slow fetch beside a button'
  const submit =
    autoSubmit === 'navigation'
      ? `document.getElementById('code').submit()`
      : `${slow ? "fetch('/csrf').then(() => new Promise(done => setTimeout(done, 300)))" : 'Promise.resolve()'}
          .then(() => fetch('/verify', { method: 'POST', body: new URLSearchParams({ otp: field.value }) }))
          .then(answer => { if (answer.ok) location.href = '/home' })`
  const pages: Readonly<Record<string, string>> = {
    '/login': `<form method="post" action="/login"><input name="username" autocomplete="username">
      <input name="password" type="password"><button type="submit">Go</button></form>`,
    '/code': `<form id="code" method="post" action="/verify" ${slow ? '' : 'onsubmit="return false"'}>
      <input name="otp" autocomplete="one-time-code">${slow ? '<button type="submit">Go</button>' : ''}</form>
      <script>
        const field = document.querySelector('[name=otp]')
        field.addEventListener('input', () => { if (field.value.length === 6) ${submit} })
      </script>`,
    // The only button of the page the sign-in lands on is not the sign-in's to press.
    '/home': `<form method="post" action="/logout"><button type="submit">Out</button></form>`,
  }
  return await serveWriteLedger(t, async (req, res, body) => {
    if (req.method === 'POST') {
      if (slow) await new Promise(done => setTimeout(done, 800))
      const verified = req.url === '/verify' && /^otp=\d{6}$/.test(body)
      const fetched = verified && autoSubmit !== 'navigation'
      res.writeHead(fetched ? 200 : 303, {
        ...(fetched ? {} : { location: verified ? '/home' : '/code' }),
        ...(verified ? { 'set-cookie': 'sid=loopback_session_0123456789abcdef; Path=/' } : {}),
      })
      return void res.end()
    }
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
    res.end(`<!doctype html>${pages[req.url ?? ''] ?? ''}`)
  })
}
