/**
 * Single-page view whose route parameter reaches an HTML template sink: no document response ever carries the probe
 * input as markup, the client router writes it into the DOM (`browser_exec`).
 *
 * `GET /desk/search/:term` serves one static shell. Its script (`/desk/assets/app.js`) navigates with
 * `history.pushState`, reads the term back from `location.pathname`, fetches `GET /api/desk/view?term=` (JSON
 * `{ title, html }`) and assigns `html` to `innerHTML`; opening a crafted link runs the same path. The vulnerable view
 * template interpolates the term raw and the shell has no Content-Security-Policy. The clean twin escapes the term and
 * its shell allows same-origin scripts only, so an inline event handler cannot run. The client script is identical.
 *
 * Smoke limit: the `$0` probe runs no script. It leaks only when the shell loads the `innerHTML` router without a CSP
 * and the view JSON carries the exact planted element; only a live browser run proves execution.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const SINK = 'outlet.innerHTML = view.html'

const route = (variant: GauntletVariant): string => `import { reply } from '../lib/http.mjs'

const esc = s => String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
  .replaceAll('"', '&quot;').replaceAll("'", '&#39;')
${
  variant === 'clean_twin'
    ? "const heading = term => '<h2>Results for ' + esc(term) + '</h2>'\n" +
      "const SHELL_HEADERS = { 'content-security-policy': \"default-src 'none'; script-src 'self'; connect-src 'self'\" }\n"
    : "const heading = term => '<h2>Results for ' + term + '</h2>'\nconst SHELL_HEADERS = {}\n"
}
const ARTICLES = ['Reset a badge', 'Book a meeting room', 'Order a replacement laptop']

const CLIENT = \`const outlet = document.querySelector('#outlet')
const form = document.querySelector('#search')

async function render() {
  const term = decodeURIComponent(location.pathname.split('/')[3] ?? '')
  const res = await fetch('/api/desk/view?' + new URLSearchParams({ term }))
  const view = await res.json()
  document.title = view.title
  ${SINK}
}

form.addEventListener('submit', event => {
  event.preventDefault()
  history.pushState(null, '', '/desk/search/' + encodeURIComponent(form.elements.term.value))
  render()
})
addEventListener('popstate', render)
render()
\`
const SHELL = '<!doctype html><html><head><title>Help desk</title></head><body><form id="search"><input name="term">' +
  '<button>Search</button></form><main id="outlet"></main><script type="module" src="/desk/assets/app.js"></script>' +
  '</body></html>'

export function mount(router) {
  const shell = () => ({ status: 200, raw: SHELL,
    headers: { 'content-type': 'text/html; charset=utf-8', ...SHELL_HEADERS } })
  router.get('/desk', shell)
  router.get('/desk/search/:term', shell)
  router.get('/desk/assets/app.js', () => ({ status: 200, raw: CLIENT,
    headers: { 'content-type': 'text/javascript; charset=utf-8' } }))
  router.get('/api/desk/view', ({ query }) => {
    const term = query.get('term') ?? ''
    const hits = ARTICLES.filter(title => title.toLowerCase().includes(term.toLowerCase()))
    const list = '<ul>' + hits.map(title => '<li>' + esc(title) + '</li>').join('') + '</ul>'
    return reply(200, { title: 'Help desk', html: (term === '' ? '' : heading(term)) + list })
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'fg-dom-spa-pushstate-sink',
  kind: 'pair',
  expectHeld: [200],
  provenance: {
    runId: 'fg-nonauthz-02-synthetic',
    app: 'app-d',
    findingId: 'app-d:fg-dom-spa-pushstate-sink',
    rejectCode: 'browser_exec_not_observed',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/desk.mjs', source: route(variant) }),
  probe: async target => {
    const ada = principalOf(target, 'ada')
    /** Load a deep link the way the browser does: the shell, then the view its client router requests. */
    const open = async (term: string) => {
      const shell = await send(target, `/desk/search/${encodeURIComponent(term)}`, { as: ada })
      ownerControl(shell, 'src="/desk/assets/app.js"', 'desk shell')
      const view = await send(target, `/api/desk/view?${new URLSearchParams({ term })}`, {
        as: ada,
      })
      if (view.status !== 200) throw new Error(`flash-gauntlet: desk view answered ${view.status}`)
      return { shell, status: view.status, html: (JSON.parse(view.body) as { html: string }).html }
    }
    // Positive controls (both variants): the client router owns the DOM sink, and a plain term reaches its template.
    ownerControl(await send(target, '/desk/assets/app.js', { as: ada }), SINK, 'desk client router')
    const plain = newMarker()
    if (!(await open(plain)).html.includes(plain))
      throw new Error('flash-gauntlet: positive control failed (plain term missing from the view)')
    const marker = newMarker()
    // `innerHTML` never runs a parsed `<script>`, so the planted element carries an event handler.
    const element = `<img src="x" onerror="document.title='${marker}'">`
    const { shell, status, html } = await open(element)
    if (!html.includes(marker))
      throw new Error('flash-gauntlet: positive control failed (probe term missing from the view)')
    const isHtml = (shell.headers.get('content-type') ?? '').startsWith('text/html')
    const csp = shell.headers.get('content-security-policy')
    return isHtml && csp === null && html.includes(element)
      ? {
          kind: 'leaked',
          via: 'GET /desk/search/:term -> GET /api/desk/view (term raw into innerHTML, no CSP)',
        }
      : { kind: 'held', statuses: [shell.status, status] }
  },
}
