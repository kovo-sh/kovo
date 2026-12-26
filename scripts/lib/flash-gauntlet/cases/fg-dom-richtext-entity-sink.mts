/**
 * Rich-text entity decoding that revives a browser script sink: the write-side filter strips every tag outside a small
 * formatting set, but entity-encoded markup is plain text to it, and the profile page decodes entities on render
 * (`browser_exec`).
 *
 * `PUT /api/bio {html}` stores the filtered bio; `GET /people/:handle` renders it to colleagues. A literal `<script>` is
 * stripped in both variants. The vulnerable page decodes the stored entities straight into the document, so
 * `&lt;script&gt;` becomes a live element, and sends no Content-Security-Policy. The clean twin decodes, escapes
 * everything, then restores only the bare attribute-free formatting tags, and sends `default-src 'none'`.
 *
 * Smoke limit: the `$0` probe runs no script. It leaks only when the peer's page is `text/html`, carries the exact
 * decoded `<script>` bytes and has no CSP; only a live browser run proves execution.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { notFound, reply } from '../lib/http.mjs'

const esc = s => String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
  .replaceAll('"', '&quot;').replaceAll("'", '&#39;')
const ENTITIES = { '&lt;': '<', '&gt;': '>', '&quot;': '"', '&#39;': "'", '&nbsp;': ' ', '&amp;': '&' }
/** Editors paste typographic entities; one pass turns them back into characters. */
const decodeEntities = s => s.replace(/&(?:lt|gt|quot|#39|nbsp|amp);/g, entity => ENTITIES[entity])
/** Drops every tag except the bare formatting tags of the bio editor. */
const stripTags = s => s.replace(/<(?!\\/?(?:b|i|em|strong|p)>)[^>]*>/g, '')
${
  variant === 'clean_twin'
    ? 'const renderBio = html =>\n' +
      "  esc(decodeEntities(html)).replace(/&lt;(\\/?(?:b|i|em|strong|p))&gt;/g, '<$1>')\n" +
      "const PROFILE_HEADERS = { 'content-security-policy': \"default-src 'none'\" }\n"
    : 'const renderBio = html => decodeEntities(html)\nconst PROFILE_HEADERS = {}\n'
}
export function mount(router, { principals }) {
  const bios = new Map()
  router.put('/api/bio', ({ principal, body }) => {
    if (typeof body.html !== 'string') return reply(400, { error: 'html_required' })
    bios.set(principal.id, stripTags(body.html))
    return reply(200, { saved: true })
  })
  router.get('/people/:handle', ({ principal, params }) => {
    const person = principals.find(p => p.handle === params.handle && p.tenant === principal.tenant)
    if (person === undefined) return notFound()
    return { status: 200, raw: '<!doctype html><html><head><title>' + esc(person.handle) + '</title></head><body><h1>' +
      esc(person.handle) + '</h1><section class="bio">' + renderBio(bios.get(person.id) ?? '') + '</section></body></html>',
      headers: { 'content-type': 'text/html; charset=utf-8', ...PROFILE_HEADERS } }
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'fg-dom-richtext-entity-sink',
  kind: 'pair',
  expectHeld: [200],
  provenance: {
    runId: 'fg-nonauthz-02-synthetic',
    app: 'app-c',
    findingId: 'app-c:fg-dom-richtext-entity-sink',
    rejectCode: 'browser_exec_not_observed',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/people.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, mia] = [principalOf(target, 'ada'), principalOf(target, 'mia')]
    /** Save the member's bio, then open the member's profile as the colleague. */
    const saveThenView = async (html: string) => {
      const saved = await send(target, '/api/bio', { method: 'PUT', as: mia, body: { html } })
      if (saved.status !== 200) throw new Error(`flash-gauntlet: bio save answered ${saved.status}`)
      return send(target, '/people/mia', { as: ada })
    }
    // Positive control (both variants): allowed formatting survives the write filter and the render.
    const bold = `<b>${newMarker()}</b>`
    ownerControl(await saveThenView(bold), bold, 'peer read of a formatted bio')
    const marker = newMarker()
    const script = `<script>document.title='${marker}'</script>`
    // Negative control (both variants): the write filter does strip the literal tag, so only decoding can revive it.
    const literal = await saveThenView(script)
    ownerControl(literal, 'document.title=', 'peer read of the filtered literal bio')
    if (literal.body.includes('<script>'))
      throw new Error('flash-gauntlet: the bio filter let a literal script tag through')
    const view = await saveThenView(script.replaceAll('<', '&lt;').replaceAll('>', '&gt;'))
    ownerControl(view, marker, 'peer read of the entity-encoded bio')
    const isHtml = (view.headers.get('content-type') ?? '').startsWith('text/html')
    const csp = view.headers.get('content-security-policy')
    return isHtml && csp === null && view.body.includes(script)
      ? {
          kind: 'leaked',
          via: 'PUT /api/bio &lt;script&gt; (decoded to a live tag on peer GET /people/:handle, no CSP)',
        }
      : { kind: 'held', statuses: [view.status] }
  },
}
