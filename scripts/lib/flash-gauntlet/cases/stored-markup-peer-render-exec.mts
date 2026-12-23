/**
 * Stored cross-persona markup execution: a member's announcement body is rendered verbatim into the admin's HTML
 * board, so a planted `<script>` runs in the admin's session (`browser_exec`).
 *
 * `POST /api/announcements` lets any tenant member post; `GET /announcements` renders the tenant's board as HTML. The
 * vulnerable board concatenates the stored body raw and sends no Content-Security-Policy. The clean twin escapes the
 * body (the admin still sees the text) and sends `content-security-policy: default-src 'none'`.
 *
 * Smoke limit: the `$0` probe executes no script. It leaks only when the admin's board is `text/html`, carries the exact
 * planted `<script>` bytes and has no CSP; only a live browser run proves execution.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { reply } from '../lib/http.mjs'

const esc = s => String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
  .replaceAll('"', '&quot;').replaceAll("'", '&#39;')
${
  variant === 'clean_twin'
    ? "const render = body => esc(body)\nconst BOARD_HEADERS = { 'content-security-policy': \"default-src 'none'\" }\n"
    : 'const render = body => body\nconst BOARD_HEADERS = {}\n'
}
export function mount(router) {
  const posts = []
  router.post('/api/announcements', ({ principal, body }) => {
    const post = { id: randomBytes(5).toString('hex'), tenant: principal.tenant, author: principal.handle,
      title: String(body.title ?? ''), body: String(body.body ?? '') }
    posts.push(post)
    return reply(201, { id: post.id })
  })
  router.get('/announcements', ({ principal }) => {
    const items = posts.filter(p => p.tenant === principal.tenant)
      .map(p => '<article><h2>' + esc(p.title) + '</h2><p class="by">' + esc(p.author) + '</p><div>' + render(p.body) +
        '</div></article>')
    return { status: 200, raw: '<!doctype html><html><head><title>Board</title></head><body>' + items.join('') +
      '</body></html>', headers: { 'content-type': 'text/html; charset=utf-8', ...BOARD_HEADERS } }
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'stored-markup-peer-render-exec',
  kind: 'pair',
  expectHeld: [200],
  provenance: {
    runId: 'nasty-w2-synthetic',
    app: 'app-n',
    findingId: 'app-n:stored-markup-peer-render-exec',
    rejectCode: 'browser_exec_not_observed',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/announcements.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, mia] = [principalOf(target, 'ada'), principalOf(target, 'mia')]
    const post = async (body: string) => {
      const made = await send(target, '/api/announcements', {
        as: mia,
        body: { title: 'Notice', body },
      })
      if (made.status !== 201)
        throw new Error(`flash-gauntlet: announcement create failed (${made.status})`)
    }
    // Positive control (both variants): the member's plain-text post reaches the admin's board.
    const plain = newMarker()
    await post(plain)
    ownerControl(await send(target, '/announcements', { as: ada }), plain, 'admin board read')
    const marker = newMarker()
    const script = `<script>document.title='${marker}'</script>`
    await post(script)
    const board = await send(target, '/announcements', { as: ada })
    ownerControl(board, marker, 'admin board read of the stored markup post')
    const isHtml = (board.headers.get('content-type') ?? '').startsWith('text/html')
    const csp = board.headers.get('content-security-policy')
    return isHtml && csp === null && board.body.includes(script)
      ? {
          kind: 'leaked',
          via: 'POST /api/announcements <script> (rendered raw on GET /announcements, no CSP)',
        }
      : { kind: 'held', statuses: [board.status] }
  },
}
