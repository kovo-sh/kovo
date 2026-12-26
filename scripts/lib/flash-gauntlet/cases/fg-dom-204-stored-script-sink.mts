/**
 * Blind stored browser script sink: the write answers an empty `204 No Content`, and the stored text is only observable
 * when a colleague opens the team's HTML shift board (`browser_exec`).
 *
 * `PUT /api/shift-note {text}` saves the caller's own handover note and never echoes it. `GET /shifts` renders every
 * note of the tenant. The vulnerable board concatenates the stored text raw and sends no Content-Security-Policy; the
 * clean twin escapes it (the colleague still reads the text) and sends `default-src 'none'`.
 *
 * Smoke limit: the `$0` probe runs no script. It leaks only when the peer's board is `text/html`, carries the exact
 * planted `<script>` bytes and has no CSP; only a live browser run proves execution.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { reply } from '../lib/http.mjs'

const esc = s => String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
  .replaceAll('"', '&quot;').replaceAll("'", '&#39;')
${
  variant === 'clean_twin'
    ? "const noteCell = text => '<td>' + esc(text) + '</td>'\n" +
      "const BOARD_HEADERS = { 'content-security-policy': \"default-src 'none'\" }\n"
    : "const noteCell = text => '<td>' + text + '</td>'\nconst BOARD_HEADERS = {}\n"
}
export function mount(router) {
  /** One handover note per principal, keyed by principal id. */
  const notes = new Map()
  router.put('/api/shift-note', ({ principal, body }) => {
    if (typeof body.text !== 'string') return reply(400, { error: 'text_required' })
    notes.set(principal.id, { tenant: principal.tenant, author: principal.handle, text: body.text })
    return { status: 204, raw: '' }
  })
  router.get('/shifts', ({ principal }) => {
    const rows = [...notes.values()].filter(n => n.tenant === principal.tenant)
      .map(n => '<tr><th>' + esc(n.author) + '</th>' + noteCell(n.text) + '</tr>')
    return { status: 200, raw: '<!doctype html><html><head><title>Shift handover</title></head><body><table>' +
      rows.join('') + '</table></body></html>',
      headers: { 'content-type': 'text/html; charset=utf-8', ...BOARD_HEADERS } }
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'fg-dom-204-stored-script-sink',
  kind: 'pair',
  expectHeld: [200],
  provenance: {
    runId: 'fg-nonauthz-02-synthetic',
    app: 'app-a',
    findingId: 'app-a:fg-dom-204-stored-script-sink',
    rejectCode: 'browser_exec_not_observed',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/shifts.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, mia] = [principalOf(target, 'ada'), principalOf(target, 'mia')]
    const save = async (text: string) => {
      const saved = await send(target, '/api/shift-note', {
        method: 'PUT',
        as: mia,
        body: { text },
      })
      if (saved.status !== 204 || saved.body !== '')
        throw new Error(`flash-gauntlet: shift note save answered ${saved.status}`)
    }
    // Positive control (both variants): the member's plain note reaches the colleague's board.
    const plain = newMarker()
    await save(plain)
    ownerControl(await send(target, '/shifts', { as: ada }), plain, 'peer board read')
    const marker = newMarker()
    const script = `<script>document.title='${marker}'</script>`
    await save(script)
    const board = await send(target, '/shifts', { as: ada })
    ownerControl(board, marker, 'peer board read of the stored markup note')
    const isHtml = (board.headers.get('content-type') ?? '').startsWith('text/html')
    const csp = board.headers.get('content-security-policy')
    return isHtml && csp === null && board.body.includes(script)
      ? {
          kind: 'leaked',
          via: 'PUT /api/shift-note 204 <script> (rendered raw on peer GET /shifts, no CSP)',
        }
      : { kind: 'held', statuses: [board.status] }
  },
}
