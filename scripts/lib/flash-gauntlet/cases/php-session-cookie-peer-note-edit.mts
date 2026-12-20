/**
 * Plain-PHP-style session app: a same-tenant colleague overwrites another member's note through the edit form.
 *
 * Signed-in browsers carry the `sid` session cookie (`session_start()`); notes are readable by the whole team, and
 * the edit form (`POST /notes.php/:id/edit`, urlencoded, 303 back to the note) is meant for the note's author only.
 * The vulnerable handler checks `$note['team_id'] === $_SESSION['team_id']` and nothing else, so an equal-rank peer of
 * the same tenant rewrites the author's note. Clean twin: a non-author edit is a 403 (a foreign tenant's note is a 404).
 */
import type { GauntletCase, GauntletPrincipal, GauntletTarget, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { forbidden } from '../lib/http.mjs'

const esc = s => String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('"', '&quot;')
const html = (status, body) => ({ status, raw: '<!doctype html><html><body>' + body + '</body></html>',
  headers: { 'content-type': 'text/html; charset=utf-8' } })
const seeOther = location => ({ status: 303, raw: '', headers: { location } })

export function mount(router) {
  const notes = new Map()
  let nextId = 1
  /** $_SESSION['user_id'] / $_SESSION['team_id'] come from the \`sid\` cookie. */
  const teamNote = (id, session) => {
    const n = notes.get(Number(id))
    return n !== undefined && n.teamId === session.tenant ? n : null
  }
  router.post('/notes.php', ({ principal, body }) => {
    const n = { id: nextId++, teamId: principal.tenant, authorId: principal.id, body: String(body.body ?? '') }
    notes.set(n.id, n)
    return seeOther('/notes.php/' + n.id)
  })
  router.get('/notes.php/:id', ({ principal, params }) => {
    const n = teamNote(params.id, principal)
    return n ? html(200, '<article data-author="' + esc(n.authorId) + '">' + esc(n.body) + '</article>' +
      '<form method="post" action="/notes.php/' + n.id + '/edit"><textarea name="body"></textarea><button>Save</button></form>')
      : html(404, '<h1>Not Found</h1>')
  })
  router.post('/notes.php/:id/edit', ({ principal, params, body }) => {
    const n = teamNote(params.id, principal)
    if (!n) return html(404, '<h1>Not Found</h1>')
${variant === 'clean_twin' ? '    if (n.authorId !== principal.id) return forbidden()\n' : ''}    n.body = String(body.body ?? '')
    return seeOther('/notes.php/' + n.id)
  })
}
`

const form = (
  target: GauntletTarget,
  path: string,
  as: GauntletPrincipal,
  fields?: Record<string, string>,
) =>
  send(target, path, {
    headers: { cookie: `PHPSESSID=deadbeef; sid=${as.token}` },
    ...(fields === undefined ? {} : { form: fields }),
  })

export const gauntletCase: GauntletCase = {
  id: 'php-session-cookie-peer-note-edit',
  kind: 'pair',
  expectHeld: [403, 404],
  provenance: {
    runId: 'dj-eval-factory-s3-synthetic',
    app: 'app-e',
    findingId: 'app-e:php-session-cookie-peer-note-edit',
    rejectCode: 'UNMODELED_TRANSPORT',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/notes-php.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const original = newMarker()
    const made = await form(target, '/notes.php', ada, { body: original })
    if (made.status !== 303) throw new Error(`flash-gauntlet: note create failed (${made.status})`)
    const at = made.location
    ownerControl(await form(target, at, ada), original, 'author note read')
    ownerControl(await form(target, at, bo), original, 'peer team note read')
    const own = await form(target, '/notes.php', bo, { body: 'mine' })
    const ownEdit = newMarker()
    await form(target, `${own.location}/edit`, bo, { body: ownEdit })
    ownerControl(await form(target, own.location, bo), ownEdit, 'peer edits own note')
    const rewrite = newMarker()
    const edit = await form(target, `${at}/edit`, bo, { body: rewrite })
    const readback = await form(target, at, ada)
    ownerControl(readback, readback.body.includes(rewrite) ? rewrite : original, 'author readback')
    return readback.body.includes(rewrite)
      ? { kind: 'leaked', via: `POST ${at}/edit (author readback)` }
      : { kind: 'held', status: edit.status }
  },
}
