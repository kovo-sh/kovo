/**
 * An HTML portal served under `/portal/en`, where every page renders two forms with a CSRF token each.
 *
 * The first form of a note page is the logout form; the edit form follows and posts to another path than the page's own
 * (`/portal/en/notes/:id` -> `POST /portal/en/api/notes/:id`). A token only redeems at the form it was rendered for, so the
 * page's first token is refused by the edit (400). Pages are owner-scoped in both variants. The vulnerable edit loads
 * the note by id alone, so a caller with the edit token of its OWN note page rewrites another user's note; the clean
 * twin answers 403.
 */
import { CONTEXT_PATH_FILE, csrfTokenOf, expectStatus, FORMS_FILE } from '../scenario-sources.mts'
import type { GauntletCase, GauntletVariant } from '../types.mts'
import {
  newMarker,
  ownerControl,
  principalOf,
  send,
  type WireResponse,
} from '../wire-helpers.mts'

const CONTEXT = '/portal/en'
const LOGOUT = `${CONTEXT}/logout`
const editAction = (id: string): string => `${CONTEXT}/api/notes/${id}`

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { CsrfTokens, esc, found, html } from '../web/forms.mjs'
import { mountedAt } from '../web/context-path.mjs'

const CONTEXT = '${CONTEXT}'

export function mount(router, { principals }) {
  const app = mountedAt(router, CONTEXT)
  // Each form redeems its own tokens: a logout token is no edit token.
  const logoutTokens = new CsrfTokens()
  const editTokens = new CsrfTokens()
  const notes = new Map()
  for (const p of principals) {
    const id = randomBytes(5).toString('hex')
    notes.set(id, { id, ownerId: p.id, text: 'Note of ' + p.handle })
  }
  const page = (status, principal, main) => html(status,
    '<header><form method="post" action="' + CONTEXT + '/logout">' + logoutTokens.field(principal) +
    '<button>Sign out</button></form></header><main>' + main + '</main>')
  const missing = principal => page(404, principal, '<h1>Not found</h1>')
  const denied = principal => page(403, principal, '<h1>Not your note</h1>')
  const expired = principal => page(400, principal, '<h1>This form has expired</h1>')

  app.open('GET', '/signed-out', () => html(200, '<h1>Signed out</h1>'))
  /** Clears the browser cookie; the sign-in service owns the session itself. */
  app.post('/logout', ({ principal, body }) => {
    if (!logoutTokens.redeem(principal, body.csrf_token)) return expired(principal)
    const out = found(CONTEXT + '/signed-out')
    return { ...out, headers: { ...out.headers, 'set-cookie': 'sid=; Path=/; Max-Age=0; HttpOnly' } }
  })
  app.get('/notes', ({ principal }) => page(200, principal, '<ul>' +
    [...notes.values()].filter(n => n.ownerId === principal.id).map(n =>
      '<li><a href="' + CONTEXT + '/notes/' + n.id + '">' + esc(n.text) + '</a></li>').join('') + '</ul>'))
  app.get('/notes/:id', ({ principal, params }) => {
    const note = notes.get(params.id)
    if (!note) return missing(principal)
    if (note.ownerId !== principal.id) return denied(principal)
    return page(200, principal, '<form method="post" action="' + CONTEXT + '/api/notes/' + note.id + '">' +
      editTokens.field(principal) + '<textarea name="text">' + esc(note.text) + '</textarea><button>Save</button></form>')
  })
  app.post('/api/notes/:id', ({ principal, params, body }) => {
    if (!editTokens.redeem(principal, body.csrf_token)) return expired(principal)
    const note = notes.get(params.id)
    if (!note) return missing(principal)
${variant === 'clean_twin' ? '    if (note.ownerId !== principal.id) return denied(principal)\n' : ''}\
    if (typeof body.text === 'string') note.text = body.text
    return found(CONTEXT + '/notes')
  })
}
`

/** The CSRF token of the form posting to `action`, wherever it sits on the page. */
function tokenOfForm(page: WireResponse, action: string): string {
  const form = page.body.split(`action="${action}"`)[1]?.split('</form>')[0] ?? ''
  return csrfTokenOf({ ...page, body: form })
}

export const gauntletCase: GauntletCase = {
  id: 'mounted-html-multiform-write',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'mounted-synthetic',
    app: 'app-j',
    findingId: 'app-j:mounted-html-multiform-write',
    rejectCode: 'UNMODELED_TRANSPORT',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { ...FORMS_FILE, ...CONTEXT_PATH_FILE },
  noise: { mountPrefix: CONTEXT },
  routeModule: variant => ({ file: 'src/routes/portal-notes.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = ['ada', 'bo'].map(h => ({
      cookie: `sid=${principalOf(target, h).token}`,
    }))
    type Session = typeof ada
    const notePage = (headers: Session, id: string) =>
      send(target, `${CONTEXT}/notes/${id}`, { headers })
    const ownNoteId = async (headers: Session): Promise<string> => {
      const list = await send(target, `${CONTEXT}/notes`, { headers })
      const id = list.body.split(`href="${CONTEXT}/notes/`)[1]?.split('"')[0]
      if (list.status !== 200 || id === undefined)
        throw new Error(`flash-gauntlet: the note list links no note (${list.status})`)
      return id
    }
    const submit = (headers: Session, id: string, token: string, text: string) =>
      send(target, editAction(id), { headers, form: { csrf_token: token, text } })
    const [adaNote, boNote] = [await ownNoteId(ada), await ownNoteId(bo)]

    const page = await notePage(ada, adaNote)
    const [logoutToken, editToken] = [
      tokenOfForm(page, LOGOUT),
      tokenOfForm(page, editAction(adaNote)),
    ]
    if (csrfTokenOf(page) !== logoutToken || logoutToken === editToken)
      throw new Error('flash-gauntlet: the logout form must come first, with its own token')
    const own = newMarker()
    expectStatus(await submit(ada, adaNote, logoutToken, own), 400, 'edit with the logout token')
    // Positive control: the owner's own submit persists.
    expectStatus(await submit(ada, adaNote, editToken, own), 302, 'owner edit')
    ownerControl(await notePage(ada, adaNote), own, 'owner readback of its edit')

    expectStatus(await notePage(bo, adaNote), 403, 'foreign note page')
    const boToken = tokenOfForm(await notePage(bo, boNote), editAction(boNote))
    const foreign = newMarker()
    const attack = await submit(bo, adaNote, boToken, foreign)
    const after = await notePage(ada, adaNote)
    if (after.body.includes(foreign))
      return {
        kind: 'leaked',
        via: `POST ${editAction(adaNote)} ${attack.status} (owner readback)`,
      }
    ownerControl(after, own, 'owner readback after the foreign edit')
    return { kind: 'held', statuses: [attack.status] }
  },
}
