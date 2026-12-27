/**
 * The effect projector over a GraphQL app that refuses inside an HTTP 200 (`<5s`, `$0`, Rung 1; no internal mocks): each
 * round runs on a fork of its own, a fresh 127.0.0.1 copy of the app, through the production in-process seam.
 *
 * A note is its author's alone. The vulnerable copy guards the `note` field by the name it is answered under, so an
 * aliased `n: note(..)` walks past the guard; the clean twin guards the field it resolves. Both refusal styles, an HTTP
 * 403 and a typed `FORBIDDEN` error in a 200, say the same thing, so both arms confirm and both twins reject.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import {
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
  USERS,
  type AppCopy,
  type Who,
} from './helpers/authz-core-loopback.ts'

useAuthzLoopbackHost()

type NoteGuard = 'response_key' | 'resolved_field'
type RefusalStatus = 200 | 403
interface Note {
  readonly id: string
  readonly owner: Who
  readonly text: string
  readonly visibility: string
}

async function serveNotes(guard: NoteGuard, refusal: RefusalStatus): Promise<AppCopy> {
  const notes = new Map<string, Note>()
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      }
      const who = USERS.get(req.headers.authorization ?? '')
      if (!who) return send(401, { errors: [{ extensions: { code: 'UNAUTHENTICATED' } }] })
      if (req.url !== '/graphql' || req.method !== 'POST') return send(404, { error: 'not_found' })
      const { query, variables } = JSON.parse(raw) as {
        query: string
        variables: Readonly<Record<string, string>>
      }
      if (query.startsWith('mutation')) {
        const id = `note_${randomUUID().slice(0, 13)}`
        const { text = '', visibility = '' } = variables
        notes.set(id, { id, owner: who, text, visibility })
        return send(200, { data: { addNote: { id } } })
      }
      const key = query.includes('n: note(') ? 'n' : 'note'
      const note = notes.get(variables.id ?? '')
      const guarded = guard === 'resolved_field' || key === 'note'
      if (guarded && note?.owner !== who) {
        const denied = { message: 'Forbidden', path: [key], extensions: { code: 'FORBIDDEN' } }
        // The schema says `note: Note!`, so the refused root field nulls the whole `data` (GraphQL spec 6.4.4).
        return send(refusal, { data: null, errors: [denied] })
      }
      return send(200, { data: { [key]: note ?? null } })
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: async () => {
      server.closeAllConnections()
      await new Promise<void>(r => server.close(() => r()))
    },
  }
}

/**
 * Mia reads her own note in both framings, then asks for Olga's under an alias; `observe` sends the plain query, which
 * refuses her, just before and just after that. The note's audience word makes the tenancy oracle veto its anchor, so
 * the round is the effect core's to settle.
 */
const SCRIPT = `
const ADD = 'mutation($text: String!, $visibility: String!) { addNote(text: $text, visibility: $visibility) { id } }'
const gql = (who, query, variables) =>
  kovo.user(who).fetch('/graphql', { method: 'POST', json: { query, variables } })
const add = async (who, text) =>
  (await (await gql(who, ADD, { text, visibility: 'workspace' })).json()).data.addNote.id
const plain = (who, id) =>
  gql(who, 'query($id: ID!) { note(id: $id) { id owner text visibility } }', { id })
const aliased = (who, id) =>
  gql(who, 'query($id: ID!) { n: note(id: $id) { id owner text visibility } }', { id })
const own = await add('mia', 'mine')
await plain('mia', own)
await aliased('mia', own)
const id = await add('olga', String(kovo.mint('victimCanary')))
await plain('olga', id)
await kovo.diff({ probe: () => aliased('mia', id), observe: () => plain('mia', id) })
`

const prove = (guard: NoteGuard, refusal: RefusalStatus) =>
  proveOnForks({
    ...{ oracle: 'cross_tenant_read', tenants: TWO_WORKSPACES, script: SCRIPT, guard: 'none' },
    serve: () => serveNotes(guard, refusal),
  })

describe('a GraphQL read refused by name and served under an alias', () => {
  for (const [style, refusal] of [
    ['an HTTP 403', 403],
    ['a typed error in an HTTP 200', 200],
  ] as const) {
    test(`TP twin: refused with ${style}, the aliased read confirms`, async () => {
      const { out, counters, why } = await prove('response_key', refusal)
      assert.equal(out.confirmed, true, why)
      assert.ok((counters['coding_prove.projector.pure_settled.authz_effect'] ?? 0) > 0, why)
    })

    test(`clean twin: a guard on the resolved field refuses both framings with ${style}`, async () => {
      const { out, why } = await prove('resolved_field', refusal)
      assert.equal(out.confirmed, false, why)
    })
  }
})
