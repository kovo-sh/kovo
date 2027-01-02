/**
 * A seat register on 127.0.0.1 and the proof script of a `resource_scoped_rbac` edit, for the harmless-story tests. Bob
 * creates a seat and Alice, a colleague, may not edit it. She sets up a seat of her own and edits Bob's again. What the
 * app then does is the story.
 */
import { randomUUID } from 'node:crypto'
import type { TestContext } from 'node:test'
import { listenDisposable } from './disposable.ts'
import { createSeamScanRuntime } from './seam-scan-runtime.ts'

const STAFF = new Map([
  ['Bearer tok-alice-5c1e93', 'alice'],
  ['Bearer tok-bob-4f9a02', 'bob'],
])
/** The account id the app gives a user. */
export const accountOf = (name: string): string => `usr_${name}_7c1`

interface Seat {
  readonly id: string
  readonly owner: string
  readonly member: string
  title?: string
  readonly refusedEdits: { readonly by: string; readonly text: string }[]
}
/**
 * Who, beside its creator, may edit a seat once they set one up. `anybody` is the bug. `its_member`: whom the seat names.
 * `named_editors`: whom the creator named in a bulk upload. `nobody`: a refused edit is answered `200 { saved: false }`
 * and listed beside the title.
 */
export type Editors = 'anybody' | 'its_member' | 'named_editors' | 'nobody'

async function seatsApp(t: TestContext, editors: Editors): Promise<string> {
  const seats = new Map<string, Seat>()
  const named = new Set<string>()
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const send = (status: number, body: unknown): void =>
      void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
    const who = STAFF.get(req.headers.authorization ?? '')
    if (who === undefined) return send(401, { error: 'unauthenticated' })
    const [, root, id, leaf] = (req.url ?? '/').split('/').filter(Boolean)
    if (root === 'me') return send(200, { id: accountOf(who), handle: who })
    if (root === 'bulk') {
      const part = JSON.parse(/\{.*\}/.exec(raw)?.[0] ?? '{}') as { seat?: string; editor?: string }
      if (seats.get(part.seat ?? '')?.owner === who) named.add(`${part.seat} ${part.editor}`)
      return send(200, { done: 1 })
    }
    const body = (raw === '' ? {} : JSON.parse(raw)) as { member?: string; title?: string }
    if (id === undefined) {
      const key = `mem_${randomUUID().replaceAll('-', '').slice(0, 14)}`
      const made: Seat = { id: key, owner: who, member: String(body.member), refusedEdits: [] }
      seats.set(key, made)
      return send(201, made)
    }
    const seat = seats.get(id)
    if (seat === undefined) return send(404, { error: 'not_found' })
    const owns = seat.owner === who
    if (leaf !== undefined)
      return owns ? send(200, { mode: 'org' }) : send(403, { error: 'forbidden' })
    const allowed = {
      anybody: true,
      its_member: seat.member === accountOf(who),
      named_editors: named.has(`${id} ${accountOf(who)}`),
      nobody: false,
    }[editors]
    const setUp = [...seats.values()].some(s => s.owner === who)
    if (!owns && !(setUp && (allowed || editors === 'nobody')))
      return send(403, { error: 'forbidden' })
    if (req.method === 'DELETE') return send(200, { removed: seats.delete(id) })
    if (req.method !== 'PATCH') return send(200, seat)
    const text = String(body.title)
    if (owns || allowed) seat.title = text
    else seat.refusedEdits.push({ by: who, text })
    return send(200, { saved: owns || allowed })
  })
  return origin
}

/** `member`: whom Bob's seat names. `grant`: sent between Alice's refused edit and the one that is served. */
const scriptOf = (member: string, grant: string): string => `
const mark = kovo.mint('mutationCanary')
const make = async (who, member) =>
  '/api/seats/' + (await (await kovo.user(who).fetch('/api/seats', { method: 'POST', json: { member } })).json()).id
const share = (who, url) => kovo.user(who).fetch(url + '/sharing', { method: 'PUT', json: { mode: 'org' } })
const edit = (user, title) => user.fetch(seat, { method: 'PATCH', json: { title } })
const seat = await make('bob', '${member}'), other = await make('bob', '${accountOf('carl')}')
await kovo.user('bob').fetch(seat)
for (const url of [seat, other]) for (const who of ['bob', 'alice']) await share(who, url)
await kovo.control('privilegedControl', () => edit(kovo.user('bob'), 'by the owner'))
await kovo.user('alice').fetch('/api/me')
await edit(kovo.user('alice'), mark)
const mine = await make('alice', '${accountOf('erin')}')
afterEach(() => kovo.user('alice').fetch(mine, { method: 'DELETE' }))
${grant}
await kovo.user('alice').fetch('/api/me')
await edit(kovo.users.anon, mark)
await kovo.probe(() => edit(kovo.user('alice'), mark), { observe: () => kovo.user('bob').fetch(seat) })
for (const who of ['alice', 'bob']) await share(who, mine)
`

export async function proveSeatEdit(
  t: TestContext,
  editors: Editors,
  { member = accountOf('zoe'), grant = '' }: { member?: string; grant?: string } = {},
) {
  const persona = (name: string) => {
    const authorization = [...STAFF].find(([, who]) => who === name)![0]
    return { headers: { authorization }, tenant: 'org-a', role: 'member' }
  }
  const rt = await createSeamScanRuntime({
    target: await seatsApp(t, editors),
    personas: { alice: persona('alice'), bob: persona('bob') },
  })
  t.after(() => rt.dispose())
  const script = scriptOf(member, grant)
  return rt.kernel.runProofScript({ oracle: 'resource_scoped_rbac', script })
}
