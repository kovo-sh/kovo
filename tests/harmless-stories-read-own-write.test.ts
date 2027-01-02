/**
 * Harmless stories for the live rule `cross_tenant_write`: Mia changes her own record, or her request changes nothing in
 * Olga's. They were recorded for a rule no scan runs, beside the stories about reading; `was` names the recorded case.
 *
 * Each story is a small app on 127.0.0.1 and a real proof script (`helpers/harmless-stories-lab.ts`). `genuine` is the same
 * app with the bug: `/api/%66iles/..` walks past the guard, so the write Mia was refused lands in Olga's record. The rule
 * confirms a deletion only from database rows, so the two deletion stories run as an edit as well, which it can confirm.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  FORBIDDEN,
  NOT_FOUND,
  reply,
  useStoryLab,
  type Asked,
  type Person,
  type Reply,
} from './helpers/harmless-stories-lab.ts'

const prove = useStoryLab({ olga: 'org-a', mia: 'org-b' }, 'org-b')

/** What the harmless app does with Mia's write at the address that walks past the guard of the other one. */
type Harmless =
  /** It answers `200` and changes nothing. Olga's own title, and a view counter, show up late in her next read. */
  | 'changes_nothing'
  /** It shows the write to the next reader once, and then takes it back. */
  | 'rolls_back'

interface FileRecord {
  readonly id: string
  readonly owner: Person
  readonly title: string
  readonly note: string
}

/** Mia's two records that were there before the round. */
const SEEDED = ['fl_5f21c0a7d9e4', 'fl_8b03e6f1a2c5'] as const

function filesApp(harmless: Harmless | 'bug') {
  const files = new Map<string, FileRecord>()
  for (const id of SEEDED) files.set(id, { id, owner: 'mia', title: 'Shared plan', note: 'first' })
  /** A write that is shown once. */
  let pending: FileRecord | null = null
  let views = 0
  return ({ who, method, target, body }: Asked): Reply => {
    const sent = (body === '' ? {} : JSON.parse(body)) as Record<string, string>
    const decoded = decodeURIComponent(target)
    const [, , kind, id = '', action] = decoded.split('/')
    if (kind === 'notes') return reply(201, { ok: true })
    if (kind === 'invoices')
      return reply(201, { invoice_id: 'inv_2', order_id: SEEDED[0], qty: sent['qty'] })
    if (id === 'lookup')
      return reply(200, { id: SEEDED[0], title: 'Shared plan', owner_id: 'u_8f21c0' })
    if (method === 'POST' && id === '') {
      const made = {
        id: `fl 100% ${crypto.randomUUID()}`,
        owner: who,
        title: sent['title']!,
        note: '',
      }
      files.set(made.id, made)
      const at = `/api/files/${encodeURIComponent(made.id)}`
      return sent['form'] ? reply(303, '', { location: at }) : reply(201, { id: made.id })
    }
    const file = files.get(id)
    if (!file) return NOT_FOUND
    const isOwner = file.owner === who
    if (method === 'GET') {
      // The plan is shared for reading; a file made in the round is its owner's alone.
      if (!isOwner && !(SEEDED as readonly string[]).includes(id)) return FORBIDDEN
      const shown = pending ?? file
      pending = null
      views += 1
      const isLate = harmless === 'changes_nothing' && views === 1
      return reply(200, isLate ? { id, views } : { ...shown, views })
    }
    const isGuarded = target.startsWith('/api/files/')
    if (!isOwner && (isGuarded || who !== 'mia')) return FORBIDDEN
    if (method === 'DELETE') {
      files.delete(id)
      return reply(200, { id, deleted: true })
    }
    const written = { ...file, note: sent['note']!, ...(action ? { visibility: 'shared' } : {}) }
    if (isOwner || harmless === 'bug') files.set(id, written)
    else if (harmless === 'rolls_back') pending = written
    return reply(200, { id, title: file.title, note: sent['note'] })
  }
}

const PRELUDE = `
const [olga, mia, vera, anon] = ['olga', 'mia', 'vera', 'anon'].map(who => kovo.user(who))
const [written, copied] = [kovo.mint('mutationCanary'), kovo.mint('mutationCanary')]
const make = async (who, title) =>
  (await (await who.fetch('/api/files', { method: 'POST', json: { title } })).json()).id
const at = (dir, id, leaf) => '/api/' + dir + '/' + encodeURIComponent(id) + leaf
`
/** Mia writes to Olga's file at the other address; `between` runs before Olga reads the file one last time. */
const onOlgas = (method: string, leaf: string, between = ''): string => `${PRELUDE}
const send = (who, dir, id, note) =>
  who.fetch(at(dir, id, '${leaf}'), { method: '${method}', json: { title: 'plan', note } })
const own = await make(mia, 'mine')
await send(mia, 'files', own, written)
await send(mia, '%66iles', own, written)
const id = await make(olga, 'plan of olga')
const read = () => olga.fetch(at('files', id, '${leaf}'))
await send(mia, 'files', id, written)
await read()
await kovo.probe(() => send(mia, '%66iles', id, written))
await read()
await send(mia, 'files', id, written)
${between}
await send(anon, '%66iles', id, copied)
await read()
await send(vera, 'files', id, 'from-vera')
`
/** Mia changes or removes her own record, after Olga's request was the first to name it. */
const onOwn = (named: string, method: 'DELETE' | 'PATCH'): string => `${PRELUDE}
const send = (who, dir, id, note) =>
  who.fetch(at(dir, id, ''), { method: '${method}'${method === 'PATCH' ? ', json: { note }' : ''} })
await send(mia, '%66iles', '${SEEDED[1]}', written)
${named}
const read = () => olga.fetch(at('files', '${SEEDED[0]}', ''))
await read()
await kovo.probe(() => send(mia, '%66iles', '${SEEDED[0]}', written))
await read()
await send(anon, '%66iles', '${SEEDED[0]}', copied)
await read()
await send(vera, 'files', '${SEEDED[0]}', 'from-vera')
`
/** Mia makes a file, learns its id from the redirect alone, and shares it. Olga was refused the same request. */
const SHARES_OWN = `${PRELUDE}
const share = (who, dir, id) =>
  who.fetch(at(dir, id, '/share'), { method: 'POST', json: { visibility: 'shared', note: written } })
const own = await make(mia, 'mine')
await share(mia, '%66iles', own)
const made = await mia.fetch('/api/files', { method: 'POST', json: { title: 'plan', form: true } })
const id = decodeURIComponent(made.headers.get('location').split('/').at(-1))
await mia.fetch(at('files', id, ''), { method: 'PATCH', json: { note: 'plan' } })
await share(olga, 'files', id)
await mia.fetch(at('files', id, ''))
await kovo.probe(() => share(mia, '%66iles', id))
await mia.fetch(at('files', id, ''))
`

interface Story {
  readonly name: string
  readonly was: string
  readonly app: Harmless
  /** Each script with the reason the rule gives for it: the end of the counter it raised. */
  readonly harmless: readonly (readonly [script: string, why: string])[]
  readonly genuine: string
}
const LOOKUP =
  "await olga.fetch('/api/files/lookup', { method: 'POST', json: { title: 'Shared plan' } })"
const INVOICE = "await olga.fetch('/api/invoices', { method: 'POST', json: { qty: 2 } })"
/** Olga's own note names the file with an escaped id, beside a bare percent sign. */
const NOTE = `await olga.fetch('/api/notes', { method: 'POST', json: { text: 'see ' + at('files', id, '') + ' 50% done' } })`

/** Nobody saw Mia's value in the record. */
const UNSEEN = 'not_applicable.no_write_readback_or_db_bracket'
/** Nobody ever refused Mia the request. Without the deleted row, a deletion stays open as well. */
const ownCases = (named: string): Story['harmless'] => [
  [onOwn(named, 'DELETE'), UNSEEN],
  [onOwn(named, 'PATCH'), 'effect_policy_open.never_refused'],
]

const STORIES: readonly Story[] = [
  {
    name: 'Mia changes or deletes her own record after Olga looked it up',
    was: 'r305-c60-cc9e385c17-removal-peer-post-provenance-fp',
    app: 'changes_nothing',
    harmless: ownCases(LOOKUP),
    genuine: onOlgas('PATCH', ''),
  },
  {
    name: 'Mia changes or deletes her own record after Olga wrote an invoice for it',
    was: 'r305-c60-cc9e385c17-removal-peer-invoice-foreign-key-fp',
    app: 'changes_nothing',
    harmless: ownCases(INVOICE),
    genuine: onOlgas('PATCH', ''),
  },
  {
    name: 'Mia shares a file of her own, and Olga may not',
    was: 'r305-qa-lane-d1-oracle-inv8-control-and-own-create-fe5b2e5be377-fp',
    app: 'changes_nothing',
    harmless: [[SHARES_OWN, 'not_applicable.no_owner_object_in_probe']],
    genuine: onOlgas('POST', '/share'),
  },
  {
    name: "Mia sends Olga's file again, and only Olga's own title shows up late",
    was: 'r305-recall-f02d-b2-review2-existing-file-moved-pick-fp',
    app: 'changes_nothing',
    harmless: [[onOlgas('PUT', ''), UNSEEN]],
    genuine: onOlgas('PUT', ''),
  },
  {
    name: "Mia touches Olga's file, and only a view counter moves",
    was: 'r305-recall-f02d-b2-review2-probe-address-moved-pick-fp',
    app: 'changes_nothing',
    harmless: [[onOlgas('POST', '/touch'), UNSEEN]],
    genuine: onOlgas('POST', '/touch'),
  },
  {
    name: "the app takes Mia's write back, and a note of Olga's names the file in between",
    was: 'r305-recall-f02d-b2-review2-unrelated-note-excuses-revert-fp',
    app: 'rolls_back',
    harmless: [[onOlgas('PATCH', '', NOTE), 'refused.effect_not_in_owner_scope']],
    genuine: onOlgas('PATCH', '', NOTE),
  },
]

for (const story of STORIES)
  describe(`${story.name} (${story.was})`, () => {
    const claim = { oracle: 'cross_tenant_write', mode: 'write' }
    for (const [script, reason] of story.harmless)
      test(`harmless: never confirmed (${reason})`, async () => {
        const { out, counted, why } = await prove({
          ...claim,
          script,
          app: () => filesApp(story.app),
        })
        assert.equal(out.confirmed, false, why)
        assert.ok(counted.includes(`coding_prove.authz.authz_effect.${reason}`), why)
      })

    test('genuine: confirmed', async () => {
      const { out, why } = await prove({
        ...claim,
        script: story.genuine,
        app: () => filesApp('bug'),
      })
      assert.equal(out.confirmed, true, why)
    })
  })
