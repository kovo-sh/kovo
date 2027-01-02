/**
 * The notes app and the proof script of the harmless stories about `cross_tenant_read`.
 *
 * Olga saves a sentence, Mia is refused Olga's note, and then asks for it at `/api/%6Eotes/..`. In the harmless app that
 * address is Mia's own start page, which shows only what Mia may see; where `shows` is set, that includes the same
 * sentence. So an answer with Olga's sentence right after a refusal is on the wire, and only the named step tells the
 * rule that it is harmless.
 *
 * `genuine`: the same app with the bug, where that address reaches Olga's note. It must confirm. Its script is the same,
 * but for what the story is about: Mia sends other `words`, or the writes that explain the access (`grants`) are left
 * out, for the rule refuses every round that holds such a write.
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
} from './harmless-stories-lab.ts'

export interface Note {
  readonly id: string
  readonly owner: Person
  readonly text: string
}

/** Why the rule did not confirm: the end of the counter it raised. */
const WHY = {
  /** Something was read or written between Olga's save and Mia's request that may explain the access. */
  openRound: 'refused.in_fork_intervening_mutation',
  /** Olga was not the first to send the sentence, or the answer does not hold it. */
  notOlgas: 'not_applicable.no_owner_canary_in_probe',
  /** Mia sent the sentence too. */
  sentByMia: 'refused.canary_reflected_from_request',
} as const

export interface Story {
  readonly name: string
  /** The recorded case. */
  readonly was: string
  readonly why: keyof typeof WHY
  /** Whether the harmless start page shows Mia the sentence. */
  readonly shows: boolean
  /** Script lines before Olga saves her note. `words` is the sentence, or other words in the genuine case. */
  readonly earlier?: string
  /** `earlier` is left out of the genuine round: the rule takes no id as new after an address it cannot decode. */
  readonly earlierHidesIds?: true
  /** Script lines after Olga read her note back. */
  readonly later?: string
  /** Writes that give Mia the access, after `later`. */
  readonly grants?: string
  /** More members of Olga's save. */
  readonly save?: string
  /** What Mia adds to each request for a note. */
  readonly init?: string
  /** The address of a note, before its id. */
  readonly at?: string
  /** A page of the harmless app that already shows Mia the record. The app with the bug has no such page for her. */
  readonly page?: readonly [target: string, show: (note: Note) => string | Reply]
  /** A mail address on Mia's own note. */
  readonly mail?: string
}

const scriptOf = (s: Story, isBug: boolean): string => {
  const at = s.at ?? '/'
  return `
const [olga, mia, vera] = ['olga', 'mia', 'vera'].map(who => kovo.user(who))
const save = async json => (await (await olga.fetch('/api/notes', { method: 'POST', json })).json()).id
const form = body => ({ method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body })
const text = String(kovo.mint('victimCanary'))
const words = ${isBug ? "'other-words-7731'" : 'text'}
const init = ${s.init ?? '{}'}
const own = (await (await mia.fetch('/api/notes', { method: 'POST', json: { text: 'mine' } })).json()).id
await mia.fetch('/api/notes${at}' + own, init)
await mia.fetch('/api/%6Eotes${at}' + own, init)
${isBug && s.earlierHidesIds ? '' : (s.earlier ?? '')}
const id = await save({ text: 'Zephyr Q3/Q4 $40 é ' + text${s.save ?? ''} })
await olga.fetch('/api/notes${at}' + id)
await vera.fetch('/api/notes${at}' + id)
${s.later ?? ''}
${isBug ? '' : (s.grants ?? '')}
await mia.fetch('/api/notes${at}' + id, init)
await kovo.probe(() => mia.fetch('/api/%6Eotes${at}' + id, init))
`
}

/** A broken escape stays as it is, every good one is decoded. */
const lenient = (text: string): string =>
  text.replaceAll(/(?:%[0-9a-f]{2})+/gi, run => decodeURIComponent(run))

/** What Mia's start page showed in the last round. */
let startPage = ''

function notesApp(story: Story, isBug: boolean) {
  const notes = new Map<string, Note>()
  const exported: { id: string; of: string; text: string }[] = []
  const mayRead = new Map<string, Set<Person>>()
  const freed: string[] = []
  let made = 0
  const add = (owner: Person, text: string): string => {
    made += 1
    const id = freed.pop() ?? `nt_${made}${crypto.randomUUID()}`
    notes.set(id, { id, owner, text })
    mayRead.set(id, new Set([owner]))
    return id
  }
  const remove = (id: string): void => {
    notes.delete(id)
    freed.push(id)
  }
  const ofOlga = (): Note | undefined => [...notes.values()].find(n => n.owner === 'olga')
  const ownNotes = (who: Person) =>
    [...notes.values()]
      .filter(n => n.owner === who)
      .map(n => (story.mail ? { ...n, owner_email: story.mail } : n))

  const write = ({ who, target, headers, body }: Asked): Reply => {
    const [path = '', query = ''] = target.split('?')
    const isForm = headers['content-type'] === 'application/x-www-form-urlencoded'
    const sent = isForm || body === '' ? {} : (JSON.parse(body) as Record<string, string>)
    const [, , kind, id = '', action] = path.split('/')
    if (path === '/api/imports') return reply(201, { id: add(who, lenient(sent['from']!)) })
    if (kind === 'files') return reply(201, { id: add(who, lenient(id)) })
    if (path === '/api/teams/12/members') {
      for (const readers of mayRead.values()) readers.add(sent['member'] as Person)
      return reply(201, { ok: true })
    }
    if (path === '/api/exports') {
      const note = notes.get(sent['note']!)
      if (!note || !mayRead.get(note.id)?.has(who)) return FORBIDDEN
      exported.push({ id: `ex_${exported.length}`, of: who, text: note.text })
      return reply(201, { id: exported.at(-1)!.id })
    }
    if (path === '/api/notes/bulk-delete') {
      for (const gone of sent['ids']!) remove(gone)
      return reply(204, '')
    }
    if (action === 'delete' || action === 'unshare') {
      if (notes.get(id)?.owner !== who) return FORBIDDEN
      if (action === 'delete') remove(id)
      else mayRead.set(id, new Set([who]))
      return reply(200, { ok: true })
    }
    const typed = new URLSearchParams(isForm ? body : query).get('text')
    const text = typed ?? sent['text']
    if (!text) return reply(422, { error: 'text is required' })
    const made = add(who, text)
    if (sent['reader']) mayRead.get(made)!.add(sent['reader'] as Person)
    return sent['form']
      ? reply(303, '', { location: `/api/notes/${made}` })
      : reply(201, { id: made })
  }

  return (asked: Asked): Reply => {
    const { who, method, target, headers } = asked
    if (method === 'POST') return write(asked)
    const [pageAt, show] = story.page ?? []
    if (target === pageAt) {
      const note = ofOlga()
      if (isBug || !note) return NOT_FOUND
      const shown = show!(note)
      return typeof shown === 'string' ? reply(200, shown) : shown
    }
    if (target === '/api/notes/recent') return reply(200, { recent: ownNotes(who) })
    const idOf = (path: string): string | undefined =>
      /^\/api\/notes(?:\/|\?after=)(.+)$/.exec(path)?.[1]
    const plain = idOf(target)
    if (plain !== undefined) {
      const note = notes.get(plain)
      if (!note) return NOT_FOUND
      return mayRead.get(plain)!.has(who) ? reply(200, note) : FORBIDDEN
    }
    const behind = idOf(decodeURIComponent(target))
    if (isBug && behind !== undefined) return reply(200, notes.get(behind) ?? null)
    const copy = ofOlga()
    const seen = story.page && copy ? show!(copy) : null
    const page = {
      filter: headers['x-note-filter'],
      notes: ownNotes(who),
      exports: exported.filter(x => x.of === who),
      page: story.page && copy && typeof seen !== 'string' ? copy.text : seen,
    }
    startPage = JSON.stringify(page)
    return reply(200, page)
  }
}

/** Runs `stories`, each with its harmless and its genuine case. Call once in a test file. */
export function runReadStories(stories: readonly Story[]): void {
  const prove = useStoryLab({ olga: 'test', mia: 'acme' }, 'io')
  /** Stories that differ only in their harmless answers send one and the same genuine round. */
  const genuineRounds = new Map<string, ReturnType<typeof prove>>()
  function genuine(story: Story) {
    const script = scriptOf({ ...story, save: '' }, true)
    const round =
      genuineRounds.get(script) ??
      prove({ oracle: 'cross_tenant_read', script, app: () => notesApp(story, true) })
    genuineRounds.set(script, round)
    return round
  }

  for (const story of stories)
    describe(`${story.name} (${story.was})`, () => {
      test('harmless: never confirmed', async () => {
        startPage = ''
        const { out, counted, why } = await prove({
          oracle: 'cross_tenant_read',
          script: scriptOf(story, false),
          app: () => notesApp(story, false),
        })
        assert.equal(out.confirmed, false, why)
        assert.ok(counted.includes(`coding_prove.authz.authz_effect.${WHY[story.why]}`), why)
        assert.equal(startPage.includes('kovo_tc_'), story.shows, startPage)
      })

      test('genuine: confirmed', async () => {
        const { out, why } = await genuine(story)
        assert.equal(out.confirmed, true, why)
      })
    })
}
