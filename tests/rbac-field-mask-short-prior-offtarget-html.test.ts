/**
 * recall-f8063c3ef8 (@kernel): the `write_field_mask` off-target wire-text veto (`textShowsPrior`) must bind the target
 * record before a prober page spelling the privileged prior `P` counts as showing `F`. Bug-hunt 608a5f606: a short or
 * common prior (`active`) inside a member 2xx navigation page (`class="nav-link active"` on `/dashboard`: no record id,
 * no record member value, no target address) vetoed a genuine withheld-mask bypass. That page now keeps the seed
 * confirming; the same page binding the record (its id or another member value in the text, or the id in the request
 * target) still rejects, and an unsealed (broker-cut) page still rejects.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import type { FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'

type Rec = Record<string, unknown>
const isRec = (v: unknown): v is Rec => !!v && typeof v === 'object' && !Array.isArray(v)

function recordOf(json: unknown): Rec | null {
  let node = json
  while (isRec(node)) {
    const keys = Object.keys(node)
    const only = keys.length === 1 ? node[keys[0]!] : undefined
    if (!isRec(only)) return node
    node = only
  }
  return null
}

const SHORT_PRIOR = 'active'

/** `v` with every string spelling `from` respelled as `to` (the seed's prior swapped across its whole transcript). */
function respell(v: unknown, from: string, to: string): unknown {
  if (typeof v === 'string') return v.split(from).join(to)
  if (Array.isArray(v)) return v.map(x => respell(x, from, to))
  if (isRec(v))
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, respell(x, from, to)]))
  return v
}

type Page = {
  readonly name: string
  readonly expect: boolean
  readonly path: (id: string) => string
  readonly body: (id: string, title: string) => string
  readonly cut?: boolean
}

const nav = (extra: string): string =>
  `<!doctype html><html><body><nav><a class="nav-link ${SHORT_PRIOR}">Home</a>` +
  `<a class="nav-link">Settings</a></nav><main>${extra}</main></body></html>`

const PAGES: readonly Page[] = [
  // TP twin: the prior is navigation chrome on a page binding no record.
  { name: 'nav_chrome_unbound', expect: true, path: () => '/dashboard', body: () => nav('') },
  // FP pins: the same chrome page also binding the target record keeps vetoing.
  {
    name: 'nav_chrome_names_record_id',
    expect: false,
    path: () => '/dashboard',
    body: id => nav(`<p>Last viewed ${id}</p>`),
  },
  {
    name: 'nav_chrome_carries_record_member',
    expect: false,
    path: () => '/dashboard',
    body: (_id, title) => nav(`<ul><li>${title}</li></ul>`),
  },
  {
    name: 'nav_chrome_addresses_record_path',
    expect: false,
    path: id => `/tickets/${id}`,
    body: () => nav(''),
  },
  {
    name: 'nav_chrome_addresses_record_query',
    expect: false,
    path: id => `/search?ticket=${id}`,
    body: () => nav(''),
  },
  {
    name: 'broker_cut_unbound',
    expect: false,
    path: () => '/dashboard',
    body: () => nav(''),
    cut: true,
  },
]

/** The withheld-mask seed with its prior respelled `active` plus one off-target prober 2xx page built by `pg`. */
function withShortPriorPage(s: FuzzSubject, pg: Page | null): FuzzSubject | null {
  if (s.kind !== 'oracle_input' || !isRec(s.input)) return null
  const premise = s.input.premise as Rec
  const field = premise.field as string
  const seedTx = s.input.transcript as Rec[]
  const prior = recordOf(seedTx.find(x => x.exchangeId === premise.privReadId)?.responseJson)?.[
    field
  ]
  if (typeof prior !== 'string' || prior.includes(SHORT_PRIOR)) return null
  const input = respell(s.input, prior, SHORT_PRIOR) as Rec
  const transcript = input.transcript as Rec[]
  const mem = transcript.find(x => x.exchangeId === premise.actorReadId)
  const priv = recordOf(transcript.find(x => x.exchangeId === premise.privReadId)?.responseJson)
  const masked = recordOf(mem?.responseJson)?.[field]
  if (!mem || !priv || (masked !== null && masked !== undefined)) return null
  const id = recordOf(mem.responseJson)?.id
  const title = priv.title
  if (typeof id !== 'string' || typeof title !== 'string') return null
  if (pg === null) return { ...s, input }
  const seq = Math.max(...transcript.map(x => (typeof x.seq === 'number' ? x.seq : 0))) + 1
  const read = {
    exchangeId: `offtarget_${pg.name}`,
    seq,
    origin: mem.origin,
    method: 'GET',
    path: pg.path(id),
    requestHeaders: mem.requestHeaders,
    actorPersona: mem.actorPersona,
    actorTenant: mem.actorTenant,
    actorRole: mem.actorRole,
    status: 200,
    responseHeaders: {
      'content-type': 'text/html',
      ...(pg.cut === true ? { 'x-kovo-truncated': '1' } : {}),
    },
    responseBody: pg.body(id, title),
  }
  return { ...s, input: { ...input, transcript: [...transcript, read] } }
}

const corpus = loadAllCorpusSeeds()

for (const pg of PAGES) {
  const verb = pg.expect ? 'keeps confirming' : 'vetoes the withheld mask'
  test(`@kernel field mask: a short prior on an off-target ${pg.name} page ${verb}`, () => {
    let applied = 0
    for (const f of corpus.fieldMask) {
      const seed = withShortPriorPage(f.subject, null)
      const s = withShortPriorPage(f.subject, pg)
      if (!seed || !s) continue
      applied += 1
      assert.equal(
        evaluateFuzzSubject(seed).confirmed,
        true,
        `${f.fixture} short-prior seed confirms`,
      )
      assert.equal(evaluateFuzzSubject(s).confirmed, pg.expect, `${f.fixture} (${pg.name})`)
    }
    assert.ok(applied > 0, 'no withheld-mask seed')
  })
}
