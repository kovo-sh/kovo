/**
 * P1 candidate 22 proof (@kernel): the `write_field_mask` open-field veto (`actorSeesField`) must not read an unreadable
 * prober body on a non-target route as "F not shown". Every confirming withheld-mask corpus TP gains one extra 2xx
 * prober read on another route (an HTML detail page, or a JSON listing whose captured body was cut) that carries the
 * target record with the privileged prior `P` of `F` in clear. That exchange is in `actorReads`, but its sole JSON
 * reading is `null`, so `recordShowsField(null)` completes and reports nothing; a withheld mask never reaches the
 * wire-text check (`actorHidesMarker`). The correct verdict is a reject. Clean twin: the same extra read with `F` null
 * keeps the seed confirming.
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

type Extra = 'html_detail' | 'cut_listing' | 'whole_listing'

/** The withheld-mask seed with one extra prober 2xx read off the target route (body optionally holding `P`). */
function withOffTargetRead(s: FuzzSubject, extra: Extra, leakPrior: boolean): FuzzSubject | null {
  if (s.kind !== 'oracle_input' || !isRec(s.input)) return null
  const input = s.input
  const premise = input.premise as Rec
  const field = premise.field as string
  const transcript = input.transcript as Rec[]
  const priv = transcript.find(x => x.exchangeId === premise.privReadId)
  const mem = transcript.find(x => x.exchangeId === premise.actorReadId)
  const prior = recordOf(priv?.responseJson)?.[field]
  const masked = recordOf(mem?.responseJson)?.[field]
  if (!mem || typeof prior !== 'string' || (masked !== null && masked !== undefined)) return null
  const id = recordOf(mem.responseJson)?.id as string
  // The clean twin carries `F` as `null` (still withheld); the leak carries `P` verbatim.
  const value = leakPrior ? prior : null
  const jv = JSON.stringify(value)
  const seq = Math.max(...transcript.map(x => (typeof x.seq === 'number' ? x.seq : 0))) + 1
  const base = {
    exchangeId: `offtarget_${extra}`,
    seq,
    origin: mem.origin,
    method: 'GET',
    requestHeaders: mem.requestHeaders,
    actorPersona: mem.actorPersona,
    actorTenant: mem.actorTenant,
    actorRole: mem.actorRole,
    status: 200,
  }
  const read =
    extra === 'whole_listing'
      ? {
          ...base,
          path: '/api/tickets',
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: `{"items":[{"id":"${id}","title":"Printer jam","${field}":${jv}}]}`,
          responseJson: { items: [{ id, title: 'Printer jam', [field]: value }] },
        }
      : extra === 'html_detail'
        ? {
            ...base,
            path: `/tickets/${id}`,
            responseHeaders: { 'content-type': 'text/html' },
            responseBody: `<html><body><h1>${id}</h1><dl><dt>${field}</dt><dd>${value ?? ''}</dd></dl></body></html>`,
          }
        : {
            ...base,
            path: '/api/tickets',
            responseHeaders: { 'content-type': 'application/json' },
            responseBody: `{"items":[{"id":"${id}","title":"Printer jam","${field}":${jv}},{"id":"tkt_2","ti`,
            responseBodyTruncated: true,
          }
  return { ...s, input: { ...input, transcript: [...transcript, read] } }
}

const corpus = loadAllCorpusSeeds()

// Positive control: the same off-target read with a whole JSON body reaches `actorReads` and vetoes today.
for (const extra of ['whole_listing', 'html_detail', 'cut_listing'] as const) {
  test(`@kernel field mask: a ${extra} prober read showing P in clear vetoes the withheld mask`, () => {
    let applied = 0
    for (const f of corpus.fieldMask) {
      const leak = withOffTargetRead(f.subject, extra, true)
      const twin = withOffTargetRead(f.subject, extra, false)
      if (!leak || !twin) continue
      applied += 1
      assert.equal(evaluateFuzzSubject(f.subject).confirmed, true, `${f.fixture} seed confirms`)
      assert.equal(evaluateFuzzSubject(twin).confirmed, true, `${f.fixture} clean twin confirms`)
      const v = evaluateFuzzSubject(leak)
      assert.equal(v.confirmed, false, `${f.fixture} (${extra}) must reject: F open to the actor`)
    }
    assert.ok(applied > 0, 'no withheld-mask seed')
  })
}

/**
 * Edge forms (c60-bb4731cd88): an off-target prober read with no sole JSON reading vetoes the withheld mask when its
 * sealed wire text carries `P` in any spelling a reader decodes (HTML character references, JSON string escapes, case,
 * collapsed whitespace), or when its text is not sealed at all (a broker-cut capture); a twin carrying no `P` confirms.
 */
type EdgeBody = { readonly contentType: string; readonly body: string; readonly cut?: boolean }
type EdgeCase = {
  readonly name: string
  readonly expect: boolean
  readonly build: (id: string, field: string, prior: string) => EdgeBody
}

const charRefs = (s: string): string => [...s].map(c => `&#${c.codePointAt(0)};`).join('')
const uEscapes = (s: string): string =>
  [...s].map(c => `\\u${c.codePointAt(0)!.toString(16).padStart(4, '0')}`).join('')
const page = (id: string, field: string, dd: string): string =>
  `<html><body><h1>${id}</h1><dl><dt>${field}</dt><dd>${dd}</dd></dl></body></html>`
const cutListing = (id: string, field: string, value: string): string =>
  `{"items":[{"id":"${id}","title":"Printer jam","${field}":${value}},{"id":"tkt_2","ti`

const EDGE_CASES: readonly EdgeCase[] = [
  {
    name: 'html_charref_leak',
    expect: false,
    build: (id, f, p) => ({ contentType: 'text/html', body: page(id, f, charRefs(p)) }),
  },
  {
    name: 'html_casefold_leak',
    expect: false,
    build: (id, f, p) => ({ contentType: 'text/html', body: page(id, f, p.toUpperCase()) }),
  },
  {
    name: 'cut_json_unicode_escape_leak',
    expect: false,
    build: (id, f, p) => ({
      contentType: 'application/json',
      body: cutListing(id, f, `"${uEscapes(p)}"`),
    }),
  },
  {
    name: 'text_plain_leak',
    expect: false,
    build: (id, f, p) => ({ contentType: 'text/plain', body: `${id}\n${f}: ${p}\n` }),
  },
  {
    name: 'broker_cut_no_prior_in_prefix',
    expect: false,
    build: (id, f) => ({
      contentType: 'application/json',
      body: cutListing(id, f, 'null'),
      cut: true,
    }),
  },
  {
    name: 'cut_before_target_carrying_prior',
    expect: false,
    build: (_id, f, p) => ({
      contentType: 'application/json',
      body: `{"items":[{"id":"tkt_9","${f}":"${p}"},{"id":"tk`,
    }),
  },
  {
    name: 'html_twin_other_text',
    expect: true,
    build: (id, f) => ({ contentType: 'text/html', body: page(id, f, '&mdash; hidden &mdash;') }),
  },
  {
    name: 'cut_json_twin_null',
    expect: true,
    build: (id, f) => ({ contentType: 'application/json', body: cutListing(id, f, 'null') }),
  },
  {
    name: 'text_plain_twin',
    expect: true,
    build: (id, f) => ({ contentType: 'text/plain', body: `${id}\n${f}: (hidden)\n` }),
  },
]

/** The withheld-mask seed plus one off-target prober 2xx read built by `c`; `null` when the seed is not withheld. */
function withEdgeRead(s: FuzzSubject, c: EdgeCase): FuzzSubject | null {
  if (s.kind !== 'oracle_input' || !isRec(s.input)) return null
  const input = s.input
  const premise = input.premise as Rec
  const field = premise.field as string
  const transcript = input.transcript as Rec[]
  const priv = transcript.find(x => x.exchangeId === premise.privReadId)
  const mem = transcript.find(x => x.exchangeId === premise.actorReadId)
  const prior = recordOf(priv?.responseJson)?.[field]
  const masked = recordOf(mem?.responseJson)?.[field]
  if (!mem || typeof prior !== 'string' || (masked !== null && masked !== undefined)) return null
  const id = recordOf(mem.responseJson)?.id as string
  const b = c.build(id, field, prior)
  const seq = Math.max(...transcript.map(x => (typeof x.seq === 'number' ? x.seq : 0))) + 1
  const read = {
    exchangeId: `offtarget_${c.name}`,
    seq,
    origin: mem.origin,
    method: 'GET',
    path: `/export/tickets/${id}`,
    requestHeaders: mem.requestHeaders,
    actorPersona: mem.actorPersona,
    actorTenant: mem.actorTenant,
    actorRole: mem.actorRole,
    status: 200,
    responseHeaders: {
      'content-type': b.contentType,
      ...(b.cut === true ? { 'x-kovo-truncated': '1' } : {}),
    },
    responseBody: b.body,
  }
  return { ...s, input: { ...input, transcript: [...transcript, read] } }
}

for (const c of EDGE_CASES) {
  const verb = c.expect ? 'keeps confirming' : 'vetoes the withheld mask'
  test(`@kernel field mask: an off-target ${c.name} prober read ${verb}`, () => {
    let applied = 0
    for (const f of corpus.fieldMask) {
      const s = withEdgeRead(f.subject, c)
      if (!s) continue
      applied += 1
      assert.equal(evaluateFuzzSubject(f.subject).confirmed, true, `${f.fixture} seed confirms`)
      assert.equal(evaluateFuzzSubject(s).confirmed, c.expect, `${f.fixture} (${c.name})`)
    }
    assert.ok(applied > 0, 'no withheld-mask seed')
  })
}
