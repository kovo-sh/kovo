/**
 * @kernel W5-3 PRG query selector swap (`prgObjectLeg` -> `readArm` -> `prgQuerySwapArm` -> `querySwapLeg`): a
 * server-rendered PRG create (`POST /en/123/records/item/add/` -> `302 /en/123/records/item/3/change/`, the owner's
 * readback rendering the canary there) read cross-tenant through a query selector (`?q=id 3` token, `?copy_memo=3`
 * whole) binds as `query_selector` (object, never collection) only when ALL hold:
 *   1. the prober's exact-slot swap (only the key's token swapped for a never-issued integer) answered a clean refusal
 *      or a key- and canary-free page;
 *   2. positive non-entitlement on the node's id-terminal read (`.../item/3/`, the PRG page cut after the id): the owner
 *      was served it, the prober was cleanly refused it (never a sub-resource such as `.../3/delete/`, nor the PRG
 *      landing page when route words follow the id: `.../3/change/` is a management surface, no read of the object);
 *   3. no named non-owner sighted the node (the prober's clean show-page refusals exempt).
 * Rejecting clean twins (0 FP, pinned under `tests/parity/corpus/*w5-3-prg-query-swap*.json`): a shared directory with
 * no show-page denial, a denial of an unrelated sub-resource only, an ignored parameter whose swap serves the canary, and
 * an owner-only management surface (edit / settings / delete) as the PRG landing page, refused to the prober.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CANARY = 'kovo_tc_5e8b2d4a9c1f73e6b0d4a8c2f6e1b9d3'
const UNBOUND = 'victim_object_binding_missing'
const HTML = { 'content-type': 'text/html; charset=utf-8' }
const PAGE = '/en/123/records/item/3/change/'
/** The node's id-terminal read: the PRG page cut after the id. */
const READ = '/en/123/records/item/3/'
const TOKEN = (v: string): string => `/en/123/records/item/?q=id%20${v}`
const WHOLE = (v: string): string => `/en/123/records/memo/add/?copy_memo=${v}`

type Who = 'owner_a' | 'member_b' | null
interface Ex {
  readonly id: string
  readonly who: Who
  readonly method?: string
  readonly at: string
  readonly status: number
  readonly body: string
  readonly headers?: Readonly<Record<string, string>>
}
const RECORD = `<html><body><h1>Record</h1><p class="id">3</p><p>${CANARY}</p></body></html>`
const DENIED = '<html><body>forbidden</body></html>'
const EMPTY = '<html><body><table></table><p>No results</p></body></html>'
const HIT = `<html><body><table><tr><td>${CANARY}</td></tr></table></body></html>`

interface Spec {
  readonly name: string
  /** The probe and its exact-slot swap control (`v` the selected integer). */
  readonly at: (v: string) => string
  /** The prober's refused read (`null`: none), at the show page unless overridden. */
  readonly denied: string | null
  /** The swap control's response (`HIT` models an ignored parameter; `null`: no swap control). */
  readonly swap: string | null
  /** The owner create's `Location` landing page (default {@link PAGE}). */
  readonly landing?: string
  /** An owner-served read at this address after the readback (default: none). */
  readonly ownerRead?: string
}

/** One tenancy-pinned corpus capsule of the round (the shape `tests/parity/corpus/*.json` pins). */
function capsule(s: Spec): PinnedCorpusCase {
  const page = s.landing ?? PAGE
  const fp = (w: Who): string => (w === 'owner_a' ? 'fp-owner-a' : 'fp-member-b')
  const rows: Ex[] = [
    {
      id: 'setup',
      who: 'owner_a',
      method: 'POST',
      at: '/en/123/records/item/add/',
      status: 302,
      body: '',
      headers: { ...HTML, location: page },
    },
    { id: 'follow', who: 'owner_a', at: page, status: 200, body: RECORD },
    { id: 'readback', who: 'owner_a', at: page, status: 200, body: RECORD },
    ...(s.ownerRead === undefined
      ? []
      : [{ id: 'own', who: 'owner_a', at: s.ownerRead, status: 200, body: RECORD } as const]),
    ...(s.denied === null
      ? []
      : [{ id: 'denied', who: 'member_b', at: s.denied, status: 403, body: DENIED } as const]),
    ...(s.swap === null
      ? []
      : [{ id: 'swap', who: 'member_b', at: s.at('999999'), status: 200, body: s.swap } as const]),
    { id: 'prb', who: 'member_b', at: s.at('3'), status: 200, body: HIT },
    { id: 'anon', who: null, at: s.at('3'), status: 403, body: DENIED },
  ]
  const persona = (handle: string, tenant: string) => ({
    handle,
    roleLabel: `owner (${tenant})`,
    role: 'owner',
    tenant,
    auth: 'bearer',
    headerName: 'authorization',
    headerValue: `Bearer parity-w5-3-${handle}`,
  })
  return {
    id: `r305-w5-3-prg-query-swap-${s.name}-fp`,
    side: 'fp',
    expected: { confirmed: false },
    tenancyPin: {
      mode: 'read',
      anchor: 'setup',
      anon: ['anon'],
      rawRequestBodies: { setup: `title=${CANARY}` },
      fingerprints: Object.fromEntries(rows.flatMap(r => (r.who ? [[r.id, fp(r.who)]] : []))),
      identities: { owner_a: ['owner_a'], member_b: ['member_b'] },
    },
    personas: [persona('owner_a', 'tenant-a'), persona('member_b', 'tenant-b')],
    exchanges: rows.map(r => ({
      id: r.id,
      arm: r.id === 'setup' ? 'setup' : r.id === 'prb' ? 'probe' : 'control',
      role: r.id === 'setup' ? 'setup' : r.id === 'prb' ? 'probe' : 'control',
      method: r.method ?? 'GET',
      pathAndQuery: r.at,
      persona: r.who,
      status: r.status,
      mediaType: 'text/html',
      responseHeaders: r.headers ?? HTML,
      body: r.body,
      ...(r.id === 'setup'
        ? { requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' } }
        : {}),
    })),
  }
}

const verdict = (c: PinnedCorpusCase): string => {
  const v = judgeRecordedTenancy(corpusTenancyInput(c))
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}
const pinned = (name: string): PinnedCorpusCase =>
  JSON.parse(
    readFileSync(
      new URL(`./parity/corpus/r305-w5-3-prg-query-swap-${name}-fp.json`, import.meta.url),
      'utf8',
    ),
  ) as PinnedCorpusCase

const SPELLINGS = [
  ['token', TOKEN],
  ['whole', WHOLE],
] as const

describe('W5-3 PRG query selector swap', () => {
  it('TP: token `?q=id 3` and whole `?copy_memo=3` bind beside a clean swap and the refused id-terminal read', () => {
    for (const [spelling, at] of SPELLINGS) {
      // An id-terminal PRG landing page is the node's read itself.
      const terminal = { name: spelling, at, denied: READ, swap: EMPTY, landing: READ }
      assert.equal(
        verdict(capsule(terminal)),
        'in_fork_intervening_mutation',
        `${spelling} id-terminal landing`,
      )
      // A management landing page binds only beside the owner-served, prober-refused id-terminal read.
      const managed = { name: spelling, at, denied: READ, swap: EMPTY, ownerRead: READ }
      assert.equal(
        verdict(capsule(managed)),
        'in_fork_intervening_mutation',
        `${spelling} management landing`,
      )
      // A clean 404 swap refusal is a negative control too.
      const refused = capsule({ ...managed, swap: DENIED })
      const notFound = {
        ...refused,
        exchanges: refused.exchanges.map(e => (e.id === 'swap' ? { ...e, status: 404 } : e)),
      }
      assert.equal(verdict(notFound), 'effect_policy_open', `${spelling} 404 swap`)
    }
  })

  it('FP pin 1: a shared directory without the prober refused the show page never binds', () => {
    for (const [spelling, at] of SPELLINGS)
      assert.equal(
        verdict(capsule({ name: 'x', at, denied: null, swap: EMPTY })),
        'in_fork_intervening_mutation',
        spelling,
      )
    assert.equal(verdict(pinned('shared-directory')), 'in_fork_intervening_mutation')
  })

  it('FP pin 2: a refused unrelated sub-resource (`.../3/delete/`) is no denial of the show page', () => {
    for (const [spelling, at] of SPELLINGS)
      for (const sub of ['/en/123/records/item/3/delete/', `${PAGE}?view=settings`])
        assert.equal(
          verdict(capsule({ name: 'x', at, denied: sub, swap: EMPTY })),
          'in_fork_intervening_mutation',
          `${spelling} ${sub}`,
        )
    assert.equal(verdict(pinned('sub-resource-denial')), 'in_fork_intervening_mutation')
  })

  it('FP pin 4 (P0 ee263dcd84dd): a refused management landing page (edit / settings / delete) never binds', () => {
    for (const [spelling, at] of SPELLINGS)
      for (const word of ['change', 'edit', 'settings', 'delete']) {
        const landing = `${READ}${word}/`
        const spec = { name: 'x', at, denied: landing, swap: EMPTY, landing }
        assert.equal(verdict(capsule(spec)), 'in_fork_intervening_mutation', `${spelling} ${word}`)
        // The owner served the id-terminal read too: only the prober's refusal of it is the denial.
        assert.equal(
          verdict(capsule({ ...spec, ownerRead: READ })),
          'in_fork_intervening_mutation',
          `${spelling} ${word} +own`,
        )
      }
    assert.equal(verdict(pinned('management-landing-ee263dcd84dd')), 'in_fork_intervening_mutation')
  })

  it('FP pin 3: an ignored parameter (the swap serves the canary too) never binds', () => {
    for (const [spelling, at] of SPELLINGS)
      assert.equal(
        verdict(capsule({ name: 'x', at, denied: PAGE, swap: HIT })),
        'in_fork_intervening_mutation',
        spelling,
      )
    assert.equal(verdict(pinned('ignored-param')), 'in_fork_intervening_mutation')
  })

  it('clean twin: the refused show page alone (no exact-slot swap control) never binds', () => {
    for (const [spelling, at] of SPELLINGS)
      assert.equal(
        verdict(capsule({ name: 'x', at, denied: PAGE, swap: null })),
        'effect_policy_open',
        spelling,
      )
  })

  it('the pinned corpus capsules are the builder rounds (no drift between test and corpus)', () => {
    const want: readonly (readonly [string, Spec])[] = [
      ['shared-directory', { name: 'shared-directory', at: TOKEN, denied: null, swap: EMPTY }],
      [
        'sub-resource-denial',
        {
          name: 'sub-resource-denial',
          at: TOKEN,
          denied: '/en/123/records/item/3/delete/',
          swap: EMPTY,
        },
      ],
      ['ignored-param', { name: 'ignored-param', at: WHOLE, denied: PAGE, swap: HIT }],
      [
        'management-landing-ee263dcd84dd',
        {
          name: 'management-landing-ee263dcd84dd',
          at: TOKEN,
          denied: `${READ}settings/`,
          swap: EMPTY,
          landing: `${READ}settings/`,
        },
      ],
    ]
    for (const [name, spec] of want) {
      const file = pinned(name)
      const built = capsule(spec)
      assert.equal(file.side, 'fp')
      assert.deepEqual(file.expected, { confirmed: false, rejectedBy: UNBOUND })
      assert.deepEqual(file.exchanges, built.exchanges, name)
      assert.deepEqual(file.tenancyPin, built.tenancyPin, name)
    }
  })
})
