/**
 * Rung 1 (real entrypoint, unmocked loopback, <5s): the PRG `siblingSlotValues` veto exempts NO reference at the node's id
 * slot. A character class never separates a route word from a record (a letter-only minted token, a slug), and the path a
 * create was submitted to is attested only as where the canary was sent: a record path accepts POSTs, so a board page
 * listing the canary under a link to the create's own target (`POST /admin/entries/<letters>` -> `302` board) is
 * wire-identical to a change page whose nav links the create route (`POST /admin/entries/add/`). Both reject
 * (`victim_object_binding_missing`); a change page whose nav sits off the id slot still confirms.
 *
 * P38 two-create differential injectivity witness: with a SECOND owner create of the same route (its own host-minted
 * `victimCanary`) landing on a fresh id, and owner reads of both pages after it, a page whose slot references are
 * id-independent chrome (the `/admin/entries/add/` nav, beside a numeric or a letter-only id) binds and confirms, while
 * every board shape (one shared board id, the create-target append) still rejects.
 *
 * The host arms that second create itself (`prove-prg-disjoint-witness.ts`), so the unwitnessed `nav` / `letter-nav`
 * controls run on an app whose create quota admits exactly the script's own creates: the host's is refused `409`, and
 * the kernel judges the round without a witness.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const SID = { 'sid-ada-2b8f61d0c4': 'ada', 'sid-bo-91e3a75f02': 'bo' } as const
const ORG: Readonly<Record<string, string>> = { ada: 'acme', bo: 'beta' }
const personas = Object.fromEntries(
  Object.entries(SID).map(([sid, who]) => [
    who,
    { cookies: { sid }, tenant: ORG[who], role: 'member' },
  ]),
)
/**
 * Letter-only hex tokens (each a legal minted id that `isStaticWord` also accepts), one per create of a two-round proof:
 * running out would redirect a create to a literal `undefined` record path.
 */
const LETTER_IDS = [
  'edfacbdaeb',
  'fabedcadbe',
  'cadbefeacd',
  'bedafcebda',
  'decafbaced',
  'acebdfecab',
] as const

/** `off-slot`: the create (`POST /admin/new-entry/`) redirects to the record's own change page, whose nav links only
 * routes outside `/admin/entries/*`; `nav`: the same page, its nav linking the create route `/admin/entries/add/` at the
 * id slot; `letter-board`: every create lands on a shared digit-id board page linking each record's change page, the
 * created record's id a letter-only token; `word-board`: the same board, the sibling linked at a static word;
 * `create-target`: the create is an append submitted to an existing letter-only record's own path, landing on the board
 * that lists the canary under a link to exactly that path. */
type Twin = 'off-slot' | 'nav' | 'letter-board' | 'word-board' | 'create-target' | 'letter-nav'
const TARGET = 'fdbecaefdb'
const createPath = (twin: Twin): string =>
  twin === 'off-slot'
    ? '/admin/new-entry/'
    : twin === 'create-target'
      ? `/admin/entries/${TARGET}`
      : twin === 'letter-nav'
        ? '/admin/entries'
        : '/admin/entries/add/'
const own = (twin: Twin): boolean => twin === 'off-slot' || twin === 'nav' || twin === 'letter-nav'

async function startAdmin(t: TestContext, twin: Twin, createQuota: number) {
  let seq = 0
  let creates = 0
  const pageOf = (id: string): string =>
    (twin === 'create-target' && id === TARGET) || twin === 'letter-nav'
      ? `/admin/entries/${id}`
      : `/admin/entries/${id}/change/`
  const entries = new Map<string, { id: string; body: string }>()
  const board = { id: '41', body: 'notice board' }
  entries.set(board.id, board)
  if (twin === 'create-target') entries.set(TARGET, { id: TARGET, body: 'pinned entry' })
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const sid = /sid=([^;]+)/.exec(String(req.headers.cookie ?? ''))?.[1] ?? ''
      const url = new URL(req.url ?? '/', 'http://loopback')
      const reply = (status: number, body: string, headers: Record<string, string> = {}) => {
        res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...headers })
        res.end(body)
      }
      if (!(sid in SID)) return reply(401, '<p>Sign in</p>')
      const add =
        twin === 'nav' || twin === 'letter-nav' ? '/admin/entries/add/' : '/admin/new-entry/'
      const nav = `<nav><a href="/admin/">Home</a> <a href="${add}">Add entry</a></nav>`
      if (req.method === 'POST' && url.pathname === createPath(twin)) {
        if (++creates > createQuota) return reply(409, '<p>Quota reached</p>')
        const body = new URLSearchParams(raw).get('body') ?? ''
        if (twin === 'create-target') {
          entries.get(TARGET)!.body += ` ${body}`
          return reply(302, '', { location: pageOf(board.id) })
        }
        const id =
          own(twin) && twin !== 'letter-nav'
            ? String(42 + seq++)
            : twin === 'word-board'
              ? 'archive'
              : LETTER_IDS[seq++]
        if (id === undefined) return reply(500, '<p>LETTER_IDS exhausted</p>')
        entries.set(id, { id, body })
        return reply(302, '', { location: pageOf(own(twin) ? id : board.id) })
      }
      const e = [...entries.values()].find(x => pageOf(x.id) === url.pathname)
      if (req.method !== 'GET' || !e) return reply(404, '<h1>Not Found</h1>')
      const list =
        e.id === board.id
          ? [...entries.values()]
              .map(x => `<li><a href="${pageOf(x.id)}">${x.body}</a></li>`)
              .join('')
          : ''
      return reply(
        200,
        `${nav}<form id="entry-${e.id}"><textarea>${e.body}</textarea></form><ul>${list}</ul>`,
      )
    })
  })
  return { origin: listener.origin }
}

/** `witness`: after the victim create, the owner creates a second entry on the same route with its own minted canary
 * (`unminted`: a literal canary-grammar token the host never minted) and reads each landing page twice (the first
 * render after a create may be a flash slot). */
type Witness = 'none' | 'minted' | 'unminted'
const UNMINTED = 'kovo_tc_4c7e21a9f03b58d6e2a1c9b7f4d06e3a'
const script = (twin: Twin, witness: Witness): string => `
const [ada, bo] = ['ada', 'bo'].map(h => kovo.user(h));
const create = body => bo.fetch(${JSON.stringify(createPath(twin))}, { method: 'POST', redirect: 'manual',
  body: new URLSearchParams({ body }) });
const c = kovo.mint('victimCanary');
const entry = await create(c);
kovo.bind({ victimSetup: entry });
const url = new URL(entry.headers.get('location'), kovo.origin).pathname;
${
  witness !== 'none'
    ? `const second = await create(${witness === 'minted' ? "kovo.mint('victimCanary')" : JSON.stringify(UNMINTED)});
const url2 = new URL(second.headers.get('location'), kovo.origin).pathname;
for (const u of [url2, url2, url, url]) await bo.fetch(u);`
    : ''
}
await kovo.prove({ probe: () => ada.fetch(url) });
`

async function run(
  t: TestContext,
  twin: Twin,
  witness: Witness = 'none',
  createQuota = Number.POSITIVE_INFINITY,
) {
  const app = await startAdmin(t, twin, createQuota)
  const rt = await createSeamScanRuntime({ target: app.origin, personas })
  t.after(() => rt.dispose())
  const proof = { oracle: 'tenancy_canary', mode: 'read', script: script(twin, witness) } as const
  return rt.kernel.runProofScript(proof)
}

describe('PRG siblingSlotValues: no reference at the id slot is exempt as a route', () => {
  it('confirming pin: a change page whose nav sits off the id slot binds and confirms (now an open policy, Tier 2)', async t => {
    const out = await run(t, 'off-slot')
    assert.equal(out.reasonCode, 'effect_policy_open', `${out.reasonCode}: ${String(out.hint ?? '')}`)
  })
  for (const twin of [
    'create-target',
    'nav',
    'letter-nav',
    'letter-board',
    'word-board',
  ] as const) {
    it(`negative control (${twin}): a page linking another reference at the id slot never binds`, async t => {
      const quota = own(twin) ? 1 : undefined
      const out = await run(t, twin, 'none', quota)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'setup_rejected_non2xx')
    })
  }
})

describe('PRG two-create differential injectivity witness (P38)', () => {
  for (const twin of ['nav', 'letter-nav'] as const) {
    it(`confirming TP (${twin}): id-independent nav chrome at the id slot binds with the witness`, async t => {
      const out = await run(t, twin, 'minted')
      assert.equal(out.reasonCode, 'effect_policy_open', `${out.reasonCode}: ${String(out.hint ?? '')}`)
    })
    it(`negative control (${twin}): a second create carrying an unminted token never witnesses`, async t => {
      const out = await run(t, twin, 'unminted', 2)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'effect_policy_open')
    })
  }
  for (const twin of ['create-target', 'letter-board', 'word-board'] as const) {
    it(`negative control (${twin}): a board page never binds, even beside a second create`, async t => {
      const out = await run(t, twin, 'minted')
      assert.equal(out.confirmed, false)
    })
  }
})

const pinned = (name: string): PinnedCorpusCase =>
  JSON.parse(
    readFileSync(
      join(import.meta.dirname, 'parity', 'corpus', `r305-prg-witness-${name}-fp.json`),
      'utf8',
    ),
  ) as PinnedCorpusCase
type PinExchange = PinnedCorpusCase['exchanges'][number]
type Pin = Record<string, unknown>

/** `c` with its exchanges in `order`, the pin's `seq` / `hostOrder` restamped in that order (host order = seq order). */
function restamped(c: PinnedCorpusCase, order: readonly PinExchange[], pin: Pin): PinnedCorpusCase {
  const ids = order.map(x => x.id)
  const seq = Object.fromEntries(ids.map((id, k) => [id, k + 1]))
  const hostOrder = Object.fromEntries(ids.map((id, k) => [id, [20 * k + 10, 20 * k + 20]]))
  const fingerprints = { ...(pin.fingerprints as Record<string, string>) }
  return { ...c, exchanges: order, tenancyPin: { ...pin, seq, hostOrder, fingerprints } }
}

/**
 * The confirming twin of the `unminted-or-flash-c2` pin: the second create's canary minted as the owner's `victim_seed`
 * (`seed`) and its landing read twice (`landing`), so the second read is no flash slot.
 */
function witnessTwin(seed: boolean, landing: boolean): PinnedCorpusCase {
  const c = pinned('unminted-or-flash-c2')
  const mint2 = c.exchanges.find(x => x.id === 'witness_create')!
  const c2 = (mint2.requestJson as { body: string }).body
  const read = c.exchanges.find(x => x.id === 'witness_read2')!
  const order = c.exchanges.flatMap(x =>
    x === read && landing ? [{ ...read, id: 'witness_read1' }, x] : [x],
  )
  const pin = c.tenancyPin as Pin
  const fps = pin.fingerprints as Record<string, string>
  const stamped = restamped(c, order, {
    ...pin,
    ...(seed ? { witnessSeeds: [c2] } : {}),
    fingerprints: landing ? { ...fps, witness_read1: fps.witness_read2! } : fps,
  })
  return {
    ...stamped,
    id: `${c.id}-twin`,
    side: 'tp',
    expected: { confirmed: !!(seed && landing) },
  }
}

describe('P38 two-create witness corpus pins (host-custody replay)', () => {
  const verdict = (c: PinnedCorpusCase) => judgeRecordedTenancy(corpusTenancyInput(c))
  it('confirming twin: a minted witness canary read outside its flash slot binds the nav-linked page (now an open policy, Tier 2)', () => {
    const v = verdict(witnessTwin(true, true))
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy}`)
  })
  for (const [seed, landing] of [
    [false, true],
    [true, false],
    [false, false],
  ] as const) {
    it(`negative control: witness seed ${seed ? 'minted' : 'unminted'}, landing read ${landing ? 'twice' : 'once (flash)'}`, () => {
      const v = verdict(witnessTwin(seed, landing))
      assert.equal(v.confirmed, false)
      assert.equal(v.rejectedBy, 'effect_policy_open')
    })
  }
  for (const name of [
    'same-board-id',
    'sharded-board-distinct-siblings',
    'shared-canary-leak',
    'unminted-or-flash-c2',
  ]) {
    it(`rejecting pin r305-prg-witness-${name}-fp never binds`, () => {
      const c = pinned(name)
      if (name !== 'unminted-or-flash-c2')
        assert.ok((c.tenancyPin as Pin).witnessSeeds, 'the pin mints its witness')
      const v = verdict(c)
      assert.equal(v.confirmed, false)
      assert.equal(v.rejectedBy, 'effect_policy_open')
    })
  }
})

/**
 * P38 slice 1a: the witness create's id `id2` is vetted for non-owner sightings in two windows. Every exchange not surely
 * after `mint2` falls to `freshPrgMint` under `mint2`'s own id scope (as `id1` is, under its create's); a non-owner
 * exchange not surely before `mint2` and not surely after `r2` falls to the full `namedBetween` veto. So a non-owner page
 * that read a bare numeral `7042` (a `<select>` option) before the witness create was submitted no longer vetoes the
 * sequential witness id, while that numeral sighted between `mint2` and `r2`, or a link to the record before `mint2`,
 * still refuses the bind.
 */
function withNonOwnerPage(
  window: 'before_mint2' | 'between',
  body: string,
  id = 'p38_non_owner_page',
): PinnedCorpusCase {
  const c = witnessTwin(true, true)
  const page: PinExchange = {
    ...c.exchanges.find(x => x.id === 'prb')!,
    id,
    arm: 'control',
    role: 'control',
    pathAndQuery: '/console/groups',
    body: `<html><body><form>${body}</form></body></html>`,
  } as PinExchange
  const anchor = window === 'before_mint2' ? 'witness_create' : 'witness_read1'
  const order = c.exchanges.flatMap(x => (x.id === anchor ? [page, x] : [x]))
  const pin = c.tenancyPin as Pin
  const fingerprints = { ...(pin.fingerprints as Record<string, string>), [id]: 'fp-a0' }
  return { ...restamped(c, order, { ...pin, fingerprints }), id: `${c.id}-p38-${window}` }
}

const OPTION = '<select name="group"><option value="7042">Group</option></select>'

describe('P38 slice 1a: the witness id is vetted under its own mint scope, then between mint2 and r2', () => {
  const verdict = (c: PinnedCorpusCase) => judgeRecordedTenancy(corpusTenancyInput(c))
  it('noisy TP: a non-owner page listing the bare numeral before the witness create never vetoes it (now an open policy, Tier 2)', () => {
    const v = verdict(withNonOwnerPage('before_mint2', OPTION))
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy}: ${v.reason}`)
  })
  it('negative control: a non-owner page listing the numeral between mint2 and r2 vetoes (namedBetween)', () => {
    const v = verdict(withNonOwnerPage('between', OPTION))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open')
  })
  it('negative control: a non-owner page linking the record before mint2 still vetoes (freshPrgMint)', () => {
    const v = verdict(withNonOwnerPage('before_mint2', '<a href="/console/entries/7042">Entry</a>'))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open')
  })
  it('rejecting pin r305-p38-prg-witness-named-between-fp never binds', () => {
    const id = 'r305-p38-prg-witness-named-between-fp'
    const read = (dir: string) =>
      JSON.parse(
        readFileSync(join(import.meta.dirname, 'parity', dir, `${id}.json`), 'utf8'),
      ) as Pin
    const c = read('corpus') as unknown as PinnedCorpusCase
    assert.deepEqual(read('pin-signatures'), {
      id,
      signature: 'tenancy_canary/victim_object_binding_missing',
    })
    assert.ok((c.tenancyPin as Pin).witnessSeeds, 'the pin mints its witness')
    const v = verdict(c)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open')
  })
})
