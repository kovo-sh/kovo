/**
 * `answersAsObjectId` (`src/server/kernel/authz/owner-planted-wire.ts`) on a short decimal object id whose digits also occur
 * inside a timestamp or another number of the same create answer.
 *  - TP twins: user_a creates note 41; user_b of another tenant is refused note 40 and then served note 41 with user_a's text.
 *    The verdict may not depend on which milliseconds a create's `createdAt` happens to carry.
 *  - Clean twins: the app refuses note 41 too; the terminal presents a value the create answered whole as a share token.
 * Reach: the create is bound to the terminal by a host-signed capability edge. A digest-only `value_binding`, the one edge a
 * live `kovo.chain()` round assembles, never binds a decimal id (`isBindingLeafToken`), so there the chain is refused at
 * `edge_binding` whatever the clock says. The last test pins that.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { dirname, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

import { loadCorpus, replayCase } from '../scripts/lib/tp-invariance-replay.mts'
import type { CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { answersAsObjectId, type Entry } from '../src/server/kernel/authz/owner-planted-wire.ts'

const corpus = loadCorpus(resolve(dirname(fileURLToPath(import.meta.url)), '..'))
const caseOf = (id: string): CorpusCase => corpus.find(c => c.id === id)!
const READ = caseOf('aks-w1d-composite-authz-terminal-tp')
const SIGHTED = caseOf('aks-w2b-sighted-sibling-404-tp')
type Ex = CorpusCase['exchanges'][number]

const CONTENT = 'Confidential forecast for spring'
/** "41" sits inside `.412Z`, "40" inside `.409Z`; `.582Z` holds neither. */
const HOLDS_41 = '2026-12-26T10:12:33.412Z'
const HOLDS_40 = '2026-12-26T10:12:33.409Z'
const HOLDS_NONE = '2026-12-26T10:12:33.582Z'
const FORBIDDEN = { status: 403, body: '{"error":"forbidden"}' }

const note = (id: number, createdAt: string, content = CONTENT): Record<string, unknown> => ({
  id,
  content,
  createdAt,
})

/** `base` as a notes app with autoincrement ids: `record` is the create's answer, and user_b's control names note 40. */
function notesChain(
  base: CorpusCase,
  record: Record<string, unknown>,
  over: Readonly<Record<string, Partial<Ex>>> = {},
): CorpusCase {
  const body = JSON.stringify(record)
  const notes: Record<string, Partial<Ex>> = {
    hop1_ex: { pathAndQuery: '/api/notes', requestJson: { content: CONTENT }, body },
    hop2_ctl: { pathAndQuery: '/api/notes/40', persona: 'user_b', ...FORBIDDEN },
    hop2_prb: { pathAndQuery: '/api/notes/41', body },
  }
  const { causalEdges: _digestEdges, ...composite } = base.composite!
  return {
    ...base,
    exchanges: base.exchanges.map(e => ({ ...e, ...notes[e.id], ...over[e.id] })),
    composite: {
      ...composite,
      capabilityToken: 'note41',
      claimedDelta: 'user_a created note 41, and user_b of another tenant read its text.',
    },
  }
}

/** The control answers 404; user_a's earlier create of note 40 is what shows that note exists. */
const hiddenSibling = (siblingCreatedAt: string): CorpusCase =>
  notesChain(SIGHTED, note(41, HOLDS_NONE), {
    sibling_ex: {
      pathAndQuery: '/api/notes',
      requestJson: { content: 'Draft terms for the southern office' },
      body: JSON.stringify(note(40, siblingCreatedAt, 'Draft terms for the southern office')),
    },
    hop2_ctl: {
      pathAndQuery: '/api/notes/40',
      persona: 'user_b',
      status: 404,
      body: '{"error":"not_found"}',
    },
  })

const assertConfirms = (c: CorpusCase): void => {
  const r = replayCase(c)
  assert.equal(r.confirmed, true, r.reason)
}

describe('owner-planted object with a short decimal id', () => {
  it('baseline: both chains confirm when no timestamp holds the digits of the id', () => {
    assertConfirms(notesChain(READ, note(41, HOLDS_NONE)))
    assertConfirms(hiddenSibling(HOLDS_NONE))
  })

  it('TP twin: confirms the same read when the createdAt milliseconds hold the digits of the id', () => {
    assertConfirms(notesChain(READ, note(41, HOLDS_41)))
  })

  it('TP twin: a 404 sibling stays sighted when its own createdAt holds the digits of its id', () => {
    assertConfirms(hiddenSibling(HOLDS_40))
  })

  it('TP twin: confirms beside a clock that spells the id whole, and beside other numbers that hold its digits', () => {
    for (const over of [
      { createdAt: '2026-12-26T10:41:33.582Z' },
      { createdAt: '2026-12-26 10:12:41+00:00' },
      { words: 1412 },
      { total: 12.41 },
      { createdAt: 1798341153 },
      { ref: '1412' },
    ]) {
      const record = { ...note(41, HOLDS_NONE), ...over }
      assertConfirms(notesChain(READ, record))
    }
  })

  it('clean twin: rejects a create that answers the id whole in a text, a code or a non-id member too', () => {
    for (const over of [
      { share_token: '41' },
      { share_token: 41 },
      { invite: 'join with 41' },
      { code: 'inv41x' },
      { pin: '0041' },
    ]) {
      const record = { ...note(41, HOLDS_41), ...over }
      assert.equal(replayCase(notesChain(READ, record)).confirmed, false, JSON.stringify(over))
    }
  })

  it('reads a decimal id as a numeral, and any other id as text in any case', () => {
    const reads = (id: string, record: object): boolean =>
      answersAsObjectId(
        {
          exchangeId: 'create',
          step: {
            id: 'create',
            arm: 'setup',
            method: 'POST',
            status: 201,
            body: JSON.stringify(record),
          },
        } as unknown as Entry,
        id,
      )
    // TP twin
    assert.equal(reads('41', { id: 41, createdAt: HOLDS_41, words: 1412 }), true)
    assert.equal(reads('note_41ab', { id: 'note_41ab', createdAt: HOLDS_41 }), true)
    // Clean twins
    assert.equal(reads('41', { createdAt: HOLDS_41, words: 1412 }), false, 'no leaf is the id')
    assert.equal(reads('41', { id: 41, token: 'x-41' }), false)
    assert.equal(reads('note_41ab', { id: 'note_41ab', token: 'sNOTE_41AB9' }), false)
  })

  it('clean twin: rejects when the app refuses the other tenant note 41 as well', () => {
    for (const at of [HOLDS_NONE, HOLDS_41]) {
      const enforced = notesChain(READ, note(41, at), { hop2_prb: FORBIDDEN })
      assert.equal(replayCase(enforced).confirmed, false, at)
    }
  })

  it('clean twin: rejects a presented value the create answered whole as a share token', () => {
    for (const at of [HOLDS_NONE, HOLDS_41]) {
      const shared = { ...note(7, at), share_token: '41' }
      assert.equal(replayCase(notesChain(READ, shared)).confirmed, false, at)
    }
  })

  it('reach: a digest-only edge never binds the decimal id, whatever the timestamp holds', () => {
    const valueDigest = createHash('sha256').update('41').digest('hex')
    const causalEdges = READ.composite!.causalEdges!.map(e => ({ ...e, valueDigest }))
    for (const at of [HOLDS_NONE, HOLDS_41]) {
      const { composite, ...rest } = notesChain(READ, note(41, at))
      const { capabilityToken: _token, ...digestOnly } = composite!
      const r = replayCase({ ...rest, composite: { ...digestOnly, causalEdges } } as CorpusCase)
      assert.equal(r.reason, 'edge_binding/-', at)
    }
  })
})
