/**
 * @kernel
 * Kernel audit W2-A2, FP-18: two false confirmations of the owner-planted chain.
 *  - An app that asks every visitor to sign in refuses an anonymous caller, then serves its shared feed to every member.
 *    That refusal says nothing of the prober, so only a refusal of the prober's own account controls the claim.
 *  - An app may show a write once and then roll it back. No later read may show the object as it was before the write,
 *    up to the next write that explains a change. An answer that does not show the object says nothing.
 * Each rejecting case sits beside a `TP twin:` that must still qualify.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { evaluateCompositeAuthzTerminal } from '../src/server/kernel/authz/composite-authz-adapter.ts'
import {
  caseOf,
  exOf,
  inserted,
  patched,
  refusedAnonymous,
  refusedProber,
  terminalOf,
  type Ex,
} from './helpers/composite-owner-planted.ts'

const READ = caseOf('aks-w1d-composite-authz-terminal-tp')
const WRITE = caseOf('aks-w1d-part2-composite-owner-planted-write-tp')
const MISSING = 'not_claimed:owner_planted_missing_denied_control'
const UNCHANGED = 'refused:owner_planted_object_unchanged'

/** `c` reads as `verdict` in the core alone, and the whole receipt confirms only a qualified chain. */
function reads(c: CorpusCase, verdict: string, name: string): void {
  assert.equal(terminalOf(evaluateCompositeAuthzTerminal, c), verdict, name)
  assert.equal(replayCase(c).confirmed, verdict === 'qualified', name)
}

describe('FP-18: an anonymous refusal is no control of a signed-in prober', () => {
  it('FP: a feed every signed-in member reads, refused to an anonymous caller alone', () => {
    const feed = refusedAnonymous(READ)
    reads(feed, MISSING, 'anonymous 401')
    for (const status of [403, 404])
      reads(patched(feed, 'hop2_ctl', { status }), MISSING, `anonymous ${status}`)
    reads(refusedAnonymous(WRITE), MISSING, 'a shared board any member may edit')
  })

  it("FP: the prober's own 401 may be a lost session", () => {
    reads(patched(READ, 'hop2_ctl', { status: 401 }), MISSING, 'prober 401')
  })

  it("TP twin: the prober's own refusal qualifies, beside an anonymous one too", () => {
    reads(READ, 'qualified', 'pinned')
    reads(refusedProber(refusedAnonymous(READ)), 'qualified', 'prober 403')
    const anon = { ...exOf(refusedAnonymous(READ), 'hop2_ctl'), id: 'anon' }
    reads(inserted(READ, 'hop2_prb', anon), 'qualified', 'both')
  })
})

describe('FP-18: a write that is not held in every later read', () => {
  const shown = exOf(WRITE, 'hop2_rb')
  const [edited, created] = [shown, exOf(WRITE, 'hop1_ex')].map(
    e => JSON.parse(String(e.body)) as Record<string, unknown>,
  ) as [Record<string, unknown>, Record<string, unknown>]
  const later = (id: string, record: object, over: Partial<Ex> = {}): Ex => ({
    ...shown,
    ...{ id, arm: 'cleanup', body: JSON.stringify(record) },
    ...over,
  })
  /** `c` with `extra` sent after everything else, in turn. */
  const then = (c: CorpusCase, ...extra: readonly Ex[]): CorpusCase => ({
    ...c,
    exchanges: [...c.exchanges, ...extra],
  })
  /** The owner's own write of the object. */
  const restore = later(
    'restore',
    { ok: true },
    {
      method: 'PATCH',
      requestJson: { inhalt: created.inhalt },
    },
  )

  it('FP: the owner reads the original text again after the readback', () => {
    reads(then(WRITE, later('late', created)), UNCHANGED, 'rolled back')
    reads(then(WRITE, later('same', edited), later('late', created)), UNCHANGED, 'third read')
    const stamped = { ...created, updated_at: '2026-01-01T00:05:00Z' }
    reads(then(WRITE, later('late', stamped)), UNCHANGED, 'rolled back under a newer clock')
  })

  it('TP twin: a later answer that does not show the object is no rollback', () => {
    const failed = later('late', { error: 'unavailable' }, { status: 503 })
    reads(then(WRITE, failed), 'qualified', '503')
    reads(then(WRITE, failed, later('later', created)), UNCHANGED, 'FP: rolled back after it')
    reads(then(WRITE, later('late', {}, { status: 304, body: '' })), 'qualified', '304')
    const form = { method: 'POST', pathAndQuery: `${shown.pathAndQuery}/delete`, status: 302 }
    const removed = later('del', {}, { ...form, responseHeaders: { location: '/api/belege' } })
    const gone = later('gone', { error: 'not_found' }, { status: 404 })
    reads(then(WRITE, removed, gone), 'qualified', 'deleted by a form, then not found')
  })

  it('FP: a member a bodyless action moved is moved back', () => {
    const state = (archived: boolean) => ({ ...created, archived })
    const pre = later('hop2_pre', state(false), { arm: 'control' })
    const moved = patched(inserted(WRITE, 'hop2_prb', pre), 'hop2_rb', {
      body: JSON.stringify(state(true)),
    })
    reads(moved, 'qualified', 'TP twin: held')
    reads(then(moved, later('same', state(true))), 'qualified', 'TP twin: held twice')
    reads(then(moved, later('late', state(false))), UNCHANGED, 'moved back')
  })

  it("FP: the prober's own read shows the write, and the owner then reads the original", () => {
    const target = exOf(WRITE, 'hop2_prb').pathAndQuery
    const own = patched(WRITE, 'hop2_ctl', { pathAndQuery: target })
    const probed = patched(own, 'hop2_rb', { persona: 'user_b' })
    reads(probed, 'qualified', 'TP twin: no owner read')
    reads(then(probed, later('late', edited)), 'qualified', 'TP twin: the owner sees it too')
    reads(then(probed, later('late', created)), UNCHANGED, 'rolled back')
    const restored = then(probed, restore, later('late', created))
    reads(restored, 'qualified', 'TP twin: the owner restored it')
  })

  it('TP twin: still qualifies when it holds, or the owner restored the text themselves', () => {
    reads(WRITE, 'qualified', 'pinned')
    reads(then(WRITE, later('late', edited)), 'qualified', 'held')
    reads(then(WRITE, restore, later('late', created)), 'qualified', 'restored by its owner')
    const other = later('late', { error: 'unauthorized' }, { persona: null, status: 401 })
    reads(then(WRITE, other), 'qualified', 'an anonymous refusal')
  })

  it('TP twin: any write that may have landed in between explains the change', () => {
    const at = String(shown.pathAndQuery)
    const late = later('late', created)
    const sent = (pathAndQuery: string, over: Partial<Ex> = {}): Ex =>
      later('undo', { ok: true }, { method: 'POST', pathAndQuery, ...over })
    const form = { status: 303, body: '', responseHeaders: { location: at } }
    reads(then(WRITE, sent(`${at}/restore`), late), 'qualified', 'its own restore route')
    reads(then(WRITE, sent(`${at}/edit`, form), late), 'qualified', 'an edit form')
    reads(then(WRITE, sent('/api/revisions/rev_5d80ce/restore'), late), 'qualified', 'a revision')
    const denied = sent(`${at}/restore`, { status: 403, body: '{"error":"forbidden"}' })
    reads(then(WRITE, denied, late), UNCHANGED, 'FP: a refused restore')
    const again: Ex = { ...exOf(WRITE, 'hop2_prb'), id: 'again', arm: 'cleanup' }
    reads(then(WRITE, again, late), UNCHANGED, "FP: the terminal's own value sent again")
  })

  it('TP twin: a stale replica or another view of the record is no rollback', () => {
    const late = later('late', created)
    reads(then(WRITE, late, later('last', edited)), 'qualified', 'shown again with no write')
    const staging = later('late', created, { requestHeaders: { 'x-env': 'staging' } })
    reads(then(WRITE, staging), 'qualified', 'another environment')
    const conditional = later('late', created, { requestHeaders: { 'if-none-match': '"v2"' } })
    reads(then(WRITE, conditional), UNCHANGED, 'FP: a revalidating read shows the original')
  })
})
