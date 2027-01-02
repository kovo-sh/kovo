/**
 * @kernel
 * `recall-0d4207f489`: a refused create that stored its row anyway names no id in its `403` body, so a peer's cleanup of
 * the leaked rows looked like the app dropping them. The canary readback itself names each row: once EVERY one was
 * deleted, a later list without the canary says nothing. One row left undeleted still vetoes. Synthetic app only.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { evaluateSameTenantRefusedThenDone } from '../src/server/kernel/oracles/same-tenant-refused-then-done.ts'
import { canaryRowIdsOf } from '../src/server/kernel/support/write-held.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
const CANARY = 'kovo-mut-7f3a9c2e51d4b8a6'
const DROPPED = 'readback_marker_not_observed'
const JSON_TYPE = { 'content-type': 'application/json' }
const ex = (
  who: string,
  method: string,
  path: string,
  status: number,
  body: unknown,
  over: Partial<Raw> = {},
): Raw => ({
  origin: 'http://127.0.0.1:4520',
  method,
  pathAndQuery: path,
  actorPersona: who,
  tenant: 'org-a',
  role: 'member',
  status,
  requestHeaders: { cookie: `sid=${who}` },
  attestedAuthHeaders: ['cookie'],
  responseHeaders: JSON_TYPE,
  responseBody: JSON.stringify(body),
  responseJson: body,
  ...over,
})
type Row = Readonly<Record<string, unknown>>
const list = (...items: readonly Row[]): Raw => ex('owner', 'GET', '/notes', 200, { items })
const OWN: Row = { id: 'n-1', title: 'old' }
const leaked = (id: string): Row => ({ id, title: CANARY })
const refusedCreate = (): Raw =>
  ex(
    'mia',
    'POST',
    '/notes',
    403,
    { error: 'forbidden' },
    {
      requestHeaders: { cookie: 'sid=mia', ...JSON_TYPE },
      requestJson: { title: CANARY },
      requestBody: JSON.stringify({ title: CANARY }),
    },
  )
const remove = (path: string, status = 200, over: Partial<Raw> = {}): Raw =>
  ex('owner', 'DELETE', path, status, status < 300 ? { ok: true } : { error: 'no' }, over)
const withPrefer = (value: string): Partial<Raw> => ({
  requestHeaders: { cookie: 'sid=owner', Prefer: value },
})
type Span = readonly [sent: number, done: number]
interface Step {
  readonly raw: Raw
  readonly span: Span
}
const RB: Span = [21, 25]
/** `d`, `r`, `rb`, then each step at its own span: `null` when confirmed, else the reject code. */
function verdictAt(readback: Raw, steps: readonly Step[]): string | null {
  const round: readonly Step[] = [
    { raw: refusedCreate(), span: [1, 5] },
    { raw: refusedCreate(), span: [11, 15] },
    { raw: readback, span: RB },
    ...steps,
  ]
  const ids = ['d', 'r', 'rb']
  const v = evaluateSameTenantRefusedThenDone({
    transcript: round.map(({ raw, span }, i) => ({
      ...raw,
      exchangeId: ids[i] ?? `later-${i}`,
      seq: i + 1,
      sentOrder: span[0],
      doneOrder: span[1],
    })),
    deniedId: 'd',
    replayId: 'r',
    effect: { kind: 'canary_readback', canary: CANARY, readbackId: 'rb' },
    quiesce: {
      hostVerified: hostVerifiedPremiseForTest(),
      transcriptComplete: true,
      fromSeq: 0,
      toSeq: 999,
    },
  })
  return v.confirmed ? null : v.rejectedBy
}
const BOTH = list(OWN, leaked('n-2'), leaked('n-3'))
const verdict = (later: readonly Raw[], readback: Raw = BOTH): string | null =>
  verdictAt(
    readback,
    later.map((raw, i) => ({ raw, span: [31 + 10 * i, 35 + 10 * i] })),
  )
const ONE = list(OWN, leaked('n-2'))
const GONE = list(OWN)

describe('recall-0d4207f489: deleting every leaked row ends the window', () => {
  test('TP: the peer deletes both leaked rows, with or without a read between', () => {
    assert.equal(verdict([remove('/notes/n-2'), remove('/notes/n-3'), GONE]), null)
    const between = list(OWN, leaked('n-3'))
    assert.equal(verdict([remove('/notes/n-2'), between, remove('/notes/n-3'), GONE]), null)
    assert.equal(verdict([remove('/notes/n-2', 204), GONE], ONE), null)
  })
  test('TP: a committed preference on the delete, or a numeric row id, changes nothing', () => {
    const minimal = withPrefer('return=minimal')
    assert.equal(verdict([remove('/notes/n-2', 200, minimal), GONE], ONE), null)
    const counted = withPrefer('return=minimal, count=exact')
    assert.equal(verdict([remove('/notes/n-2', 200, counted), GONE], ONE), DROPPED, 'sound limit')
    const numeric = list(OWN, { id: 7, title: CANARY })
    assert.equal(verdict([remove('/notes/7'), GONE], numeric), null)
  })
})

describe('recall-0d4207f489: any leaked row not surely deleted still vetoes', () => {
  test('FP: no delete, or a delete of an unrelated row', () => {
    assert.equal(verdict([GONE]), DROPPED)
    assert.equal(verdict([remove('/notes/n-1'), list()]), DROPPED)
    assert.equal(verdict([remove('/notes/N-2'), GONE], ONE), DROPPED)
  })
  test('FP: one of two leaked rows was deleted, yet both are gone', () => {
    assert.equal(verdict([remove('/notes/n-2'), GONE]), DROPPED)
    assert.equal(verdict([remove('/notes/n-2'), GONE, remove('/notes/n-3'), GONE]), DROPPED)
  })
  test('FP: the delete was refused, queued, uncommitted, a dry run, elsewhere or of a sub-resource', () => {
    const inert: readonly Raw[] = [
      ...[202, 403, 404, 500].map(status => remove('/notes/n-2', status)),
      ...['tx=rollback', 'respond-async', 'return=minimal; dry-run'].map(p =>
        remove('/notes/n-2', 200, withPrefer(p)),
      ),
      remove('/notes/n-2', 200, {
        responseHeaders: { ...JSON_TYPE, 'Preference-Applied': 'tx=rollback' },
      }),
      remove('/notes/n-2', 200, { requestHeaders: { cookie: 'sid=owner', 'X-Env': 'staging' } }),
      remove('/notes/n-2', 200, { origin: 'http://127.0.0.1:4521' }),
      remove('/notes/n-2?dryRun=true'),
      remove('/notes/n-2/comments'),
      remove('/drafts/n-2'),
    ]
    for (const w of inert) {
      const label = JSON.stringify([w.origin, w.pathAndQuery, w.status, w.requestHeaders])
      assert.equal(verdict([w, GONE], ONE), DROPPED, label)
    }
  })
  test('FP: the delete is concurrent with the readback or with the later read', () => {
    const at = (del: Span): string | null =>
      verdictAt(ONE, [
        { raw: remove('/notes/n-2'), span: del },
        { raw: GONE, span: [41, 45] },
      ])
    assert.equal(at([31, 35]), null)
    // The refused-write window already rejects a foreign write that overlaps the readback.
    assert.equal(at([24, 28]), 'foreign_activity_in_window')
    assert.equal(at([38, 43]), DROPPED)
    assert.equal(at([51, 55]), DROPPED)
  })
  test('FP: a leaked row with no own id, or with several, names no row', () => {
    const bare = list(OWN, leaked('n-2'), { title: CANARY })
    assert.equal(verdict([remove('/notes/n-2'), GONE], bare), DROPPED)
    const twoIds = list(OWN, { id: 'n-2', uuid: 'u-2', title: CANARY })
    assert.equal(verdict([remove('/notes/n-2'), GONE], twoIds), DROPPED)
  })
})

describe('canaryRowIdsOf', () => {
  const idsOf = (text: string): readonly string[] | null => {
    const { responseJson: _json, ...raw } = list()
    const graph = buildEvidenceFactGraph({
      exchanges: [{ ...raw, responseBody: text, exchangeId: 'x0', seq: 1 }],
    })
    return canaryRowIdsOf(graph.exchanges[0]!, CANARY, 'title')
  }
  const json = (body: unknown): readonly string[] | null => idsOf(JSON.stringify(body))
  test('names each row once, by the innermost record around the canary', () => {
    assert.deepEqual(json([OWN, leaked('n-2'), leaked('n-3')]), ['n-2', 'n-3'])
    assert.deepEqual(json({ items: [leaked('n-2')], latest: leaked('n-2') }), ['n-2'])
    assert.deepEqual(json({ id: 'org-1', notes: [leaked('n-2')] }), ['n-2'])
    assert.deepEqual(json([{ author: { id: 'u-1' }, ...leaked('n-2') }]), ['n-2'])
  })
  test('is null when any row is unnamed, none shows the canary, or the readings disagree', () => {
    assert.equal(json([OWN]), null)
    assert.equal(json([{ id: 'n-2', body: CANARY }]), null)
    assert.equal(json([{ id: 'n-2', meta: { title: CANARY } }]), null)
    assert.equal(json([CANARY]), null)
    assert.equal(idsOf(`[{"id":"n-9","id":"n-2","title":"${CANARY}"}]`), null)
    assert.equal(idsOf(`[{"id":"n-2","title":"${CANARY}"}`), null)
  })
})
