/**
 * Tier 2 keeps a lead whose foreign-fork evidence only looks like a handover, and never publishes two opposite answers over
 * the same lines unasked (rung 1, `<5s`, `$0`, SYNTHETIC generic app):
 *   1. a date, a name or a plain word that two forks both show is no value handed over; a minted token still is;
 *   2. a multipart form of text fields is read whole; a file part, binary bytes or a cut body is not;
 *   3. a conviction and an acquittal that read the same lines are each reviewed once more, blind to the disagreement.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { NO_DECLARED_ROUTES } from '../src/server/verify/policy-corroboration/declared-route-words.ts'
import {
  forkScopeClauseOf,
  handedNothingTo,
} from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import { siblingSpanLines } from '../src/server/verify/policy-corroboration/sibling-policy-reopen.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  acquits,
  AUTHZ,
  convicts,
  DOC,
  HISTORY,
  passOf,
  READ,
  route,
  SCOPED_LIST,
  undecided,
} from './helpers/sibling-review-pass.ts'

const fact = (exchangeId: string, forkId: string, over: Partial<KisFact>): KisFact => ({
  ...{ exchangeId, seq: null, origin: 'https://app-a.test', method: 'GET', path: '/api/notes' },
  ...{ status: 200, stateUniverse: { kind: 'fork', forkId }, requestHeaders: {} },
  ...{ actorPersona: 'member', actorTenant: 'org-a', isAnonymous: false },
  ...over,
})
const shows = (value: unknown, forkId = 'fork-a'): KisFact =>
  fact('g', forkId, { responseBody: JSON.stringify({ value }) })
const sends = (value: string): KisFact => fact('p', 'fork-b', { query: { q: value } })
const clauseOf = (g: KisFact, read: KisFact) => forkScopeClauseOf(g, [read], NO_DECLARED_ROUTES)

const TOKENS = [
  'k7Qm2Xv9Rp4L',
  'xkqvbnmwzrtp',
  'xkqvbmzt',
  'ZQ81x',
  'ZQ81',
  'tok.qz81.sig',
  '482913',
]

describe('1. a value handed from one fork to another', () => {
  test('TP: a date, a name, a plain word or a small number is none', () => {
    for (const value of [
      ...['2026-01-01', '20260101', '01/01/2026', '12:34:56', 'report-2026-01-01'],
      ...['2026-01-01T10:00:00.000Z', '2026-01-01T10:00:00+02:00', '2026-01-01 12:34:56'],
      ...['alice', 'admin', 'alice42', 'alice.johnson', 'member-account', 'Alice Johnson'],
      ...['documentation', 'administrator', 'Harbour lease draft', '/docs/settings', '1042'],
    ])
      assert.equal(clauseOf(shows(value), sends(value)), null, value)
  })

  test('CLEAN: a minted token is, bare, in a link or inside a message', () => {
    for (const token of TOKENS)
      for (const shown of [token, `https://app-a.test/join/${token}`, `Your code is ${token}.`])
        assert.equal(clauseOf(shows(shown), sends(token)), 'shown_value_presented', shown)
  })

  test('CLEAN: an answer that hides a value, or that nobody can read, still counts', () => {
    const plain = sends('alice')
    assert.equal(clauseOf(shows('[redacted]'), plain), 'hidden_value_shown')
    assert.equal(
      clauseOf(
        fact('g', 'fork-a', { responseBinary: { bodyBase64: 'AAEC', truncated: false } }),
        plain,
      ),
      'unreadable_answer',
    )
  })

  test('CLEAN: on one fork a plain value still ties two exchanges', () => {
    const [g, p] = [shows('alice42', 'fork-b'), sends('alice42')]
    assert.equal(handedNothingTo(g, p, NO_DECLARED_ROUTES), false)
    assert.equal(clauseOf(g, p), 'same_fork')
  })
})

describe('2. a multipart form', () => {
  const BOUNDARY = 'form-7d42b'
  const part = (head: string, value: string): string =>
    `--${BOUNDARY}\r\nContent-Disposition: form-data; ${head}\r\n\r\n${value}\r\n`
  const form = (...parts: string[]): KisFact =>
    fact('p', 'fork-b', {
      method: 'POST',
      requestHeaders: { 'content-type': `multipart/form-data; boundary=${BOUNDARY}` },
      requestBody: `${parts.join('')}--${BOUNDARY}--\r\n`,
    })
  const issued = shows('k7Qm2Xv9Rp4L')
  const title = part('name="title"', 'Plan für alice')

  test('TP: text fields that present no token are read whole', () => {
    assert.equal(clauseOf(issued, form(title, part('name="due"', '2026-01-01'))), null)
    assert.equal(clauseOf(issued, form(part('name="meta"', '{"title":"Plan"}'))), null)
  })

  test('CLEAN: a token in a text field counts, also inside a JSON one', () => {
    for (const value of ['k7Qm2Xv9Rp4L', '{"invite":"k7Qm2Xv9Rp4L"}'])
      assert.equal(
        clauseOf(issued, form(title, part('name="invite"', value))),
        'shown_value_presented',
      )
  })

  test('CLEAN: a file part, binary bytes, a cut or an unrecorded body stay opaque', () => {
    const image = 'name="photo"; filename="a.png"\r\nContent-Type: image/png'
    const whole = form(title)
    const cut = { ...whole, requestBody: String(whole.requestBody).slice(0, -12) }
    const { requestBody: _body, ...unrecorded } = whole
    for (const [name, read] of [
      ['a file', form(title, part(image, 'PNG'))],
      ['a typed part without a file name', form(part('name="x"\r\nContent-Type: image/png', 'P'))],
      ['undecodable bytes', form(part('name="x"', '��'))],
      ['a cut body', cut],
      ['an unrecorded body', unrecorded],
    ] as const)
      assert.equal(clauseOf(issued, read), 'unreadable_read', name)
  })
})

describe('3. opposite answers over the same lines', () => {
  const RESTRICTED = 'same_entity_read_restricted'
  const convicting = () => convicts(RESTRICTED, READ, SCOPED_LIST)
  const acquitting = () => acquits(READ, SCOPED_LIST)

  test('TP: both are reviewed once more and settle on what they then answer', async t => {
    const run = await passOf(t, DOC, {
      a: { route, review: convicting },
      b: { route: HISTORY, review: (_b, nth) => (nth === 1 ? acquitting() : convicting()) },
    })
    assert.deepEqual([run.reviews, run.summary.siblingReopened], [{ a: 2, b: 2 }, 2])
    assert.deepEqual(run.judged.toSorted(), ['a', 'b'])
    // The second case file adds the pooled places alone, the same for both: nothing says that a sibling disagreed.
    const added = ['a', 'b'].map(id => {
      const [first, second] = run.briefs[id]!
      assert.ok(second!.caseFile.startsWith(first!.caseFile))
      return second!.caseFile.slice(first!.caseFile.length + 1)
    })
    const span = ([path, startLine, endLine]: typeof READ) => ({ path, startLine, endLine })
    const pool = [span(SCOPED_LIST), span(READ)] as unknown as Parameters<
      typeof siblingSpanLines
    >[0]
    const section = siblingSpanLines(pool).join('\n')
    assert.deepEqual(added, [section, section])
  })

  test('CLEAN: a reconciled acquittal withdraws the conviction', async t => {
    const run = await passOf(t, DOC, {
      a: { route, review: (_b, nth) => (nth === 1 ? convicting() : acquitting()) },
      b: { route: HISTORY, review: acquitting },
    })
    assert.deepEqual([run.reviews, run.judged], [{ a: 2, b: 2 }, []])
  })

  test('CLEAN: agreeing, undecided and unrelated siblings are not asked again', async t => {
    const other = '/api/members/:id'
    for (const [name, a, b, at] of [
      ['two convictions', convicting, convicting, HISTORY],
      ['two acquittals', acquitting, acquitting, HISTORY],
      ['an undecided one', convicting, () => undecided(READ, SCOPED_LIST), HISTORY],
      ['another resource', convicting, acquitting, other],
      ['another resource and other lines', convicting, () => acquits(AUTHZ), other],
    ] as const) {
      const run = await passOf(t, DOC, { a: { route, review: a }, b: { route: at, review: b } })
      assert.equal(run.summary.siblingReopened, 0, name)
    }
  })
})
