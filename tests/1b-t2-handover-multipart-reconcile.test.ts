/**
 * Tier 2 keeps a lead whose foreign-fork evidence only looks like a handover, and never publishes two opposite answers over
 * the same lines unasked (rung 1, `<5s`, `$0`, SYNTHETIC generic app):
 *   1. a date, a name or a phrase that two forks both show is no value handed over; a minted token still is;
 *   2. a multipart form is read part by part: text fields whole, file bytes by search; hashed bytes or a cut body is not read;
 *   3. an acquittal beside a conviction over the same lines is reviewed once more, blind to the disagreement.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { NO_DECLARED_ROUTES } from '../src/server/verify/policy-corroboration/declared-route-words.ts'
import {
  forkScopeClauseOf,
  handedNothingTo,
  NO_OWN_STATE,
} from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import {
  siblingSpanLines,
  symmetricSiblingSpanPoolOf,
} from '../src/server/verify/policy-corroboration/sibling-policy-reopen.ts'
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
const clauseOf = (g: KisFact, read: KisFact) =>
  forkScopeClauseOf(g, [read], NO_DECLARED_ROUTES, NO_OWN_STATE)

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
  test('TP: a date, a name, a short word, a phrase or a small number is none', () => {
    for (const value of [
      ...['2026-01-01', '20260101', '01/01/2026', '12:34:56', 'report-2026-01-01'],
      ...['2026-01-01T10:00:00.000Z', '2026-01-01T10:00:00+02:00', '2026-01-01 12:34:56'],
      ...['alice', 'admin', 'alice42', 'alice.johnson', 'member-account', 'Alice Johnson'],
      ...['Harbour lease draft', '/docs/draft', '1042'],
    ])
      assert.equal(clauseOf(shows(value), sends(value)), null, value)
  })

  test('CLEAN: a minted token is, bare, in a link or inside a message', () => {
    for (const token of TOKENS)
      for (const shown of [token, `https://app-a.test/join/${token}`, `Your code is ${token}.`])
        assert.equal(clauseOf(shows(shown), sends(token)), 'shown_value_presented', shown)
  })

  test('CLEAN: a long run of letters nobody can speak may be a token, wherever the read presents it', () => {
    const presenting = (word: string) => [
      sends(word),
      fact('p', 'fork-b', { path: `/api/${word}/config` }),
    ]
    for (const read of presenting('crmwrkspcs'))
      assert.equal(clauseOf(shows('crmwrkspcs'), read), 'shown_value_presented')
    for (const read of presenting('workspaces'))
      assert.equal(clauseOf(shows('workspaces'), read), null, 'TP: a spoken word is none')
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
    assert.equal(handedNothingTo(g, p, NO_DECLARED_ROUTES, NO_OWN_STATE), false)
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
  const image = 'name="photo"; filename="a.png"\r\nContent-Type: image/png'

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

  test('a file or typed part is searched for the token, bytes and file name alike', () => {
    const typed = 'name="x"\r\nContent-Type: image/png'
    for (const head of [image, typed]) {
      assert.equal(clauseOf(issued, form(title, part(head, 'PNG\uFFFD\0'))), null, `TP: ${head}`)
      const carrying = part(head, 'PNG\uFFFD\0k7Qm2Xv9Rp4L\uFFFD')
      assert.equal(clauseOf(issued, form(title, carrying)), 'shown_value_presented', head)
    }
    const named = part('name="photo"; filename="k7Qm2Xv9Rp4L"', 'PNG')
    assert.equal(clauseOf(issued, form(named)), 'shown_value_presented', 'the file name')
  })

  test('CLEAN: hashed file bytes, undecodable text, a cut or an unrecorded body stay opaque', () => {
    const whole = form(title)
    const cut = { ...whole, requestBody: String(whole.requestBody).slice(0, -12) }
    const { requestBody: _body, ...unrecorded } = whole
    for (const [name, read] of [
      ['a hashed file', form(title, part(image, `[binary sha256:${'a'.repeat(64)} bytes:9]`))],
      [
        'an encoded file',
        form(part(`${image}\r\nContent-Transfer-Encoding: base64`, 'azdRbTJYdjlScDRM')),
      ],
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

  test('TP: the acquittal is reviewed once more and settles on what it then answers', async t => {
    const run = await passOf(t, DOC, {
      a: { route, review: convicting },
      b: { route: HISTORY, review: (_b, nth) => (nth === 1 ? acquitting() : convicting()) },
    })
    assert.deepEqual([run.reviews, run.summary.siblingReopened], [{ a: 1, b: 2 }, 1])
    assert.deepEqual(run.judged.toSorted(), ['a', 'b'])
    // The second case file adds the pooled places alone: nothing says that a sibling disagreed.
    const [first, second] = run.briefs['b']!
    const span = ([path, startLine, endLine]: typeof READ) => ({ path, startLine, endLine })
    const pool = symmetricSiblingSpanPoolOf([[span(READ), span(SCOPED_LIST)]])
    assert.equal(second!.caseFile, [first!.caseFile, ...siblingSpanLines(pool)].join('\n'))
  })

  test('CLEAN: an acquittal that stands is asked no third time, and the conviction was never reopened', async t => {
    const run = await passOf(t, DOC, {
      a: { route, review: convicting },
      b: { route: HISTORY, review: acquitting },
    })
    assert.deepEqual([run.reviews, run.judged], [{ a: 1, b: 2 }, ['a']])
    assert.equal(typeof run.endOf('b')?.acquittalKey, 'string')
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
