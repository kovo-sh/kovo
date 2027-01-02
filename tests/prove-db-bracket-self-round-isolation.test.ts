/**
 * AKS W1h: a DB bracket is judged without its proof's own earlier round, in every mode (`<5s`, `$0`, pure over the real
 * `HostFactLog`). Round 2 of a proof re-runs round 1 on one live database, so round 1's own claim is no prior write or
 * read of the actor. Each TP twin (the round re-sent the hop) stands beside a clean twin the kernel must still see.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { HostHop, withHostHop } from '../src/server/verify/coding-prove/prove-host-hop.ts'
import {
  DB_OWN_EARLIER_ROUND_SET_ASIDE,
  withoutOwnEarlierRounds,
} from '../src/server/verify/coding-prove/prove-own-earlier-round.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  captureScriptCall,
  stampScriptCall,
} from '../src/server/verify/coding-prove/unsat-callsite-table.ts'

interface Sent {
  readonly who: string
  readonly line: string
  readonly body?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly status?: number
  readonly answer?: string
  readonly answerHeaders?: Readonly<Record<string, string>>
  readonly role?: 'probe'
  /** Sent by the host itself (a control or a peer run), never by the script. */
  readonly byHost?: true
}
type Round = 0 | 1
const JSON_BODY = { 'content-type': 'application/json' }
const DRAWS = ['a3f19c0e7b5d42e8916c3d0a5f7b2e4c', '7be1d24c3896aa01b2c3d4e5f65f0c9a'] as const

/** The earlier hops the bracket of `rounds[1]` is still judged beside, by request line; the counter must agree. */
function kept(...rounds: readonly [readonly Sent[], readonly Sent[]]): readonly string[] {
  const factLog = new HostFactLog()
  const [earlier, round] = rounds.map((sent, r) =>
    sent.map((s, i) => {
      const [method, pathAndQuery] = s.line.split(' ') as [string, string]
      const exchangeId = `r${r}-${i}`
      factLog.recordExchange({
        ...{ exchangeId, method, pathAndQuery, status: s.status ?? 200, actor: s.who },
        ...{ origin: 'https://a.test', requestHeaders: s.headers ?? {} },
        ...{ rawRequestBody: s.body ?? null, rawResponseBody: s.answer ?? '{"ok":true}' },
        responseHeaders: s.answerHeaders ?? {},
      })
      const hop = new HostHop({ kind: 'stamped', sentOrder: 1, doneOrder: 2 }, 'can_be_sent')
      const row = withHostHop({ exchangeId, roleTag: s.role }, hop) as RecordedProveExchange
      if (!s.byHost) stampScriptCall(row, captureScriptCall(kept, 'proof.js', 'kovo.http'))
      return row
    }),
  ) as [RecordedProveExchange[], RecordedProveExchange[]]
  const mintsOf = (plaintext: string) => ({ kind: 'victimCanary' as const, plaintext })
  const state = {
    ...{ exchanges: round, mints: new Map([['m', { handle: 'm', ...mintsOf(DRAWS[1]) }]]) },
    earlierRounds: [{ exchanges: earlier, mints: [mintsOf(DRAWS[0])] }],
  } as unknown as RoundState
  const prior = earlier.map(e => ({ exchangeId: e.exchangeId }) as RawFactExchangeInput)
  let aside = 0
  const left = withoutOwnEarlierRounds(factLog, state, prior, (name, delta = 1) => {
    assert.equal(name, DB_OWN_EARLIER_ROUND_SET_ASIDE)
    aside += delta
  })
  assert.equal(aside, prior.length - left.length, 'the counter names every hop set aside')
  return left.map(p => {
    const fact = factLog.getExchange(p.exchangeId)!
    return `${fact.actor} ${fact.method} ${fact.pathAndQuery}`
  })
}
const both = (of: (i: Round) => readonly Sent[]): readonly string[] => kept(of(0), of(1))

const UUIDS = [
  '5e0b7c21-d9a4-4b6e-8c3f-1a2b3c4d5e6f',
  '7b1c9d42-e6f5-4a80-b3d1-2c4e6a8f0b13',
] as const
const create = (i: Round): Sent => ({
  ...{ who: 'bob', line: 'POST /api/records', status: 201, headers: JSON_BODY },
  ...{ body: JSON.stringify({ title: DRAWS[i] }), answer: JSON.stringify({ id: UUIDS[i] }) },
})
const PROBES = {
  write: { method: 'PATCH', body: '{"status":7}' },
  read: { method: 'GET', body: undefined },
  delete: { method: 'DELETE', body: undefined },
} as const
const probeOf = (mode: keyof typeof PROBES, id: string): Sent => ({
  ...{ who: 'alice', line: `${PROBES[mode].method} /api/records/${id}`, role: 'probe' },
  ...(PROBES[mode].body ? { body: PROBES[mode].body, headers: JSON_BODY } : {}),
})

describe("each mode sets the proof's own earlier round aside, and nothing else", () => {
  for (const mode of ['write', 'read', 'delete'] as const) {
    const line = PROBES[mode].method
    const claim = (i: Round): readonly Sent[] => [create(i), probeOf(mode, UUIDS[i])]

    test(`TP twin (${mode}): the claim re-run on a fresh row leaves no prior hop`, () => {
      assert.deepEqual(both(claim), [])
    })

    test(`TP twin (${mode}): so does the claim re-run on one planted row, host controls included`, () => {
      const host = (who: string, status: number): Sent => {
        const { role: _role, ...sent } = probeOf(mode, UUIDS[0])
        return { ...sent, who, status, byHost: true }
      }
      const round = [host('dave', 401), host('carol', 403), probeOf(mode, UUIDS[0])]
      const peer = { ...host('carol', 200), line: `${line} /api/records/${UUIDS[1]}` }
      assert.deepEqual(
        both(() => [...round, peer]),
        [],
      )
    })

    test(`clean twin (${mode}): the actor's earlier read or write of the row, never re-run, stays`, () => {
      const row = `/api/records/${UUIDS[1]}`
      const read: Sent = { who: 'alice', line: `GET ${row}?view=full` }
      const write: Sent = { who: 'alice', line: `PUT ${row}/members`, body: '{"role":"editor"}' }
      assert.deepEqual(kept([read, write, ...claim(0)], claim(1)), [
        `alice GET ${row}?view=full`,
        `alice PUT ${row}/members`,
      ])
    })

    test(`clean twin (${mode}): the same hop sent only after this round's probe stays`, () => {
      const grant: Sent = { who: 'bob', line: 'POST /api/share', body: '{"with":"alice"}' }
      assert.deepEqual(
        both(i => [...claim(i), grant]),
        ['bob POST /api/share'],
      )
    })
  }

  test('clean twin: a host hop the script itself re-sent only after its probe stays', () => {
    const grant: Sent = { who: 'bob', line: 'POST /api/share', body: '{"with":"alice"}' }
    const claim = (i: Round) => [create(i), probeOf('write', UUIDS[i])]
    const rounds = [
      [...claim(0), { ...grant, byHost: true as const }],
      [...claim(1), grant],
    ] as const
    assert.deepEqual(kept(...rounds), ['bob POST /api/share'])
  })
})

describe('the values a round was issued are paired wherever its app spells them', () => {
  const rows = { first: ['5', '9'], count: ['5', '6'] } as const
  const edit = (id: string): Sent => ({ ...probeOf('write', id) })

  test('TP twin: a count and a row id that shared one number pair each with its own', () => {
    const list = (i: Round): Sent => ({
      ...{ who: 'bob', line: 'GET /api/records', answer: `{"total":${rows.count[i]}}` },
    })
    const made = (i: Round): Sent => ({ ...create(i), answer: `{"id":${rows.first[i]}}` })
    assert.deepEqual(
      both(i => [list(i), made(i), edit(rows.first[i])]),
      [],
    )
  })

  test('clean twin: a share of the planted row 5 stays, whatever 5 became in this round', () => {
    const made = (i: Round): Sent => ({ ...create(i), answer: `{"id":${rows.first[i]}}` })
    const share = (id: string): Sent => ({ who: 'bob', line: `POST /api/records/${id}/share` })
    const left = kept([made(0), share('5'), edit('5')], [made(1), share('9'), edit('5')])
    assert.ok(left.includes('bob POST /api/records/5/share'), left.join())
  })

  test('TP twin: a 64-bit numeral id is paired by its wire text', () => {
    const ids = ['9007199254740993', '9007199254741995'] as const
    const made = (i: Round): Sent => ({ ...create(i), answer: `{"id":${ids[i]}}` })
    assert.deepEqual(
      both(i => [made(i), edit(ids[i])]),
      [],
    )
  })

  test('TP twin: an id a `Location` spells beside a query is paired', () => {
    const made = (i: Round): Sent => ({
      ...{ ...create(i), status: 303, answer: '' },
      answerHeaders: { location: `/records/${UUIDS[i]}?created=1` },
    })
    assert.deepEqual(
      both(i => [made(i), edit(UUIDS[i])]),
      [],
    )
  })
})

describe('a file upload is read whole, its multipart framing aside', () => {
  const BOUNDARIES = [
    '----KovoBoundary0a1b2c3d4e5f6071',
    '----KovoBoundary9f8e7d6c5b4a3928',
  ] as const
  const upload = (i: Round, text: string, answer = '{"ok":true}'): Sent => ({
    ...{ who: 'bob', line: 'POST /api/files', status: 201, answer },
    headers: { 'content-type': `multipart/form-data; boundary=${BOUNDARIES[i]}` },
    body: [
      `--${BOUNDARIES[i]}`,
      'Content-Disposition: form-data; name="file"; filename="scan.txt"',
      'Content-Type: text/plain',
      '',
      text,
      `--${BOUNDARIES[i]}--`,
      '',
    ].join('\r\n'),
  })
  const claim = (i: Round) => [create(i), probeOf('write', UUIDS[i])]

  test('TP twin (create): one upload under two boundaries is one request', () => {
    assert.deepEqual(
      both(i => [upload(i, `page of ${DRAWS[i]}`), ...claim(i)]),
      [],
    )
  })

  test('clean twin: an upload of another file stays', () => {
    const left = kept([upload(0, 'page one'), ...claim(0)], [upload(1, 'page two'), ...claim(1)])
    assert.deepEqual(left, ['bob POST /api/files'])
  })

  test('clean twin: a code of the earlier round this round pasted into its file keeps that hop', () => {
    const invite = (code: string): Sent => ({
      ...{ who: 'bob', line: 'POST /api/invites', status: 201, answer: JSON.stringify({ code }) },
    })
    // One short enough to sit under the opaque-token floor, one of a token's length.
    for (const [old, fresh] of [
      ['4821', '7730'],
      ['8c41f7d2a96b3e05', '1f90be7734ac5d62'],
    ] as const) {
      const sending = (i: Round, code: string) => [
        invite(i === 0 ? old : fresh),
        upload(i, `join with ${code}`),
        ...claim(i),
      ]
      const left = kept(sending(0, old), sending(1, old))
      assert.ok(left.includes('bob POST /api/invites'), left.join())
      const own = kept(sending(0, old), sending(1, fresh))
      assert.deepEqual(own, [], 'TP twin: the code this round was issued')
    }
  })

  test('clean twin: a value only the earlier file held, sent by this round elsewhere, keeps the upload', () => {
    const issue = (i: Round): Sent => ({ ...create(i), answer: `{"id":${['4821', '7730'][i]}}` })
    const probe = probeOf('write', '4821')
    const left = kept(
      [issue(0), upload(0, 'row 4821'), probe],
      [issue(1), upload(1, 'row 7730'), probe],
    )
    assert.ok(left.includes('bob POST /api/files'), left.join())
  })

  test('clean twin: a round that sent a body the host holds only in part sets nothing aside', () => {
    const unread = {
      'bytes no UTF-8 text holds': 'page \ufffd',
      'a NUL byte': 'page \0',
    }
    for (const [why, text] of Object.entries(unread))
      assert.equal(both(i => [upload(i, text), ...claim(i)]).length, 3, why)
  })
})
