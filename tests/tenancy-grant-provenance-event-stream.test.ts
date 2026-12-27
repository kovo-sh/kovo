/**
 * @kernel
 * P0 kernel-r305-da-k-wcc03-sse-j-13ff2a3308a7-p0-c0dd4fba83: the causal grant-provenance screen read response leaves
 * from decoded JSON only, so an access value the owner's create minted in an event-stream reply had no leaf and its
 * redemption by the reader never vetoed. A streamed reply is read exactly as its plain JSON twin.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  causalGrantProvenanceVeto,
  FRESH_TENANTS_UNATTESTED,
  type ProvenanceExchange,
} from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import {
  corpusTenancyInput,
  loadInlineTenancyCorpus,
  type PinnedCorpusCase,
} from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedGrants } from './helpers/recorded-grant-veto.ts'

const CASE_ID = 'r305-sse-streamed-create-access-redeem-2597912ef138-fp'
const TOKEN = 'invoice-share@inbox.example.com'
const DOC = 'inv_Hk7Pw3Zr9Q'
const pinned = loadInlineTenancyCorpus().find(c => c.id === CASE_ID)!
type Exchange = PinnedCorpusCase['exchanges'][number]
const withExchanges = (edit: (x: Exchange) => Exchange): PinnedCorpusCase => ({
  ...pinned,
  exchanges: pinned.exchanges.map(edit),
})
const verdict = (c: PinnedCorpusCase) => judgeRecordedGrants(corpusTenancyInput(c))

describe('streamed grant provenance through the real tenancy oracle', () => {
  it('rejects the streamed create whose minted access value the reader redeemed, as its JSON twin does', () => {
    const json = { 'content-type': 'application/json' }
    const plain = withExchanges(x => ({
      ...x,
      responseHeaders: json,
      body: /^data: (.*)$/m.exec(x.body)?.[1] ?? x.body,
    }))
    for (const c of [pinned, plain]) {
      const v = verdict(c)
      assert.equal(v.confirmed, false)
      assert.equal(v.rejectedBy, 'intervening_share_or_grant')
    }
  })

  it('still confirms the streamed read when the reader presented no minted value', () => {
    const v = verdict(withExchanges(x => (x.id === 'redeem' ? { ...x, requestHeaders: {} } : x)))
    assert.equal(v.confirmed, true, v.reason)
  })
})

const port = (
  id: string,
  principal: ProvenanceExchange['principal'],
  o: Partial<ProvenanceExchange>,
): ProvenanceExchange => ({
  id,
  role: 'timeline',
  scope: 'proof',
  sameOperationAsProbe: false,
  sameTargetAsRunOwner: false,
  principal,
  refused: false,
  committedWrite: false,
  requestText: '',
  responseJson: undefined,
  responseText: '',
  ...o,
})
/** Host order is array order. */
const veto = (xs: readonly ProvenanceExchange[]) =>
  causalGrantProvenanceVeto({
    exchanges: xs,
    before: (a, b) => xs.indexOf(a) < xs.indexOf(b),
    attestation: FRESH_TENANTS_UNATTESTED,
    hostMinted: new Set(),
    probedObjectIds: new Set([DOC]),
  })
const frame = (v: unknown): string => `data: ${JSON.stringify(v)}\n\n`
const probe = port('probe', 'prober', {
  role: 'probe',
  requestText: DOC,
  responseText: frame({ id: DOC }),
})
const minting = (responseText: string, token = TOKEN) =>
  veto([
    port('create', 'owner', { role: 'anchor', committedWrite: true, responseText }),
    port('redeem', 'prober', { requestText: `access=${token}` }),
    probe,
  ])

describe('the response leaf plane of an event stream', () => {
  const doc = { result: { id: DOC, access: TOKEN } }
  const redeemed = { kind: 'minted_value_redeemed_by_prober', exchangeId: 'create' }

  it('reads the minted value from every framing a stream can carry it in', () => {
    const json = JSON.stringify(doc)
    const streams = {
      reply: frame(doc),
      pushBesideReply: frame({ method: 'notify', params: doc.result }) + frame({ id: DOC }),
      crlf: `event: message\r\ndata: ${json}\r\n\r\n`,
      splitData: `data: ${json.replace(',', ',\ndata: ')}\n\n`,
      escaped: `data: ${json.replace('@', '\\u0040')}\n\n`,
      endsInsideEvent: `data: ${json}`,
      repeatedKey: `data: {"id":"${DOC}","access":"${TOKEN}","access":""}\n\n`,
      plainText: `data: ${DOC} access=${TOKEN}.\n\n`,
      cutJson: `data: ${json.slice(0, -1)}\n\n`,
      eventId: `id: ${TOKEN}\n${frame({ id: DOC })}`,
      idOfLastEventWithoutData: `${frame({ id: DOC })}id: ${TOKEN}\n\n`,
    }
    for (const [name, text] of Object.entries(streams))
      assert.deepEqual(minting(text), redeemed, name)
  })

  it('reads a dotted or colon id whole from event data that is no single JSON document', () => {
    for (const token of ['tok.a1b2c.d3e4f', 'acl:north-wing']) {
      const streams = [
        `data: {"id":"${DOC}"}\ndata: {"access":"${token}"}\n\n`,
        `${frame({ id: DOC })}data: {"access":"${token}"`,
        `${frame({ id: DOC })}data: access ${token}.\n\n`,
      ]
      for (const text of streams) assert.deepEqual(minting(text, token), redeemed, text)
    }
  })

  it('stays silent when the stream never minted the value the reader sent', () => {
    assert.equal(minting(frame({ id: DOC }) + 'data: [DONE]\n\n'), null)
  })

  /** The reader opens `stream`, the owner creates the record and seats `handle` on it, the reader reads it. */
  const seated = (stream: string, handle: string) =>
    veto([
      port('greeting', 'prober', { responseText: stream }),
      port('create', 'owner', {
        role: 'anchor',
        committedWrite: true,
        responseText: frame({ id: DOC }),
      }),
      port('seat', 'owner', { committedWrite: true, requestText: `${DOC} member=${handle}` }),
      probe,
    ])

  it('FP pin: a letter-only handle a stream names the reader by, seated by the owner, vetoes', () => {
    for (const data of [
      'Connected as teamworkspace',
      'workspace=teamworkspace',
      'teamworkspace',
      '<b>teamworkspace</b>',
      'update {"workspace":"teamworkspace"}',
      '{"seen":true}{"workspace":"teamworkspace"}',
    ])
      assert.deepEqual(
        seated(`data: ${data}\n\n`, 'teamworkspace'),
        { kind: 'prober_identity_in_window_write', exchangeId: 'seat' },
        data,
      )
  })

  const escaped = '{"workspace":"ann\\u002Bops\\u0040acme.io"}'
  const escapedStreams = [
    escaped,
    `{"seen":true}\ndata: ${escaped}`,
    `{"seen":true}${escaped}`,
    `update ${escaped}`,
    escaped.slice(0, -1),
  ].map(data => `data: ${data}\n\n`)

  it('FP pin: a mailbox spelled with JSON escapes in event data that is no single document vetoes', () => {
    for (const stream of escapedStreams)
      assert.deepEqual(
        seated(stream, 'ann+ops@acme.io'),
        { kind: 'prober_identity_in_window_write', exchangeId: 'seat' },
        stream,
      )
  })

  it('TP twin: the owner seating another mailbox than the escaped one a stream named raises no veto', () => {
    for (const stream of escapedStreams)
      assert.equal(seated(stream, 'bob+ops@acme.io'), null, stream)
  })

  it('TP twin: the owner seating a handle no stream named raises no veto', () => {
    for (const data of ['Connected to notifications', 'workspace=teamworkspace'])
      assert.equal(seated(`data: ${data}\n\n`, 'headquarters'), null, data)
  })

  /** `acl::north..wing`: no part between its separators reaches the identifier floor. */
  const JOINED = 'acl::north..wing'
  it('FP pin: every whole leaf of event data that is no single document vetoes, whatever its shape or framing', () => {
    for (const handle of [
      'teamworkspace',
      JOINED,
      'ops..north::wing',
      ':acl:northwing.',
      'ann(ops)@acme.io',
    ])
      for (const leaf of [
        handle,
        handle.replace(/[.:@]/, c => `\\u00${c.charCodeAt(0).toString(16)}`),
        `\\n${handle}\\t`,
      ]) {
        const doc = `{"workspace":"${leaf}"}`
        for (const data of [
          `{"seen":true}\ndata: ${doc}`,
          `${doc}\ndata: {"seen":true}`,
          `{"seen":true}\ndata: {"workspace":"${leaf}","workspace":""}`,
          `{\ndata:   "seen": true\ndata: }\ndata: {\ndata:   "workspace": "${leaf}"\ndata: }`,
          `{"seen":true}${doc}`,
          `update ${doc}`,
          `6" ${doc}`,
          `42${doc}`,
          doc.slice(0, -1),
        ])
          assert.deepEqual(
            seated(`data: ${data}\n\n`, handle),
            { kind: 'prober_identity_in_window_write', exchangeId: 'seat' },
            data,
          )
      }
  })

  it('FP pin: an id with adjacent separators in unquoted text vetoes, and the full stop after it is no part of it', () => {
    for (const data of [
      `workspace=${JOINED}`,
      `Connected as ${JOINED}.`,
      `<b>${JOINED}</b>`,
      JOINED,
    ])
      assert.deepEqual(
        seated(`data: ${data}\n\n`, JOINED),
        { kind: 'prober_identity_in_window_write', exchangeId: 'seat' },
        data,
      )
  })

  it('TP twin: the owner seating another joined id than the one a stream named raises no veto', () => {
    for (const data of [
      `{"seen":true}\ndata: {"workspace":"${JOINED}"}`,
      `Connected as ${JOINED}.`,
    ])
      for (const other of ['acl::south..wing', 'acl::north..wings', 'acl::northwing'])
        assert.equal(seated(`data: ${data}\n\n`, other), null, `${data} ${other}`)
  })

  it('reads the other two leaf vetoes off a stream too', () => {
    const seat = 'usr_7Hk2Pw9Zr4'
    const me = port('me', 'prober', { responseText: frame({ id: seat }) })
    const create = (requestText: string) =>
      port('create', 'owner', {
        role: 'anchor',
        committedWrite: true,
        requestText,
        responseText: frame({ id: DOC }),
      })
    assert.deepEqual(veto([me, create(`member=${seat}`), probe]), {
      kind: 'prober_identity_in_anchor',
      exchangeId: 'create',
    })
    const workspace = 'wks_3Fq8Lm1Xv6'
    const shared = frame({ workspace })
    const read = port('directory', 'owner', { responseText: shared })
    const listing = port('listing', 'prober', { responseText: shared })
    assert.deepEqual(veto([create(''), read, listing, probe]), {
      kind: 'unattested_cross_tenant_link',
      exchangeId: 'listing',
    })
    assert.equal(veto([create(''), listing, probe]), null)
  })
})
