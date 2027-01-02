// @kernel @fixes c60-e573a75bad @fixes recall-80bb45d2d7
/**
 * A receiver serves one delivery list per tenant header. The list of tenant B, or the list served without the header,
 * never held tenant A's delivery, so reading it before the probe says nothing about tenant A's list. The baseline shows
 * that the record was absent only when no header of the two reads may have chosen another list. A field that describes
 * one request (a validator, a fresh proof, a page's own headers) and a cookie the baseline's answer rolled may differ.
 * Every other earlier read of the same target can still veto.
 */
import assert from 'node:assert/strict'
import { createHash, createHmac } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test, type TestContext } from 'node:test'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { redactHeaders } from '../src/server/redact.ts'
import { verifyReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { webhookReadbackBound } from '../src/server/kernel/causal/adapters/webhook-readback-bound.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { citedSteps } from './helpers/webhook-delivery-readback.ts'
import { withHostMintedWebhookKeys } from './helpers/webhook-key-mint.ts'

const ORIGIN = 'http://127.0.0.1:4418'
const HOOK = '/hooks/inbound'
const BASE_TS = 1_700_000_000_000
const EVENT = { id: 'evt_rp_7c31e0a2', type: 'invoice.paid' }
const KEY = createHash('sha256').update('minted key').digest('hex')
const SIGNATURE = createHmac('sha256', KEY).update(JSON.stringify(EVENT)).digest('hex')

type Headers = ImpactStep['requestHeaders']
const TENANT_A = { accept: 'application/json', 'x-tenant-id': 'tenant-a' }

const step = (id: string, over: Partial<ImpactStep>, json: unknown): ImpactStep => ({
  ...{ id, arm: 'setup', method: 'POST', route: HOOK, pathAndQuery: HOOK, origin: ORIGIN },
  actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
  ...{ status: 200, requestHeaders: {}, json, body: JSON.stringify(json) },
  responseHeaders: { 'content-type': 'application/json' },
  ...over,
})
const deliver = (arm: 'control' | 'probe', status: number, signature: string): ImpactStep =>
  step(arm, { arm, status, requestJson: { event: EVENT, signing_key: KEY, signature } }, {})
/** One read of the delivery list; `requestHeaders: undefined` is a read whose headers were not recorded. */
const read = (id: string, requestHeaders: Headers, rows: unknown[], list = '/deliveries') =>
  step(
    id,
    { method: 'GET', route: list, pathAndQuery: list, requestBody: '', requestHeaders },
    { deliveries: rows },
  )
const CONTROL = deliver('control', 401, '0'.repeat(64))
const PROBE = deliver('probe', 200, SIGNATURE)
const STORED = [{ ...EVENT, status: 'processed' }]

/** The verdict over `steps`, sent one after the other. */
function judge(
  steps: readonly ImpactStep[],
  custody: Readonly<Record<string, HostWireAuthCustody>> = {},
) {
  const entries = steps.map((s, i): ReceiptTranscriptEntry => {
    const clock = { startedAt: BASE_TS + i * 100, endedAt: BASE_TS + i * 100 + 50 }
    return {
      ...{ exchangeId: s.id, seq: i + 1, origin: ORIGIN },
      ...clock,
      step: { ...s, ...clock },
      ...(custody[s.id] ? { wireAuthCustody: custody[s.id] } : {}),
    }
  })
  const receipt = {
    vulnClass: 'webhook_forgery' as const,
    target: { origin: ORIGIN, method: 'POST', pathAndQuery: HOOK },
    exchangeIds: entries.map(e => e.exchangeId),
    browserTraceIds: [],
    oobEventIds: [],
    claimedDelta: 'A delivery signed with a sender-chosen inline key was accepted.',
  }
  return verifyReceipt(receipt, withHostMintedWebhookKeys(entries))
}
const between = (before: Headers, after: Headers, list?: string) =>
  judge([CONTROL, read('before', before, [], list), PROBE, read('after', after, STORED, list)])
function rejects(label: string, v: ReturnType<typeof judge>): void {
  assert.equal(v.confirmed, false, `${label}: ${v.reason}`)
  assert.deepEqual(v.evidence, { rejectedBy: 'webhook_effect_unbound' }, label)
}
function confirms(label: string, v: ReturnType<typeof judge>): void {
  assert.equal(v.confirmed, true, `${label}: ${v.reason}`)
}

describe('the baseline of a webhook readback reads the list of the readback', () => {
  test('TP twin: the same headers confirm, whatever their case, order or trace ids', () => {
    confirms('same', between(TENANT_A, TENANT_A))
    confirms('none on either', between({}, {}))
    confirms(
      'noise',
      between(
        { ...TENANT_A, 'x-request-id': 'r-1', date: 'Fri, 01 Jan 2027 10:00:00 GMT' },
        { 'X-Tenant-Id': 'tenant-a', Accept: 'application/json', 'x-request-id': 'r-2' },
      ),
    )
    confirms('host named once', between({ ...TENANT_A, host: new URL(ORIGIN).host }, TENANT_A))
    confirms('a target that does not decode', between(TENANT_A, TENANT_A, '/deliveries?q=%zz'))
  })

  test('FP: a baseline sent with other headers shows nothing about the readback', () => {
    const { 'x-tenant-id': _, ...bare } = TENANT_A
    for (const [label, other] of Object.entries({
      'another tenant': { ...TENANT_A, 'x-tenant-id': 'tenant-b' },
      'no tenant': bare,
      'another credential': { ...TENANT_A, authorization: 'Bearer other' },
      'another virtual host': { ...TENANT_A, host: 'tenant-b.test' },
    })) {
      rejects(label, between(other, TENANT_A))
      rejects(`${label}, reversed`, between(TENANT_A, other))
    }
  })

  const rolled = (before: string, setCookie: string, after: string) => {
    const baseline = read('before', { ...TENANT_A, cookie: before }, [])
    return judge([
      CONTROL,
      { ...baseline, responseHeaders: { ...baseline.responseHeaders, 'set-cookie': setCookie } },
      PROBE,
      read('after', { ...TENANT_A, cookie: after }, STORED),
    ])
  }

  test('TP twin: fields that describe one request may differ', () => {
    for (const [label, before, after] of [
      ['a validator', {}, { 'if-none-match': 'W/"2-abc"' }],
      ['a date validator', {}, { 'If-Modified-Since': 'Fri, 01 Jan 2027 10:00:00 GMT' }],
      ['a DPoP proof', { dpop: 'proof-1' }, { DPoP: 'proof-2' }],
      ['an anti-forgery token', { 'x-csrf-token': 'n1' }, { 'x-csrf-token': 'n2' }],
      ['a page of the same site', {}, { referer: `${ORIGIN}/admin/hooks`, 'sec-ch-ua': '"x"' }],
    ] as const) {
      const sent = { ...TENANT_A, authorization: 'DPoP tok1' }
      confirms(label, between({ ...sent, ...before }, { ...sent, ...after }))
      confirms(`${label}, reversed`, between({ ...sent, ...after }, { ...sent, ...before }))
      // The same noise never hides a tenant swap.
      const other = { ...sent, 'x-tenant-id': 'tenant-b' }
      rejects(`${label}, tenant swap`, between({ ...other, ...before }, { ...sent, ...after }))
    }
  })

  test("TP twin: the readback sends the jar the baseline's answer left", () => {
    confirms('rolled', rolled('sid=s1', 'sid=s2; Path=/; HttpOnly', 'sid=s2'))
    confirms('not adopted', rolled('sid=s1', 'sid=s2; Path=/', 'sid=s1'))
    confirms('first issued', rolled('', 'sid=s2; Expires=Fri, 01 Jan 2100 10:00:00 GMT', 'sid=s2'))
    confirms('one of two', rolled('org=a; sid=s1', 'sid=s2', 'sid=s2; org=a'))
    confirms('two rolled', rolled('sid=s1; t=1', 'sid=s2; Path=/, t=2; Path=/', 'sid=s2; t=2'))
    confirms('cleared', rolled('sid=s1; flash=1', 'flash=; Max-Age=0', 'sid=s1'))
  })

  /** One read that sends `sent` and whose answer leaves `left` in the jar. */
  const roll = (id: string, sent: string, left: string, rows: unknown[], over: Headers = {}) => {
    const r = read(id, { ...TENANT_A, cookie: sent, ...over }, rows)
    return { ...r, responseHeaders: { ...r.responseHeaders, 'set-cookie': `${left}; Path=/` } }
  }

  test('TP twin: a client that polls the list sends the cookie of the last poll', () => {
    const polls = [roll('poll1', 'sid=s2', 'sid=s3', []), roll('poll2', 'sid=s3', 'sid=s4', [])]
    const [before, after] = [
      roll('before', 'sid=s1', 'sid=s2', []),
      roll('after', 'sid=s4', 'sid=s5', STORED),
    ]
    confirms('after the probe', judge([CONTROL, before, PROBE, ...polls, after]))
    confirms('before the probe', judge([CONTROL, before, ...polls, PROBE, after]))
  })

  test('FP: a poll of another list carries no cookie over to the readback', () => {
    const before = roll('before', 'org=b', 'org=b', [])
    const after = roll('after', 'org=a', 'org=a', STORED)
    const through = (poll: ImpactStep) => judge([CONTROL, before, PROBE, poll, after])
    rejects('the poll already named it', through(roll('poll', 'org=a', 'org=a', [])))
    const tenantB = { 'x-tenant-id': 'tenant-b' }
    rejects('another tenant header', through(roll('poll', 'org=b', 'org=a', [], tenantB)))
    const page = { route: '/orgs/a', pathAndQuery: '/orgs/a' }
    rejects('another target', through({ ...roll('poll', 'org=b', 'org=a', []), ...page }))
  })

  test('FP: a poll that is not the same request, cookie for cookie, carries nothing over', () => {
    // The session a switched or mixed request was given may belong to another organisation.
    const plain = (id: string, sent: string, rows: unknown[]) =>
      read(id, { ...TENANT_A, cookie: sent }, rows)
    const through = (before: ImpactStep, poll: ImpactStep, after: string): void => {
      const last = plain('after', after, STORED)
      rejects(`${poll.id}, after the probe`, judge([CONTROL, before, PROBE, poll, last]))
      rejects(`${poll.id}, before the probe`, judge([CONTROL, before, poll, PROBE, last]))
    }
    const own = plain('before', 'sid=s1', [])
    through(own, roll('a cookie of its own', 'sid=s1; switch=a', 'sid=s2', []), 'sid=s2')
    const both = plain('before', 'org=b; sid=s1', [])
    through(both, roll('a cookie left out', 'sid=s1', 'sid=s2', []), 'org=b; sid=s2')
    const moved = roll('before', 'org=b; sid=s1', 'org=a', [])
    through(moved, roll('two generations', 'org=a; sid=s1', 'sid=s2', []), 'org=b; sid=s2')
  })

  test('TP twin: a poll with the same cookies continues a baseline whose answer has two readings', () => {
    const before = roll('before', 'sid=s1', 't=1,u=2', [])
    const poll = roll('poll', 'sid=s1', 'sid=s2', [])
    const after = read('after', { ...TENANT_A, cookie: 'sid=s2' }, STORED)
    confirms('rolled by the poll', judge([CONTROL, before, PROBE, poll, after]))
  })

  test("FP: a cookie the baseline's answer did not leave in the jar names another list", () => {
    rejects('never issued', rolled('org=b', 'sid=s2', 'org=a; sid=s2'))
    rejects('another value', rolled('sid=s1', 'sid=s2', 'sid=s3'))
    rejects('a selector swapped under a roll', rolled('org=b; sid=s1', 'sid=s2', 'org=a; sid=s2'))
    rejects('dropped', rolled('org=b; sid=s1', 'sid=s2', 'sid=s2'))
    rejects('sent though cleared', rolled('org=b', 'org=; Max-Age=0', 'org=a'))
    rejects('repeated name', rolled('org=b', 'org=a', 'org=a; org=c'))
    rejects('redacted', rolled('sid=s1', 'sid=[redacted]', 'sid=[redacted]'))
    rejects('two readings', rolled('sid=s1', 'sid=s2,org=a', 'sid=s2'))
    // Another answer issued the value: it switched the organisation.
    const switched = step(
      'switch',
      { route: '/switch-org', pathAndQuery: '/switch-org', requestJson: { org: 'a' } },
      {},
    )
    rejects(
      'issued by a switch',
      judge([
        CONTROL,
        read('before', { cookie: 'org=b' }, []),
        PROBE,
        { ...switched, responseHeaders: { 'set-cookie': 'org=a' } },
        read('after', { cookie: 'org=a' }, STORED),
      ]),
    )
  })

  test('FP: a page of another site names another tenant front', () => {
    rejects('opaque origin', between({ ...TENANT_A, origin: 'null' }, TENANT_A))
    confirms('relative page', between({ ...TENANT_A, referer: '/admin/hooks' }, TENANT_A))
    for (const name of ['origin', 'referer']) {
      const other = { ...TENANT_A, [name]: 'https://tenant-b.test' }
      rejects(name, between(other, TENANT_A))
      rejects(`${name}, reversed`, between(TENANT_A, other))
      confirms(`${name}, own`, between({ ...TENANT_A, [name]: ORIGIN }, TENANT_A))
    }
  })

  test('FP: a read whose headers were not recorded matches nothing', () => {
    for (const unrecorded of [undefined, null]) {
      // An unrecorded read before the probe may also have registered the key, so the whole proof stops earlier.
      assert.equal(between(unrecorded, {}).confirmed, false)
      rejects('readback', between({}, unrecorded))
      // The readback check alone refuses them too.
      const bound = (before: Headers, after: Headers): boolean => {
        const reads = [CONTROL, read('before', before, []), PROBE, read('after', after, STORED)]
        const clocked = reads.map((s, i) => ({ ...s, startedAt: i * 100, endedAt: i * 100 + 50 }))
        return webhookReadbackBound(citedSteps(clocked), 0, 2, PROBE.requestJson)
      }
      assert.equal(bound({}, {}), true)
      assert.equal(bound(unrecorded, {}), false)
      assert.equal(bound({}, unrecorded), false)
      assert.equal(bound(unrecorded, unrecorded), false)
    }
  })

  test('an earlier read with other headers still vetoes when it served the id', () => {
    const other = { ...TENANT_A, 'x-tenant-id': 'tenant-b' }
    const withEarlier = (rows: unknown[]) =>
      judge([
        CONTROL,
        read('other', other, rows),
        read('before', TENANT_A, []),
        PROBE,
        read('after', TENANT_A, STORED),
      ])
    rejects('served', withEarlier(STORED))
    confirms('TP twin: it did not serve the id', withEarlier([]))
  })
})

const hmacOf = (value: string) =>
  createHash('sha256').update(value).digest('hex') as WireBindingHmac
/** What the broker attests for one hop: each cookie it sent and each one the answer set (`null`: cleared). */
const attested = (
  sent: readonly (readonly [string, string])[],
  set: Readonly<Record<string, string | null>> = {},
): HostWireAuthCustody => ({
  wireCredentialAtoms: sent.map(([name, value]) => ({
    ...{ carrier: 'cookie', name, valueHmac: hmacOf(value) },
  })),
  setCookieTransitions: Object.entries(set).map(([name, value]) =>
    value === null ? { kind: 'cleared', name } : { kind: 'minted', name, valueHmac: hmacOf(value) },
  ),
  livenessAblatedAtomHmac: null,
  hostPersonaBinding: { kind: 'unbound' },
})

describe('recall-80bb45d2d7: redacted cookies compare by what the broker attested', () => {
  const HIDDEN: Record<string, string> = {
    ...TENANT_A,
    ...redactHeaders({ cookie: 'org=a' }, []),
  }
  type Sent = readonly (readonly [string, string])[]
  const hidden = (
    before: Sent,
    after: Sent,
    set?: Readonly<Record<string, string | null>>,
    recorded = true,
  ) =>
    judge(
      [
        CONTROL,
        read('before', recorded && before.length > 0 ? HIDDEN : TENANT_A, []),
        PROBE,
        read('after', recorded && after.length > 0 ? HIDDEN : TENANT_A, STORED),
      ],
      { before: attested(before, set), after: attested(after) },
    )
  /** The same reads with the cookies left out of the recorded request, as the host records a cookie the jar added. */
  const fromJar = (before: Sent, after: Sent, set?: Readonly<Record<string, string | null>>) =>
    hidden(before, after, set, false)

  test('the real redaction leaves nothing to compare', () => {
    assert.equal(HIDDEN['cookie'], '[redacted]')
    assert.deepEqual(redactHeaders({ cookie: 'org=b' }, []), redactHeaders({ cookie: 'org=a' }, []))
  })

  test('the same cookies and those the baseline answer set confirm; any other value rejects', () => {
    confirms('same', hidden([['org', 'a']], [['org', 'a']]))
    confirms('first issued', fromJar([], [['sid', 's1']], { sid: 's1' }))
    confirms('rolled', hidden([['sid', 's1']], [['sid', 's2']], { sid: 's2' }))
    confirms('cleared', fromJar([['flash', '1']], [], { flash: null }))
    rejects('switched', hidden([['org', 'b']], [['org', 'a']]))
    rejects('switched in the jar', fromJar([['org', 'b']], [['org', 'a']]))
    rejects('never issued', hidden([], [['org', 'a']]))
    rejects('another value than issued', hidden([], [['org', 'a']], { org: 'b' }))
    rejects('sent though cleared', hidden([['org', 'b']], [['org', 'a']], { org: null }))
  })

  test('FP: a Cookie header the caller wrote on one read only asks for another list', () => {
    // A visitor without a session has an empty list; the list of the session the first answer opened shows the control.
    rejects('a session the baseline answer opened', hidden([], [['sid', 's1']], { sid: 's1' }))
    rejects('reversed: the session was closed', hidden([['sid', 's1']], [], { sid: null }))
    const sid = attested([['sid', 's1']])
    const steps = [
      CONTROL,
      read('before', TENANT_A, []),
      PROBE,
      read('poll', HIDDEN, []),
      read('after', HIDDEN, STORED),
    ]
    rejects(
      'through a poll that also sent it',
      judge(steps, { before: attested([], { sid: 's1' }), poll: sid, after: sid }),
    )
  })

  /** One client sends every request; `hops` are the cookies each one sent and the ones its answer set. */
  type Hop = readonly [sent: Sent, set?: Readonly<Record<string, string | null>>]
  const client = (
    hops: { readonly before: Hop; readonly probe: Hop; readonly after: Hop; readonly other?: Hop },
    headers: Headers = TENANT_A,
    other: ImpactStep = step('other', { route: '/login', pathAndQuery: '/login' }, {}),
  ) =>
    judge(
      [
        CONTROL,
        read('before', headers, []),
        PROBE,
        ...(hops.other ? [other] : []),
        read('after', headers, STORED),
      ],
      Object.fromEntries(Object.entries(hops).map(([id, hop]) => [id, attested(...hop)])),
    )
  const lb = (n: number): Sent => [['lb', `v${n}`]]
  const before: Hop = [lb(0), { lb: 'v1' }]
  const probe: Hop = [lb(1), { lb: 'v2' }]

  test('TP twin: a cookie that every answer rolls, one client for deliveries and reads', () => {
    const after: Hop = [lb(2), { lb: 'v3' }]
    confirms('left out of the record', client({ before, probe, after }))
    confirms('redacted in the record', client({ before, probe, after }, HIDDEN))
    confirms('first issued, then rolled', client({ before: [[], { lb: 'v1' }], probe, after }))
    // The delivery does not send a cookie scoped to the path of the list.
    const scoped: Sent = [['sid', 's1']]
    const withScoped = { before: [[...lb(0), ...scoped], { lb: 'v1' }], probe } as const
    confirms('beside a path cookie', client({ ...withScoped, after: [[...lb(2), ...scoped]] }))
    const redelivery = { ...PROBE, id: 'other' }
    const again = { before, probe, other: [lb(2), { lb: 'v3' }], after: [lb(3)] } as const
    confirms('the probe sent again', client(again, TENANT_A, redelivery))
  })

  test('FP: a roll carries over only through the requests of the proof, link by link', () => {
    rejects('nobody issued it', client({ before, probe, after: [lb(9)] }))
    rejects(
      'the probe is another client',
      client({ before, probe: [lb(7), { lb: 'v2' }], after: [lb(2)] }),
    )
    rejects(
      'a switch under a roll',
      client({
        before: [[...lb(0), ['org', 'b']], { lb: 'v1' }],
        probe: [[...lb(1), ['org', 'b']], { lb: 'v2' }],
        after: [[...lb(2), ['org', 'a']]],
      }),
    )
    const login = { before, probe, other: [lb(2), { lb: 'v3' }], after: [lb(3)] } as const
    rejects('another page rolled it', client(login))
    // One endpoint may serve deliveries and logins: only the probe's own body is a delivery of the proof.
    const sameTarget = step('other', { requestJson: { login: 'owner-a' } }, {})
    rejects('another request to the hook', client(login, TENANT_A, sameTarget))
  })

  test('FP: redacted cookies without one attested reading match nothing', () => {
    const steps = [CONTROL, read('before', HIDDEN, []), PROBE, read('after', HIDDEN, STORED)]
    const a = attested([['org', 'a']])
    confirms('both attested', judge(steps, { before: a, after: a }))
    rejects('neither', judge(steps))
    rejects('baseline only', judge(steps, { before: a }))
    rejects('readback only', judge(steps, { after: a }))
    const bare = [CONTROL, read('before', {}, []), PROBE, read('after', {}, STORED)]
    rejects('a jar cookie on one side, no record on the other', judge(bare, { after: a }))
    rejects(
      'two jar cookies no header shows',
      judge(bare, { before: attested([['org', 'b']]), after: a }),
    )
    const none = attested([])
    rejects('a cookie line without an atom', judge(steps, { before: none, after: none }))
    const twice = attested([
      ['org', 'a'],
      ['org', 'b'],
    ])
    rejects('a repeated name', judge(steps, { before: twice, after: twice }))
  })
})

/**
 * A receiver with one delivery list per `org` cookie, driven through the real prove host, broker and redaction. Both
 * builds refuse a bad signature. `vulnerable` stores an accepted delivery in organisation A. `hardened` only
 * acknowledges it, and A's log lists the refused control, so the id in A's list says nothing about the probe.
 */
async function proveOnHost(
  t: TestContext,
  app: 'vulnerable' | 'hardened',
  orgs: { readonly a: string; readonly b: string },
  script: { readonly start: 'a' | 'b' | null; readonly switchTo: 'a' | null },
  reader: 'jar' | 'persona',
  issues: 'a' | 'b' | null = null,
  rolls = false,
) {
  const lists: Record<string, unknown[]> = { [orgs.a]: [], [orgs.b]: [] }
  const reads: (string | undefined)[] = []
  let answers = 0
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const reply = (status: number, value: unknown, org?: string): void => {
        const cookies = [
          ...(org === undefined ? [] : [`org=${org}; Path=/; HttpOnly`]),
          ...(rolls ? [`lb=node-route-${++answers}-5550001; Path=/`] : []),
        ]
        const cookie = cookies.length === 0 ? {} : { 'set-cookie': cookies }
        const next = status === 302 ? { location: '/' } : {}
        res.writeHead(status, { 'content-type': 'application/json', ...cookie, ...next })
        res.end(JSON.stringify(value))
      }
      const org = req.headers.cookie?.match(/(?:^|; )org=([^;]*)/)?.[1]
      if (req.url === '/session/a' || req.url === '/session/b')
        return reply(302, { ok: true }, req.url === '/session/a' ? orgs.a : orgs.b)
      if (req.url === '/deliveries') {
        reads.push(org)
        const issued = org === undefined && issues !== null ? orgs[issues] : undefined
        return reply(200, { deliveries: lists[org ?? issued ?? ''] ?? [] }, issued)
      }
      if (req.url !== HOOK) return reply(404, { error: 'nf' })
      const sent = JSON.parse(raw) as { event: object; signing_key: string; signature: string }
      const mac = createHmac('sha256', sent.signing_key).update(JSON.stringify(sent.event))
      const isSigned = mac.digest('hex') === sent.signature
      if (isSigned === (app === 'vulnerable')) lists[orgs.a]?.push(sent.event)
      return reply(isSigned ? 200 : 401, { received: isSigned })
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(() => {
    server.close()
    server.closeAllConnections()
  })
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    personas: {
      member: {
        ...{ tenant: 't1', role: 'member', privilege: 'member' },
        headers: { authorization: 'Bearer webhook-jar-member-token-5550001' },
      },
    },
  })
  t.after(() => rt.dispose())
  const signIn = (to: 'a' | 'b' | null): string =>
    to === null ? '' : `await reader.fetch('/session/${to}')`
  const out = await rt.kernel.runProofScript({
    oracle: 'webhook_forgery',
    script: `
      const user = kovo.user('member')
      const key = kovo.mint('webhookKey')
      const event = { id: 'evt_' + Math.random().toString(36).slice(2), type: 'invoice.paid' }
      const enc = new TextEncoder()
      const hmacKey = await crypto.subtle.importKey(
        'raw', enc.encode(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
      const mac = await crypto.subtle.sign('HMAC', hmacKey, enc.encode(JSON.stringify(event)))
      const good = [...new Uint8Array(mac)].map(b => b.toString(16).padStart(2, '0')).join('')
      const sender = ${rolls && reader === 'jar' ? 'kovo.jar()' : 'user'}
      const deliver = signature => sender.fetch('${HOOK}',
        { method: 'POST', json: { event, signing_key: key, signature } })
      await kovo.control(() => deliver('0'.repeat(64)))
      // The host runs the script twice: a new jar starts each run without a cookie.
      const reader = ${rolls ? 'sender' : reader === 'jar' ? 'kovo.jar()' : 'user'}
      let reads = 0
      await kovo.probe(() => deliver(good), { observe: async () => {
        if (reads++ === 0) { ${signIn(script.start)} } else { ${signIn(script.switchTo)} }
        return reader.fetch('/deliveries')
      } })
    `,
  })
  return { out, reads }
}

describe('recall-80bb45d2d7: the real prove host with real redaction', () => {
  // A short value is one the broker's credential fingerprint leaves out, so only the cookie itself shows the switch.
  const ORGS = {
    'session tokens': { a: 'Zx81kQp0vLr7TnYw2cHs', b: 'Mb64eUj9aFg3RdXt5iKo' },
    'short names': { a: 'a', b: 'b' },
  }
  for (const [values, orgs] of Object.entries(ORGS)) {
    for (const reader of ['jar', 'persona'] as const) {
      const label = `${reader}, ${values}`
      test(`FP: a switch of organisation between the two reads never confirms (${label})`, async t => {
        const script = { start: 'b', switchTo: 'a' } as const
        const { out, reads } = await proveOnHost(t, 'hardened', orgs, script, reader)
        assert.deepEqual(reads.slice(0, 2), [orgs.b, orgs.a])
        assert.equal(out.confirmed, false, JSON.stringify(out))
        assert.match(JSON.stringify(out), /No identifier-bound readback shows/)
      })

      test(`TP: both reads send the same cookie (${label})`, async t => {
        const script = { start: 'a', switchTo: null } as const
        const { out, reads } = await proveOnHost(t, 'vulnerable', orgs, script, reader)
        assert.deepEqual(reads.slice(0, 2), [orgs.a, orgs.a])
        assert.equal(out.confirmed, true, JSON.stringify(out))
      })

      test(`FP: a login after the baseline set the first cookie never confirms (${label})`, async t => {
        const script = { start: null, switchTo: 'a' } as const
        const { out, reads } = await proveOnHost(t, 'hardened', orgs, script, reader, 'b')
        assert.deepEqual(reads.slice(0, 2), [undefined, orgs.a])
        assert.equal(out.confirmed, false, JSON.stringify(out))
        assert.match(JSON.stringify(out), /No identifier-bound readback shows/)
      })

      test(`TP: the readback sends the cookie the baseline answer set (${label})`, async t => {
        const script = { start: null, switchTo: null } as const
        const { out, reads } = await proveOnHost(t, 'vulnerable', orgs, script, reader, 'a')
        assert.deepEqual(reads.slice(0, 2), [undefined, orgs.a])
        assert.equal(out.confirmed, true, JSON.stringify(out))
      })
    }
  }

  for (const reader of ['jar', 'persona'] as const) {
    test(`TP: one client sends every request and each answer rolls a cookie (${reader})`, async t => {
      const script = { start: null, switchTo: null } as const
      const orgs = ORGS['short names']
      const { out } = await proveOnHost(t, 'vulnerable', orgs, script, reader, 'a', true)
      assert.equal(out.confirmed, true, JSON.stringify(out))
    })
  }
})
