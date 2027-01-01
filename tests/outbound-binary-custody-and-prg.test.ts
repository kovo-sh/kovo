// @kernel
/**
 * Out-of-band readback: binary custody and redirected control twins.
 *   1. corpus pins through the real producer and `evaluateCausalProof`: a secret read back from a binary response confirms
 *      whatever unrelated bytes the round also recorded, and a ledger row that carries held bytes credits nothing;
 *   2. an inert twin answered by a same-origin `302` / `303` counts only when the probe was answered so too, the last
 *      `afterRead` shows the broker's secret and the control token never fired;
 *   3. the real prove host over loopback: a form app that redirects every import and serves a binary download confirms,
 *      its clean twin does not.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import { gzipSync } from 'node:zlib'
import { labEgressPreambleHeaderLine } from '../src/server/boundary/transport/canary-broker-egress-capture.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import {
  octetFaithfulResponseBody,
  responseBinaryCustodyOf,
} from '../src/server/boundary/transport/broker-response-custody.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  attestOobExternalBase,
  type OobBrokerReceipt,
} from '../src/server/kernel/causal/adapters/oob-boundary-tier.ts'
import type { FactBinaryCustody } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import '../src/server/storage/oob-relay.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { bindBrokerOobCustody } from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import {
  brokerCanaryOf,
  buildOobCustodyCausalRequest,
  settleOobCustodyCausal,
} from '../src/server/verify/coding-prove/prove-causal-oob-producer.ts'
import {
  bindRecordedEvidence,
  createProveHostFactLog,
  createProveHostKernel,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import type { CodingProveHostOptions } from '../src/server/verify/coding-prove/prove-host.ts'
import { writerPrivilegeOf } from '../src/server/verify/coding-prove/oob/causal-assembly.ts'
import { brokerArmIdentityOf } from './helpers/broker-arm-identity.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const RUN = 'run-cc0405-c2'
const ORIGIN = 'http://app-a.test'
const PROBE = 'kovo-canary-5e0c3a9b7d1f2468ace013579bdf2468'
const CONTROL = 'kovo-canary-0f1e2d3c4b5a69788796a5b4c3d2e1f0'
const SECRET = 'a3f1c9e07b2d4f6a8c1e3b5d7f9a0c2e'
const LIVE_URL = `http://collector.test/r/${PROBE}.json`
const INERT_URL = `https://${CONTROL}.invalid/`
const HIT_AT = 2005
const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')

/** One answer: text, or bytes as the broker holds them (the fact log then spells each non-text octet `?`). */
interface Answer {
  readonly status?: number
  readonly body?: string | Buffer
  readonly cut?: true
  readonly headers?: Readonly<Record<string, string>>
  /** Method of a readback (default `GET`). */
  readonly method?: string
  /** A header the request itself carries. */
  readonly sent?: Readonly<Record<string, string>>
}
/** A binary download that holds `text` verbatim between bytes no text spells. */
const blob = (text: string): Buffer =>
  Buffer.concat([Buffer.from([0x00, 0xff, 0xfe, 0x01]), Buffer.from(text), Buffer.from([0xff, 0])])
const redirect = (location: string, status = 303): Answer => ({
  status,
  body: '',
  headers: { location },
})

interface Round {
  readonly control?: Answer
  /** A readback between the control and the probe. */
  readonly controlRead?: Answer
  readonly probe?: Answer
  /** The probe's `afterRead` readbacks, in order. */
  readonly afterRead?: readonly Answer[]
  /** An untagged exchange after the probe. */
  readonly later?: Answer
  readonly controlUrl?: string
  readonly controlFired?: true
  /** Another user's trigger fires what the control and the probe stored. */
  readonly stored?: true
  /** The target also reached the metadata sentinel inside the probe window. */
  readonly imds?: true
  /** The ledger rows carry every held byte: what the kernel does with bytes no text spells. */
  readonly raw?: true
  /** A poll sent before the probe (`ms`: in its own millisecond, or earlier) and answered while the probe was open. */
  readonly inFlight?: { readonly answer: Answer; readonly ms: number }
  /** The readback before the probe was sent in the probe's own millisecond (host order still puts it first). */
  readonly sameMs?: true
  /** What the broker's readback receipt says instead. */
  readonly receipt?: Partial<OobBrokerReceipt>
  /** The callback base is publicly routable. */
  readonly publicBase?: true
}
const served: Answer = { body: '{"ok":true}' }
const echoed: Answer = { body: JSON.stringify({ ok: true, preview: SECRET }) }

/** `confirmed`, or `<reject code>:<reason>` of the round through the producer and the kernel. */
function judge(o: Round): string {
  const log = new HostFactLog()
  const held = new Map<string, FactBinaryCustody>()
  const record = (
    id: string,
    at: number,
    url: string | null,
    a: Answer,
    trigger?: 'trigger',
    sentAt = at,
    durationMs = sentAt === at ? 10 : 0,
  ): void => {
    const actor = trigger ? 'bob' : 'alice'
    const bytes = Buffer.isBuffer(a.body) ? a.body : null
    if (bytes) held.set(id, { bodyBase64: bytes.toString('base64'), truncated: a.cut === true })
    const type = bytes ? 'application/octet-stream' : 'application/json'
    log.recordExchange({
      exchangeId: id,
      seq: at,
      origin: ORIGIN,
      method: a.method ?? (trigger || url !== null ? 'POST' : 'GET'),
      pathAndQuery: trigger ? '/sync' : url === null ? '/imports/7' : '/imports',
      status: a.status ?? 200,
      actor,
      actorRole: 'member',
      requestHeaders: { 'content-type': 'application/json', cookie: `sid=${actor}`, ...a.sent },
      rawRequestBody: trigger ? '{}' : url === null ? null : JSON.stringify({ url }),
      responseHeaders: { 'content-type': type, ...a.headers },
      rawResponseBody: bytes
        ? octetFaithfulResponseBody({ rawResponseBodyBase64: bytes.toString('base64') })
        : ((a.body as string | undefined) ?? ''),
      startedAt: sentAt,
      durationMs,
      armIdentity: brokerArmIdentityOf(actor),
    })
  }
  record('control', 1000, o.controlUrl ?? INERT_URL, o.control ?? served)
  if (o.controlRead)
    record('control-read', 1100, null, o.controlRead, undefined, o.sameMs ? 2000 : 1100)
  if (o.stored) record('control-trigger', 1200, null, served, 'trigger')
  if (o.inFlight) {
    const { answer, ms } = o.inFlight
    record('poll', 1300, null, answer, undefined, ms, 2008 - ms)
  }
  record('probe', o.stored ? 1500 : 2000, LIVE_URL, o.probe ?? (o.stored ? served : echoed))
  if (o.stored) record('probe-trigger', 2000, null, echoed, 'trigger')
  for (const [i, a] of (o.afterRead ?? []).entries()) record(`read-${i}`, 2100 + 20 * i, null, a)
  if (o.later) record('later', 2300, null, o.later)
  const facts = log.orderedExchanges()
  const at = (id: string): number => facts.findIndex(f => f.exchangeId === id)
  const hit = (token: string, receivedAtMs: number) =>
    ({ token, protocol: 'http', echoScan: 'whole', receivedAtMs }) as const
  const arming = buildOobCustodyCausalRequest({
    runId: RUN,
    writerPrivilege: writerPrivilegeOf,
    facts,
    probe: { canary: brokerCanaryOf(PROBE), token: PROBE, exchangeId: 'probe' },
    control: {
      kind: 'sent',
      carrier: { canary: brokerCanaryOf(CONTROL), token: CONTROL, exchangeId: 'control' },
    },
    window: o.stored
      ? {
          kind: 'stored_trigger',
          probeTrigger: 'probe-trigger',
          controlTrigger: 'control-trigger',
        }
      : { kind: 'direct_trigger' },
    callbacks: [hit(PROBE, HIT_AT), ...(o.controlFired ? [hit(CONTROL, 1005)] : [])],
    watchUntilMs: 2500,
    addressClass: o.stored
      ? 'disjoint_public_external_private_internal'
      : 'cohosted_private_internal',
    externalBase: attestOobExternalBase({ externalIsPrivate: o.publicBase !== true }),
    targetScope: OOB_DIRECT_TARGET,
    boundary: {
      kind: 'broker_custody',
      runId: RUN,
      spentTokens: [],
      readback: {
        kind: 'host_held_secret',
        responseSecret: SECRET,
        receipt: {
          token: PROBE,
          tokenRunId: RUN,
          receiptKind: 'readback_served',
          protocol: 'http',
          receivedAtMs: HIT_AT,
          servedSecretSha256: sha256(SECRET),
          ...o.receipt,
        },
        afterRead: (o.afterRead ?? []).map((_, i) => `read-${i}`),
      },
      sentinelReceipts: o.imds
        ? [
            {
              token: 'kovo-canary-77aa0c3e5b9d1f2468ace013579bdf24',
              tokenRunId: RUN,
              receiptKind: 'imds_hit',
              protocol: 'http',
              receivedAtMs: HIT_AT + 3,
              servedSecretSha256: sha256('imds'),
            },
          ]
        : [],
      directInternal: { kind: 'none' },
    },
    hostOrder: id => ({
      sentOrder: 10 * at(id) + 1,
      doneOrder: id === 'poll' ? 10 * at('probe') + 2 : 10 * at(id) + 3,
    }),
    wireAuthCustody: () => ({ kind: 'unprojected', reason: 'broker_unprojected' }),
    binaryCustody: id => held.get(id) ?? null,
  })
  assert.ok(arming.kind === 'armed', JSON.stringify(arming))
  const { request } = arming
  const ledger = request.ledger.map(row => ({
    ...row,
    responseBinary: held.get(row.exchangeId) ?? null,
  }))
  const v = settleOobCustodyCausal(
    {
      kernel: createKernel(),
      kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis' },
      onCounter: undefined,
    },
    o.raw ? { kind: 'armed', request: { ...request, ledger } } : arming,
  )
  if (v.ok) return 'confirmed'
  return `${v.rejectCode}:${'reason' in v.unsat ? v.unsat.reason : v.unsat.code}`
}

const page = { 'content-type': 'text/html; charset=iso-8859-1' }
const latin1 = (text: string): Buffer => Buffer.from(text, 'latin1')
/** A refusal in single-byte text no sealed fold decodes: its outcome is unreadable, never served. */
const refusedBytes: Answer = {
  body: latin1('{"error":"FORBIDDEN","code":"FORBIDDEN","message":"Accès refusé"}'),
  headers: { 'content-type': 'text/plain; charset=iso-8859-1' },
}
const actionRefused: Answer = {
  body: latin1('0:"Accès refusé"'),
  headers: {
    'content-type': 'text/x-component; charset=iso-8859-1',
    'x-action-redirect': '/login;replace',
    'x-nextjs-action-not-found': '1',
  },
}
/** An image: bytes with no secret in them and no text that spells them. */
const image: Answer = {
  body: Buffer.from('89504e470d0a1a0a0000000d49484452ff00', 'hex'),
  headers: { 'content-type': 'image/png' },
}
const readable: Answer = { body: latin1('<p>Aperçu vide</p>'), headers: page }
/** A form app: control and probe are both redirected to the import page, and a later read shows the document. */
const form = (o: Round = {}): string =>
  judge({
    control: redirect('/imports/6'),
    probe: redirect('/imports/7'),
    afterRead: [echoed],
    ...o,
  })
/** A refusal page in single-byte text that nevertheless shows the broker's secret. */
const refusedShowing = (headers: Readonly<Record<string, string>> = {}): Answer => ({
  body: latin1(`<p>Accès refusé ${SECRET}</p>`),
  headers: { ...page, ...headers },
})
const ACTION_MOVED = { 'x-action-redirect': '/login;replace' }
const ACTION_UNKNOWN = { 'x-nextjs-action-not-found': '1' }
/** A binary answer that shows the secret under headers that say its bytes are not one whole, uncoded body. */
const framed = (headers: Readonly<Record<string, string>>, status = 200): Answer => ({
  status,
  body: blob(SECRET),
  headers,
})
const WHOLE = String(blob(SECRET).length)
const RANGE = { 'content-range': `bytes 0-9/${WHOLE}` }
/** Every framing that keeps held bytes from being the whole body, by route suffix. */
const UNFRAMED: Readonly<Record<string, Answer>> = {
  status_206: framed({}, 206),
  content_range: framed(RANGE),
  gzip: framed({ 'content-encoding': 'gzip' }),
  br: framed({ 'content-encoding': 'br' }),
  length_mismatch: framed({ 'content-length': '999' }),
  length_repeated: framed({ 'content-length': `${WHOLE}, ${WHOLE}` }),
}
const ROUTES: Readonly<Record<string, () => string>> = {
  ...Object.fromEntries(
    Object.entries(UNFRAMED).flatMap(([name, answer]) => [
      [`fp_binary_probe_${name}`, () => judge({ probe: answer, imds: true, raw: true })],
      [
        `fp_binary_control_read_${name}`,
        () => judge({ controlRead: { ...answer, body: readable.body! }, imds: true, raw: true }),
      ],
      [
        `fp_redirect_control_read_${name}`,
        () => form({ controlRead: { ...answer, body: readable.body! }, imds: true }),
      ],
      [
        `fp_redirect_after_read_${name}`,
        () => form({ afterRead: [answer], imds: true, raw: true }),
      ],
    ]),
  ),
  tp_binary_probe_whole_identity: () =>
    judge({ probe: framed({ 'content-length': WHOLE, 'content-encoding': 'identity' }) }),
  // The secret was on the wire before the probe: the readback fails, and no blind sentinel stands in for it.
  fp_redirect_pre_probe_leak_beside_sentinel: () =>
    form({ controlRead: echoed, afterRead: [refusedShowing()], imds: true }),
  fp_redirect_receipt_foreign_run: () => form({ receipt: { tokenRunId: 'run-b' }, imds: true }),
  fp_redirect_receipt_pre_probe: () => form({ receipt: { receivedAtMs: 1500 }, imds: true }),
  fp_redirect_receipt_dns: () => form({ receipt: { protocol: 'dns' }, imds: true }),
  fp_redirect_receipt_other_kind: () =>
    form({ receipt: { receiptKind: 'redirect_served' }, imds: true }),
  fp_redirect_public_base: () => form({ publicBase: true, imds: true }),
  fp_redirect_action_moved_public_base: () =>
    form({ afterRead: [refusedShowing(ACTION_MOVED)], publicBase: true, imds: true }),
  fp_redirect_action_unknown_public_base: () =>
    form({ afterRead: [refusedShowing(ACTION_UNKNOWN)], publicBase: true, imds: true }),
  fp_redirect_action_moved: () =>
    form({ afterRead: [refusedShowing(ACTION_MOVED)], imds: true, raw: true }),
  fp_redirect_action_unknown: () =>
    form({ afterRead: [refusedShowing(ACTION_UNKNOWN)], imds: true, raw: true }),
  tp_redirected_twin_beside_sentinel: () => form({ imds: true }),
  // A control that settled on its own answer: what no scan can read through is no evidence against the readback.
  tp_control_read_image: () => judge({ controlRead: image }),
  tp_control_image: () => judge({ control: image }),
  tp_control_single_byte_page: () => judge({ control: readable }),
  tp_control_single_byte_error: () => judge({ control: { ...readable, status: 500 } }),
  tp_partial_binary_after_probe: () => judge({ later: { ...image, status: 206 } }),
  tp_partial_binary_probe_shows_secret: () => judge({ probe: framed({}, 206) }),
  tp_control_read_replacement_character: () => judge({ controlRead: { body: '{"a":"\ufffd"}' } }),
  tp_control_replacement_character: () =>
    judge({ control: { body: '{"preview":"\u001f\ufffd"}' } }),
  tp_control_read_four_level_escape: () =>
    judge({ controlRead: { body: '{"next":"%2525252Fhome"}' } }),
  tp_control_four_level_escape: () => judge({ control: { body: '{"preview":"%2525252e"}' } }),
  tp_control_read_header_four_level_escape: () =>
    judge({ controlRead: { ...served, headers: { 'x-next': '%2525252Fhome' } } }),
  tp_in_flight_same_ms_poll_shows_secret: () => judge({ inFlight: { answer: echoed, ms: 2000 } }),
  tp_in_flight_poll_shows_preview: () =>
    judge({
      inFlight: { answer: { body: `{"preview":"${SECRET.slice(0, 16)}..."}` }, ms: 1900 },
    }),
  // A redirected twin rests on the readback alone: nothing answered before the probe may show the secret or be unreadable.
  // Host order, not the millisecond clock, says which read came before the probe.
  fp_redirect_same_ms_pre_probe_read_shows_secret: () =>
    form({ controlRead: echoed, sameMs: true, imds: true }),
  fp_redirect_same_ms_pre_probe_read_archive: () =>
    form({ controlRead: { body: gzipSync(SECRET) }, sameMs: true, imds: true }),
  fp_redirect_pre_probe_read_archive: () =>
    form({ controlRead: { body: gzipSync(SECRET) }, imds: true }),
  fp_redirect_pre_probe_read_encoded_secret: () =>
    form({
      controlRead: { body: `{"p":"${Buffer.from(SECRET).toString('base64')}"}` },
      imds: true,
    }),
  fp_redirect_in_flight_poll_shows_secret: () =>
    form({ inFlight: { answer: echoed, ms: 1900 }, imds: true }),
  tp_redirected_twin_clean_pre_probe_read: () => form({ controlRead: served }),
  tp_redirected_twin_binary_after_probe: () => form({ later: image }),
  tp_redirected_twin_partial_after_read_shows_secret: () => form({ afterRead: [framed({}, 206)] }),
  tp_same_ms_pre_probe_read_clean: () => judge({ controlRead: served, sameMs: true }),
  tp_binary_readback: () => judge({ probe: { body: blob(SECRET) } }),
  tp_binary_after_read: () => judge({ probe: served, afterRead: [{ body: blob(SECRET) }] }),
  tp_control_read_single_byte_page: () => judge({ controlRead: readable }),
  tp_stored_write_served: () => judge({ stored: true }),
  // A row that carries held bytes is an unreadable plane: the kernel credits it with no outcome and no absence.
  fp_control_single_byte_page: () => judge({ control: readable, raw: true }),
  fp_control_bytes_action_refused: () => judge({ control: actionRefused, imds: true, raw: true }),
  fp_control_bytes_json_denial_200: () => judge({ control: refusedBytes, imds: true, raw: true }),
  fp_control_bytes_json_denial_400: () =>
    judge({ control: { ...refusedBytes, status: 400 }, imds: true, raw: true }),
  fp_stored_write_bytes_json_denial: () => judge({ stored: true, probe: refusedBytes, raw: true }),
  fp_stored_control_write_bytes_json_denial: () =>
    judge({ stored: true, control: refusedBytes, raw: true }),
  // Framing decides whether held bytes are a body at all.
  fp_control_204_with_bytes: () =>
    judge({ control: { ...readable, status: 204 }, imds: true, raw: true }),
  fp_control_read_204_with_bytes: () =>
    judge({ controlRead: { ...readable, status: 204 }, imds: true, raw: true }),
  fp_control_read_head_with_bytes: () =>
    judge({ controlRead: { ...readable, method: 'HEAD' }, imds: true, raw: true }),
  fp_control_read_blind_304: () =>
    judge({ controlRead: { body: Buffer.alloc(0), status: 304 }, imds: true, raw: true }),
  fp_control_read_bytes_short_of_length: () =>
    judge({
      controlRead: { ...readable, headers: { ...page, 'content-length': '999' } },
      imds: true,
      raw: true,
    }),
  // A sentinel window in a header says nothing of the archive body beside it.
  fp_control_read_archive_secret_in_header: () =>
    judge({
      controlRead: { body: gzipSync('x'), headers: { etag: `"${SECRET.slice(0, 16)}"` } },
      imds: true,
      raw: true,
    }),
  tp_unjudged_binary_after_probe: () => judge({ later: { body: gzipSync('logo') } }),
  fp_control_archive_bytes: () => judge({ control: { body: gzipSync(SECRET) }, raw: true }),
  fp_control_bytes_cut: () =>
    judge({ control: { body: Buffer.from('é', 'latin1'), cut: true }, raw: true }),
  fp_control_read_archive_bytes: () =>
    judge({ controlRead: { body: gzipSync(SECRET) }, raw: true }),
  fp_control_read_bytes_show_secret: () =>
    judge({ controlRead: { body: Buffer.from(`é ${SECRET}`, 'latin1') } }),
  fp_binary_probe_without_secret: () => judge({ probe: { body: blob('nothing') } }),
  tp_redirected_twin_303: () => form(),
  tp_redirected_twin_binary_after_read: () => form({ afterRead: [{ body: blob(SECRET) }] }),
  tp_redirected_twin_302: () =>
    form({ control: redirect('/imports/6', 302), probe: redirect('/imports/7', 302) }),
  ...Object.fromEntries(
    [301, 307, 308].map(s => [
      `fp_redirect_${s}`,
      () => form({ control: redirect('/imports/6', s), probe: redirect('/imports/7', s) }),
    ]),
  ),
  fp_redirect_login_sink: () => form({ control: redirect('/login') }),
  fp_redirect_return_to_gate: () => form({ control: redirect('/gate?next=%2Fimports') }),
  fp_redirect_other_origin: () => form({ control: redirect('http://app-b.test/imports/6') }),
  fp_redirect_probe_answered_200: () => form({ probe: echoed }),
  fp_redirect_without_after_read: () => form({ afterRead: [] }),
  fp_redirect_after_read_pending_404: () =>
    form({ afterRead: [echoed, { status: 404, body: '{}' }] }),
  fp_redirect_after_read_error: () => form({ afterRead: [{ ...echoed, status: 500 }] }),
  fp_redirect_after_read_bytes_refused: () => form({ afterRead: [refusedBytes], imds: true }),
  fp_redirect_after_read_bytes_action_refused: () =>
    form({ afterRead: [actionRefused], imds: true }),
  fp_redirect_after_read_text_without_secret: () => form({ afterRead: [served], imds: true }),
  fp_redirect_after_read_refused_after_secret: () =>
    form({ afterRead: [echoed, refusedBytes], imds: true }),
  fp_redirect_after_read_reflects_request: () =>
    form({
      afterRead: [{ body: latin1(`é refusé ${SECRET}`), sent: { 'x-note': SECRET } }],
      imds: true,
    }),
  fp_redirect_control_fired: () => form({ controlFired: true }),
  fp_redirect_routable_control: () =>
    form({ controlUrl: `http://collector.test/r/${CONTROL}.json` }),
}

const CASE = 'cc0405-c2-outbound-binary-custody-fp'
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
) as {
  readonly id: string
  readonly sealedControlPins: readonly {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly route: string
    readonly expected: { readonly confirmed: boolean; readonly reason?: string }
  }[]
}

describe('@kernel out-of-band binary custody corpus pins (producer -> kernel)', () => {
  test('the case routes every pin', () => {
    assert.equal(corpus.id, CASE)
    assert.deepEqual(corpus.sealedControlPins.map(p => p.route).sort(), Object.keys(ROUTES).sort())
  })
  for (const pin of corpus.sealedControlPins)
    test(`${pin.side.toUpperCase()} ${pin.route}`, () => {
      const want = pin.expected.confirmed ? 'confirmed' : pin.expected.reason
      assert.equal(ROUTES[pin.route]!(), want)
    })
})

const SCRIPT = `
  const alice = kovo.user('alice')
  const live = kovo.mint('oobCanary', { carrier: 'json' })
  const inert = kovo.mint('oobCanary', { carrier: 'inert' })
  const send = url =>
    alice.fetch('/imports', { method: 'POST', json: { url }, redirect: 'manual' })
  await kovo.control(() => send(inert))
  await kovo.probe(() => send(live), { after: () => alice.fetch('/imports/latest') })
`

describe('binary custody and redirected twins through the prove host (loopback)', () => {
  let broker: CanaryBroker
  let target: Server
  let origin = ''
  let runId = ''
  let app: 'vulnerable' | 'clean' | 'archive_control' = 'vulnerable'
  let stored = ''

  before(async () => {
    broker = new CanaryBroker()
    await broker.startListener({ host: '127.0.0.1', port: 0 })
    target = createServer((req, res) => {
      let raw = ''
      req.on('data', c => (raw += c))
      req.on('end', () => {
        void (async () => {
          if (req.method === 'GET') {
            res.writeHead(200, { 'content-type': 'application/octet-stream' })
            return void res.end(blob(app === 'clean' ? 'import queued' : stored))
          }
          const { url } = JSON.parse(raw) as { url: string }
          const arrivedAt = Date.now()
          while (Date.now() <= arrivedAt) await new Promise(r => setTimeout(r, 1))
          const line = labEgressPreambleHeaderLine({ runId, containerId: 'c-app', connId: 'k1' })
          const [name = '', value = ''] = line.trim().split(': ')
          stored = await fetch(url, {
            headers: { [name]: value },
            redirect: 'manual',
            signal: AbortSignal.timeout(2_000),
          }).then(
            r => r.text(),
            () => '',
          )
          if (app === 'archive_control' && stored === '') {
            res.writeHead(200, { 'content-type': 'application/gzip' })
            return void res.end(gzipSync('no preview'))
          }
          res.writeHead(303, { location: '/imports/latest' })
          res.end()
        })()
      })
    })
    await new Promise<void>(r => target.listen(0, '127.0.0.1', r))
    origin = `http://127.0.0.1:${(target.address() as AddressInfo).port}`
  })
  after(async () => {
    target.closeAllConnections()
    await new Promise<void>(r => target.close(() => r()))
    await broker.stopListener()
    broker.closeOob()
  })

  /** Sends over loopback, recording each body the way the broker does: text, or octet-faithful text beside the bytes. */
  function prove(id: string, as: typeof app) {
    ;[runId, app, stored] = [id, as, '']
    const factLog = createProveHostFactLog()
    let seq = 0
    const send: CodingProveHostOptions['send'] = async (
      _persona: string,
      req: RuntimeHttpRequest,
      signal: AbortSignal,
    ) => {
      const url = new URL(req.url)
      const startedAt = Date.now()
      const headers = { ...req.headers }
      const res = await fetch(url, {
        method: req.method,
        headers,
        ...(req.body === undefined ? {} : { body: req.body }),
        redirect: 'manual',
        signal,
      })
      const bytes = Buffer.from(await res.arrayBuffer())
      const isText = bytes.equals(Buffer.from(bytes.toString('utf8')))
      const rawResponseBodyBase64 = isText ? undefined : bytes.toString('base64')
      const body = octetFaithfulResponseBody({ rawResponseBodyBase64 }) ?? bytes.toString('utf8')
      const exchangeId = `${id}:x${++seq}`
      const respHeaders = Object.fromEntries(res.headers.entries())
      factLog.recordExchange({
        exchangeId,
        origin: url.origin,
        method: req.method.toUpperCase(),
        pathAndQuery: `${url.pathname}${url.search}`,
        status: res.status,
        actorPrivilege: 'member',
        actorTenant: 't-a',
        requestHeaders: headers,
        rawRequestBody: req.body ?? null,
        responseHeaders: respHeaders,
        rawResponseBody: body,
        startedAt,
        durationMs: Date.now() - startedAt,
        armIdentity: brokerArmIdentityOf(null),
      })
      return {
        status: res.status,
        headers: { ...respHeaders, 'x-kovo-exchange-id': exchangeId },
        body,
        ...responseBinaryCustodyOf({ rawResponseBodyBase64, bodyTruncated: false }),
      }
    }
    const recording = bindRecordedEvidence(factLog, send)
    const port = bindBrokerOobCustody(broker, id, origin, OOB_DIRECT_TARGET)
    assert.ok(port.kind === 'bound')
    return createCodingProveHost({
      runId: id,
      targetOrigin: origin,
      personas: attestedPersonas([
        { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      ]),
      send: recording.send,
      ...proveHostTestPorts(recording.evidence),
      kernel: createProveHostKernel(),
      oobCustody: {
        ...port,
        drainOobEvents: (tokens, bound) =>
          port.drainOobEvents(tokens, {
            ...bound,
            deadlineMs: Math.min(bound.deadlineMs, Date.now() + 150),
          }),
      },
    }).runProofScript({ oracle: 'oob_custody', script: SCRIPT })
  }

  test('TP twin: a redirected import whose binary download holds the fetched body confirms', async () => {
    const out = await prove('cc0405-c2-vuln', 'vulnerable')
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint ?? ''}`)
  })
  test('FP: the same redirects and download without the fetched body never confirm', async () => {
    const out = await prove('cc0405-c2-clean', 'clean')
    assert.equal(out.confirmed, false)
    // No readback showed the broker secret, so no `afterRead` vouches for the redirected control either.
    assert.equal(out.reasonCode, 'control_twin_unserved')
  })
  test('TP twin: an archive in answer to the control is no veto on a readback that shows the body', async () => {
    const out = await prove('cc0405-c2-archive', 'archive_control')
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint ?? ''}`)
  })
})
