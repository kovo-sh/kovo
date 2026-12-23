/**
 * CO-S1: a rebuilt host fact log seals exactly what the in-process log seals, and only from the HMAC-verified source.
 *
 * Real `127.0.0.1` exchanges are recorded once in process (`recordBrokerExchange`, signed) and once in a
 * `TranscriptStore`. `sealHostFactEvidence(log, key)` must project identically to the seal of the log rebuilt through
 * `toHostSignedTranscript -> fromTranscriptStore` (and `fromTranscript`). Negative controls: a store request body whose
 * unsigned `bodySha256` was rewritten to match never reaches the seal, an unsigned duplicate that drops the signed
 * `Set-Cookie` cut flag never un-cuts it, and an edited signed flag breaks the HMAC (the exchange stays a claim).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import type { HostSignedTranscript } from '../src/server/composite-receipt.ts'
import {
  assessHostFactCredit,
  sealHostFactEvidence,
  type SealedHostFactEvidence,
} from '../src/server/host-fact-evidence-view.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { TranscriptStore } from '../src/server/verify-claims.ts'

const KEY = 'co-s1-seal-custody-parity-signing-key-01'
const RUN_ID = 'run-co-s1-seal-parity'
const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')

interface Shot {
  readonly method: 'GET' | 'POST'
  readonly pathAndQuery: string
  readonly contentType?: string
  readonly body?: string
  /** The broker cut this response's raw `Set-Cookie` line. */
  readonly setCookieCut: boolean
}

const SHOTS: readonly Shot[] = [
  // Formatted JSON: only the verbatim carrier keeps these bytes (a `requestJson` re-serialization would not).
  {
    method: 'POST',
    pathAndQuery: '/api/items',
    contentType: 'application/json',
    body: '{ "title": "draft",  "qty": 2 }',
    setCookieCut: true,
  },
  // A repeated key: the unfolded wire text rides as `requestBody` (BH67).
  {
    method: 'POST',
    pathAndQuery: '/api/items',
    contentType: 'application/json',
    body: '{"role":"member","role":"owner"}',
    setCookieCut: false,
  },
  {
    method: 'POST',
    pathAndQuery: '/api/form',
    contentType: 'application/x-www-form-urlencoded',
    body: 'a=1&b=two',
    setCookieCut: false,
  },
  { method: 'GET', pathAndQuery: '/api/items/7?view=full', setCookieCut: false },
]

let server: Server
let origin = ''

before(async () => {
  server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const body = JSON.stringify({ path: req.url, bytes: Buffer.concat(chunks).length })
      res.writeHead(req.method === 'POST' ? 201 : 200, {
        'content-type': 'application/json',
        'content-length': String(Buffer.byteLength(body)),
        'set-cookie': 'sid=s_7Qp2; Path=/; HttpOnly; SameSite=Lax',
      })
      res.end(body)
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(() => {
  server.closeAllConnections()
  return new Promise<void>(resolve => server.close(() => resolve()))
})

interface Recorded {
  readonly log: HostFactLog
  readonly store: TranscriptStore
  readonly ids: readonly string[]
  readonly shots: readonly Shot[]
}

/** Sends every shot over loopback and records it in a signed in-process log and in a transcript store. */
async function recordAll(
  storeBodyOf: (shot: Shot) => string | undefined = s => s.body,
): Promise<Recorded> {
  const log = new HostFactLog({ signingKey: KEY, runId: RUN_ID })
  const store = new TranscriptStore(undefined, { runId: RUN_ID })
  const ids: string[] = []
  let clock = 1_000_000
  for (const shot of SHOTS) {
    const reqHeaders: Record<string, string> = shot.contentType
      ? { 'content-type': shot.contentType }
      : {}
    const res = await fetch(`${origin}${shot.pathAndQuery}`, {
      method: shot.method,
      headers: reqHeaders,
      ...(shot.body !== undefined ? { body: shot.body } : {}),
    })
    const respBody = await res.text()
    const respHeaders: Record<string, string> = {}
    res.headers.forEach((value, name) => (respHeaders[name] = value))
    const startedAt = (clock += 100)
    const durationMs = 7
    const storeBody = storeBodyOf(shot)
    const rec = store.record({
      op: 'http',
      startedAt,
      durationMs,
      request: {
        origin,
        method: shot.method,
        pathAndQuery: shot.pathAndQuery,
        headers: reqHeaders,
        bodyBytes: Buffer.byteLength(storeBody ?? ''),
        // Unsigned store metadata: whoever rewrites the stored body can rewrite this digest with it.
        bodySha256: sha256(storeBody ?? ''),
        personaHandle: 'member_a',
        actorRoleLabel: null,
        nonce: `n-${ids.length}`,
      },
      response: {
        status: res.status,
        headers: respHeaders,
        bodyBytes: Buffer.byteLength(respBody),
        bodySha256: sha256(respBody),
        mediaType: 'application/json',
      },
      body: respBody,
      ...(storeBody !== undefined ? { rawRequestBody: storeBody } : {}),
    })
    log.recordBrokerExchange(
      rec.exchangeId,
      {
        origin,
        method: shot.method,
        pathAndQuery: shot.pathAndQuery,
        headers: reqHeaders,
        persona: 'member_a',
        ...(shot.body !== undefined ? { body: shot.body } : {}),
      },
      {
        origin,
        method: shot.method,
        pathAndQuery: shot.pathAndQuery,
        personaHandle: 'member_a',
        status: res.status,
        reqHeaders,
        respHeaders,
        body: respBody,
        durationMs,
        bodyTruncated: false,
        responseSetCookieHeaderTruncated: shot.setCookieCut,
      },
      { startedAt },
    )
    ids.push(rec.exchangeId)
  }
  return { log, store, ids, shots: SHOTS }
}

/** Every sealed fact a verdict can read for `ids`, as plain data (attested values read through the view). */
function projectSeal(sealed: SealedHostFactEvidence, ids: readonly string[]) {
  const { view } = sealed
  let prev: ReturnType<typeof view.ref> | null = null
  return {
    claimed: [...sealed.claimed.keys()].sort(),
    unplaced: [...sealed.unplaced].sort(),
    exchanges: ids.map(id => {
      const ref = view.ref(id)
      if ('suffix' in ref) return { id, ref }
      const body = (plane: 'request' | 'response') => {
        const got = view.rawBodyText(ref, plane)
        return 'suffix' in got ? got : view.read(got)
      }
      const lines = (plane: 'request' | 'response', name: string) => {
        const got = view.wireHeaders(ref, plane, name)
        return Array.isArray(got) ? got.map(a => view.read(a)) : got
      }
      const order = prev !== null && !('suffix' in prev) ? view.order(prev, ref) : null
      prev = ref
      return {
        id,
        status: view.read(view.status(ref)),
        envelope: view.envelope(ref).kind,
        requestBody: body('request'),
        responseBody: body('response'),
        setCookie: lines('response', 'set-cookie'),
        contentType: lines('request', 'content-type'),
        order,
        credit: assessHostFactCredit(sealed, id),
      }
    }),
  }
}

const transcriptOf = (log: HostFactLog): HostSignedTranscript =>
  JSON.parse(JSON.stringify(log.toHostSignedTranscript())) as HostSignedTranscript

describe('CO-S1 seal custody parity: in-process vs rebuilt', () => {
  test('a rebuilt log seals the same wire facts as the in-process log (store and transcript rebuilds)', async () => {
    const { log, store, ids } = await recordAll()
    const live = projectSeal(sealHostFactEvidence(log, KEY), ids)
    const fromStore = HostFactLog.fromTranscriptStore(store, { hostTranscript: transcriptOf(log) })
    const fromTranscript = HostFactLog.fromTranscript(transcriptOf(log))
    assert.deepEqual(projectSeal(sealHostFactEvidence(fromStore, KEY), ids), live)
    assert.deepEqual(projectSeal(sealHostFactEvidence(fromTranscript, KEY), ids), live)

    // The projection is not vacuous: verbatim request bytes, the cut Set-Cookie plane, and the uncut one.
    assert.deepEqual(live.claimed, [])
    const [formatted, dupKey, form, get] = live.exchanges as Extract<
      (typeof live.exchanges)[number],
      { requestBody: unknown }
    >[]
    assert.equal(formatted!.requestBody, SHOTS[0]!.body)
    assert.deepEqual(formatted!.setCookie, { kind: 'unobserved', suffix: 'header_truncated' })
    assert.equal(dupKey!.requestBody, SHOTS[1]!.body)
    assert.equal(form!.requestBody, SHOTS[2]!.body)
    assert.ok(Array.isArray(get!.setCookie) && get!.setCookie.length === 1)
    assert.equal(fromStore.getExchange(ids[0]!)?.responseSetCookieHeaderTruncated, true)
    assert.equal(fromStore.getExchange(ids[0]!)?.rawRequestBody, SHOTS[0]!.body)
  })
})

describe('CO-S1 seal custody parity: tampered unsigned custody fails closed', () => {
  test('a store request body with a rewritten unsigned digest never reaches the rebuilt log or the seal', async () => {
    const forged = '{"title":"draft","qty":2,"role":"owner"}'
    const { log, store, ids } = await recordAll(s => (s === SHOTS[0] ? forged : s.body))
    const rebuilt = HostFactLog.fromTranscriptStore(store, {
      hostTranscript: transcriptOf(log),
      rawRequestBodies: new Map([[ids[0]!, forged]]),
    })
    assert.equal(rebuilt.getExchange(ids[0]!)?.rawRequestBody, SHOTS[0]!.body)
    const sealed = sealHostFactEvidence(rebuilt, KEY)
    assert.deepEqual(projectSeal(sealed, ids), projectSeal(sealHostFactEvidence(log, KEY), ids))
    const ref = sealed.view.ref(ids[0]!)
    assert.ok(!('suffix' in ref))
    const body = sealed.view.rawBodyText(ref, 'request')
    assert.ok(!('suffix' in body))
    assert.equal(sealed.view.read(body), SHOTS[0]!.body)
  })

  test('an unsigned duplicate dropping the signed Set-Cookie cut flag never un-cuts the sealed plane', async () => {
    const { log, ids } = await recordAll()
    const transcript = transcriptOf(log)
    const signed = transcript.entries!.find(e => e.exchangeId === ids[0])!
    assert.equal(
      (signed as { responseSetCookieHeaderTruncated?: true }).responseSetCookieHeaderTruncated,
      true,
    )
    const {
      hostSignature: _sig,
      responseSetCookieHeaderTruncated: _cut,
      ...unsigned
    } = signed as typeof signed & { responseSetCookieHeaderTruncated?: true }
    // The unsigned twin records first, so the rebuilt fact carries no cut flag; the signed source still does.
    const rebuilt = HostFactLog.fromTranscript({
      ...transcript,
      entries: [unsigned, ...transcript.entries!],
    })
    assert.equal(rebuilt.getExchange(ids[0]!)?.responseSetCookieHeaderTruncated, undefined)
    const sealed = sealHostFactEvidence(rebuilt, KEY)
    const ref = sealed.view.ref(ids[0]!)
    assert.ok(!('suffix' in ref))
    assert.deepEqual(sealed.view.wireHeaders(ref, 'response', 'set-cookie'), {
      kind: 'unobserved',
      suffix: 'header_truncated',
    })
  })

  test('editing the signed Set-Cookie cut flag breaks the host signature: the exchange stays a claim', async () => {
    const { log, store, ids } = await recordAll()
    const transcript = transcriptOf(log)
    const entries = transcript.entries!.map(e => {
      if (e.exchangeId !== ids[0]) return e
      const { responseSetCookieHeaderTruncated: _cut, ...rest } = e as typeof e & {
        responseSetCookieHeaderTruncated?: true
      }
      return rest
    })
    const rebuilt = HostFactLog.fromTranscriptStore(store, {
      hostTranscript: { ...transcript, entries },
    })
    const sealed = sealHostFactEvidence(rebuilt, KEY)
    assert.ok(sealed.claimed.has(ids[0]!))
    assert.equal(assessHostFactCredit(sealed, ids[0]!), false)
    assert.ok('suffix' in sealed.view.ref(ids[0]!))
    for (const id of ids.slice(1)) assert.equal(assessHostFactCredit(sealed, id), true)
  })
})
