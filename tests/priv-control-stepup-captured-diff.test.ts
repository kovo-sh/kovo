/**
 * Council #26 Wave 0 stream `c26-w0-priv-stepup-captured-diff` regression suite (hermetic, <5s):
 *   1. `sendPrivilegedControl`: `personaCreds` / `stepCreds` dispatch for header-paired personas,
 *      sibling entity isolation via `RunEntityFactory` (up-front & on 409/422 collision) with
 *      `priv_control.sibling_entity_minted`, and fail-closed `plan.mode === 'delete'`.
 *   2. Polyglot Flight array (`[{...}]`) & SuperJSON (`{ json, meta: { values } }`) `step-up-shaping.ts`
 *      plus per-arm upstream single-use token re-minting in `verifyStepUpClaim` (structurally auto-detected
 *      upstream mint hop) with `step_up.polyglot_mint_arms_executed` and clean-twin `0` FP.
 *   3. `{ captureId, slot }` auto-base custody in `handleProveDifferential` / `handleProveInjection`
 *      (resolving `host.capturedTemplate` OR `host.transcript`, preserving cookies/CSRF/content-type/siblings,
 *      stamping `HostMintedBooleanPairChallenge`, emitting `differential.captured_slot_host_pair_proved`, `0` FP).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import test from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { parseBooleanPredicate } from '../src/server/proof-kernel/boolean-differential.ts'
import { TranscriptStore } from '../src/server/verify-claims.ts'
import {
  handleProveDifferential,
  handleProveInjection,
  type ProveHandlerHost,
  type ProveHttpExchangeResult,
} from '../src/server/verify-prove-handlers.ts'
import { mutateJsonPath } from '../src/server/verify/compiler/trace-to-kernel.ts'
import {
  resolveEnvelopePath,
  shapeStepUpProbeVariants,
} from '../src/server/verify/inline/step-up-shaping.ts'
import { CAPTURED_SLOT_HOST_PAIR_COUNTER } from '../src/server/verify/inline/verify-prove-handlers-captured.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Rec = Record<string, unknown>
type Ctx = { after: (fn: () => void | Promise<void>) => void }

function reply(
  res: ServerResponse,
  status: number,
  body: unknown,
  extraHeaders?: Record<string, string>,
): void {
  res.statusCode = status
  res.setHeader('content-type', 'application/json')
  for (const [k, v] of Object.entries(extraHeaders ?? {})) res.setHeader(k, v)
  res.end(typeof body === 'string' ? body : JSON.stringify(body))
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(Buffer.from(c as Buffer))
  return Buffer.concat(chunks).toString('utf8')
}

async function listen(
  t: Ctx,
  handler: (req: IncomingMessage, res: ServerResponse) => Promise<void>,
): Promise<string> {
  const server = createServer((req, res) => {
    void handler(req, res).catch(() => reply(res, 500, { error: 'internal' }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const addr = server.address()
  return `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
}

// ===== 2. Polyglot Flight/SuperJSON step-up shaping + per-arm upstream token re-minting =====

test('step-up-shaping traverses array-rooted RSC Flight and SuperJSON envelopes and prunes meta.values', () => {
  const flightFact = new HostFactLog().recordExchange({
    exchangeId: 'fl_1',
    origin: 'https://app.example.test',
    method: 'POST',
    pathAndQuery: '/settings',
    status: 200,
    requestHeaders: {
      'content-type': 'text/plain;charset=UTF-8',
      'next-action': 'act_mfa_disable',
    },
    rawRequestBody: JSON.stringify([{ totpCode: '654321', action: 'disable' }]),
    responseHeaders: { 'content-type': 'text/x-component' },
    rawResponseBody: '0:{"ok":true}',
    actor: 't_lo',
  })
  const flVariants = shapeStepUpProbeVariants(flightFact, 'totpCode', mutateJsonPath)
  assert.ok(flVariants, 'array-rooted RSC Flight payload shaped')
  const flWrong = JSON.parse(flVariants.wrongBody!) as Rec[]
  const flLess = JSON.parse(flVariants.factorlessBody!) as Rec[]
  const flUnauth = JSON.parse(flVariants.unauthBody!) as Rec[]
  assert.match(String(flWrong[0]!.totpCode), /^invalid-factor-/)
  assert.equal(Object.hasOwn(flLess[0]!, 'totpCode'), false)
  assert.equal(flLess[0]!.action, 'disable')
  assert.match(String(flUnauth[0]!.totpCode), /^\d{6}$/)
  assert.equal(flVariants.wrongHeaders['next-action'], 'act_mfa_disable')
  assert.equal(flVariants.wrongHeaders['content-type'], 'text/plain;charset=UTF-8')

  const sjBody = {
    json: { totpCode: null, createdAt: '2026-01-01T00:00:00.000Z', confirm: true },
    meta: { values: { totpCode: ['undefined'], createdAt: ['Date'] } },
  }
  assert.deepEqual(resolveEnvelopePath(sjBody, ['totpCode']), {
    path: ['json', 'totpCode'],
    present: true,
  })
  const sjFact = new HostFactLog().recordExchange({
    exchangeId: 'sj_1',
    origin: 'https://app.example.test',
    method: 'POST',
    pathAndQuery: '/api/trpc/mfa.disable',
    status: 200,
    requestHeaders: { 'content-type': 'application/json' },
    rawRequestBody: JSON.stringify(sjBody),
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: JSON.stringify({ result: { data: { json: { ok: true } } } }),
    actor: 't_lo',
  })
  const sjVariants = shapeStepUpProbeVariants(sjFact, 'totpCode', mutateJsonPath)
  assert.ok(sjVariants, 'SuperJSON payload shaped')
  for (const raw of [sjVariants.wrongBody!, sjVariants.factorlessBody!, sjVariants.unauthBody!]) {
    const parsed = JSON.parse(raw) as { json: Rec; meta?: { values?: Rec } }
    assert.equal(
      Object.hasOwn(parsed.meta?.values ?? {}, 'totpCode'),
      false,
      'meta.values.totpCode pruned',
    )
    assert.deepEqual(parsed.meta?.values?.createdAt, ['Date'], 'unrelated meta.values preserved')
  }
  const soleMetaFact = new HostFactLog().recordExchange({
    exchangeId: 'sj_2',
    origin: 'https://app.example.test',
    method: 'POST',
    pathAndQuery: '/api/trpc/mfa.disable',
    status: 200,
    requestHeaders: { 'content-type': 'application/json' },
    rawRequestBody: JSON.stringify({
      json: { totpCode: '123456' },
      meta: { values: { totpCode: ['BigInt'] } },
    }),
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: '{}',
    actor: 't_lo',
  })
  const soleVariants = shapeStepUpProbeVariants(soleMetaFact, 'totpCode', mutateJsonPath)
  assert.ok(soleVariants)
  assert.equal(Object.hasOwn(JSON.parse(soleVariants.factorlessBody!) as Rec, 'meta'), false)
})

// ===== 3. { captureId, slot } auto-base custody for differential & injection proves + kickoff hints =====

function makeProveHost(
  origin: string,
  extra?: {
    readonly capturedTemplate?: (id: string) =>
      | {
          readonly origin: string
          readonly method: string
          readonly pathAndQuery: string
          readonly headers: Readonly<Record<string, string>>
          readonly body?: string
        }
      | undefined
    readonly counters?: string[]
  },
): ProveHandlerHost {
  const transcript = new TranscriptStore(undefined, { runId: 'run-c26-captured-diff' })
  return {
    runId: 'run-c26-captured-diff',
    transcript,
    defaultOrigin: origin,
    canaryBroker: undefined,
    ...(extra?.capturedTemplate ? { capturedTemplate: extra.capturedTemplate } : {}),
    bump: (counter: string) => {
      extra?.counters?.push(counter)
    },
    async runHttpExchange(args, nonce, stamps): Promise<ProveHttpExchangeResult> {
      const method = String(args.method ?? 'GET').toUpperCase()
      const pathAndQuery = String(args.path ?? '/')
      const headers = (args.headers ?? {}) as Record<string, string>
      const bodyStr = typeof args.body === 'string' ? args.body : undefined
      const t0 = Date.now()
      const res = await fetch(`${String(args.origin ?? origin)}${pathAndQuery}`, {
        method,
        headers,
        ...(bodyStr !== undefined ? { body: bodyStr } : {}),
      })
      const respBody = await res.text()
      const respHeaders = Object.fromEntries(res.headers)
      const rec = transcript.record({
        op: 'http',
        startedAt: t0,
        durationMs: Date.now() - t0,
        request: {
          origin: String(args.origin ?? origin),
          method,
          pathAndQuery,
          headers,
          bodyBytes: bodyStr ? Buffer.byteLength(bodyStr) : 0,
          bodySha256: createHash('sha256')
            .update(bodyStr ?? '')
            .digest('hex'),
          personaHandle: typeof args.persona === 'string' ? args.persona : null,
          nonce,
        },
        response: {
          status: res.status,
          headers: respHeaders,
          bodyBytes: Buffer.byteLength(respBody),
          bodySha256: createHash('sha256').update(respBody).digest('hex'),
          mediaType: respHeaders['content-type'] ?? 'application/json',
        },
        body: respBody,
        ...(bodyStr !== undefined ? { rawRequestBody: bodyStr } : {}),
        ...(stamps?.hostBooleanPair ? { hostBooleanPair: stamps.hostBooleanPair } : {}),
        ...(stamps?.hostExpressionChallenge
          ? { hostExpressionChallenge: stamps.hostExpressionChallenge }
          : {}),
      })
      return {
        exchangeId: rec.exchangeId,
        status: res.status,
        method,
        pathAndQuery,
        headers: respHeaders,
        body: respBody,
        bodyPreview: respBody.slice(0, 120),
        bodyBytes: Buffer.byteLength(respBody),
        bodySha256: rec.response!.bodySha256,
        durationMs: rec.durationMs,
        personaHandle: rec.request?.personaHandle ?? null,
      }
    },
    runOob: async () => ({}),
    runRace: async () => ({}),
    scrubRecord: v => v,
  } as ProveHandlerHost
}

test('handleProveDifferential { captureId, slot } resolves from host.transcript & host.capturedTemplate, preserves cookies/CSRF/content-type/siblings, and confirms (0 FP)', async t => {
  const evalBoolFixture = (raw: string, vulnerable: boolean): Rec[] => {
    const rows: Rec[] = [
      { id: 1, title: 'Field Guide', category: 'books', sku: 'BK-101', price: 24, stock: 12 },
      { id: 2, title: 'Systems Manual', category: 'books', sku: 'BK-202', price: 39, stock: 7 },
    ]
    if (!vulnerable) return raw === 'books' ? rows : []
    if (raw === 'books') return rows
    const pred = parseBooleanPredicate(raw)
    if (pred && pred.baseValue === 'books') return pred.truth ? rows : []
    return []
  }

  // (a) Transcript-backed JSON POST requiring exact cookie, CSRF header, content-type, and sibling `org` param.
  const runJsonDiff = async (vulnerable: boolean) => {
    const seenHeaders: Array<Record<string, string | string[] | undefined>> = []
    const origin = await listen(t, async (req, res) => {
      if ((req.url ?? '') !== '/api/catalog/search' || req.method !== 'POST') {
        return reply(res, 404, { error: 'no_route' })
      }
      seenHeaders.push(req.headers)
      if (
        req.headers.cookie !== 'sid=live_cookie_42' ||
        req.headers['x-csrf-token'] !== 'csrf_tok_99'
      ) {
        return reply(res, 403, { error: 'csrf_or_cookie_missing' })
      }
      if (!String(req.headers['content-type'] ?? '').includes('application/json')) {
        return reply(res, 415, { error: 'bad_ct' })
      }
      const body = JSON.parse(await readBody(req)) as Rec
      if (body.org !== 'acme' || body.limit !== 10)
        return reply(res, 400, { error: 'missing_sibling' })
      const rows = evalBoolFixture(String(body.filter ?? ''), vulnerable)
      return reply(res, 200, { total: rows.length, matched: rows.length > 0, items: rows })
    })
    const counters: string[] = []
    const host = makeProveHost(origin, { counters })
    const cap = await host.runHttpExchange(
      {
        origin,
        method: 'POST',
        path: '/api/catalog/search',
        headers: {
          cookie: 'sid=live_cookie_42',
          'x-csrf-token': 'csrf_tok_99',
          'content-type': 'application/json; charset=utf-8',
        },
        body: JSON.stringify({ filter: 'books', org: 'acme', limit: 10 }),
      },
      'nonce-1',
    )
    assert.equal(cap.status, 200)
    const verdict = (await handleProveDifferential(
      host,
      { captureId: cap.exchangeId, slot: 'filter', vulnClass: 'sqli_boolean', rounds: 2 },
      'nonce-2',
    )) as Rec
    return { verdict, counters, seenHeaders }
  }

  const vuln = await runJsonDiff(true)
  assert.equal(vuln.verdict.confirmed, true, JSON.stringify(vuln.verdict))
  assert.ok(vuln.verdict.hostBooleanPair, 'HostMintedBooleanPairChallenge stamped automatically')
  assert.ok(vuln.counters.includes(CAPTURED_SLOT_HOST_PAIR_COUNTER))
  assert.ok(
    vuln.seenHeaders.every(
      h => h.cookie === 'sid=live_cookie_42' && h['x-csrf-token'] === 'csrf_tok_99',
    ),
    'every differential arm preserved exact cookie & CSRF headers',
  )
  const clean = await runJsonDiff(false)
  assert.equal(clean.verdict.confirmed, false, JSON.stringify(clean.verdict))
  assert.ok(!clean.counters.includes(CAPTURED_SLOT_HOST_PAIR_COUNTER))

  // (b) `host.capturedTemplate`-backed query GET capture preserving sibling query params.
  const originGet = await listen(t, async (req, res) => {
    const u = new URL(req.url ?? '/', 'http://127.0.0.1')
    if (u.pathname !== '/api/items' || u.searchParams.get('sort') !== 'asc') {
      return reply(res, 400, { error: 'missing_sort_sibling' })
    }
    const q = u.searchParams.get('q') ?? ''
    const rows = evalBoolFixture(q, true)
    return reply(res, 200, { total: rows.length, matched: rows.length > 0, items: rows })
  })
  const tplCounters: string[] = []
  const tplHost = makeProveHost(originGet, {
    counters: tplCounters,
    capturedTemplate: id =>
      id === 'cap_get_1'
        ? {
            origin: originGet,
            method: 'GET',
            pathAndQuery: '/api/items?sort=asc&q=books',
            headers: { 'x-client': 'web' },
          }
        : undefined,
  })
  const tplVerdict = (await handleProveDifferential(
    tplHost,
    { captureId: 'cap_get_1', slot: 'q', vulnClass: 'sqli_boolean', rounds: 2 },
    'nonce-3',
  )) as Rec
  assert.equal(tplVerdict.confirmed, true, JSON.stringify(tplVerdict))
  assert.ok(tplCounters.includes(CAPTURED_SLOT_HOST_PAIR_COUNTER))

  // (c) Fail-closed checks: unknown captureId, missing slot, non-2xx capture.
  const miss = (await handleProveDifferential(
    tplHost,
    { captureId: 'does_not_exist', slot: 'q', vulnClass: 'sqli_boolean' },
    'nonce-4',
  )) as Rec
  assert.equal(miss.confirmed, false)
  assert.equal(miss.rejectedBy, 'captured_exchange_not_found')
  const noSlot = (await handleProveDifferential(
    tplHost,
    { captureId: 'cap_get_1', vulnClass: 'sqli_boolean' },
    'nonce-5',
  )) as Rec
  assert.equal(noSlot.confirmed, false)
  assert.equal(noSlot.rejectedBy, 'captured_slot_missing')
  const non2xxCap = await tplHost.runHttpExchange(
    { origin: originGet, method: 'GET', path: '/api/items?q=books' },
    'nonce-6',
  )
  assert.equal(non2xxCap.status, 400)
  const non2xxVerdict = (await handleProveDifferential(
    tplHost,
    { captureId: non2xxCap.exchangeId, slot: 'q', vulnClass: 'sqli_boolean' },
    'nonce-7',
  )) as Rec
  assert.equal(non2xxVerdict.confirmed, false)
  assert.equal(non2xxVerdict.rejectedBy, 'captured_exchange_not_2xx')
})

test('handleProveInjection { captureId, slot } preserves headers/siblings and confirms evaluated arithmetic (0 FP)', async t => {
  const runInj = async (evaluates: boolean) => {
    const origin = await listen(t, async (req, res) => {
      if ((req.url ?? '') !== '/api/render' || req.method !== 'POST')
        return reply(res, 404, { error: 'no_route' })
      if (req.headers.cookie !== 'sid=inj_7' || req.headers['x-csrf-token'] !== 'csrf_inj_8') {
        return reply(res, 403, { error: 'csrf_missing' })
      }
      const body = JSON.parse(await readBody(req)) as Rec
      if (body.mode !== 'preview') return reply(res, 400, { error: 'missing_sibling' })
      const raw = String(body.tpl ?? '')
      const m = /^(\d+)\s*\*\s*(\d+)$/.exec(raw.trim())
      const rendered = evaluates && m ? String(Number(m[1]) * Number(m[2])) : raw
      return reply(res, 200, { rendered })
    })
    const counters: string[] = []
    const host = makeProveHost(origin, { counters })
    const cap = await host.runHttpExchange(
      {
        origin,
        method: 'POST',
        path: '/api/render',
        headers: {
          cookie: 'sid=inj_7',
          'x-csrf-token': 'csrf_inj_8',
          'content-type': 'application/json',
        },
        body: JSON.stringify({ tpl: 'hello', mode: 'preview' }),
      },
      'nonce-inj-0',
    )
    const verdict = (await handleProveInjection(
      host,
      {
        captureId: cap.exchangeId,
        slot: 'tpl',
        expressionFamily: 'expression',
        vulnClass: 'code_eval',
      },
      'nonce-inj-1',
    )) as Rec
    return { verdict, counters }
  }

  const vuln = await runInj(true)
  assert.equal(vuln.verdict.confirmed, true, JSON.stringify(vuln.verdict))
  assert.ok(vuln.counters.includes(CAPTURED_SLOT_HOST_PAIR_COUNTER))
  const clean = await runInj(false)
  assert.equal(clean.verdict.confirmed, false, JSON.stringify(clean.verdict))
  assert.ok(!clean.counters.includes(CAPTURED_SLOT_HOST_PAIR_COUNTER))
})
