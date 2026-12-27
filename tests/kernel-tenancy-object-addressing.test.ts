/**
 * @kernel
 * C84-W2 (M4): the tenancy leaves read object addressing and first sight through the k2 primitives
 * (`support/object-address.ts` `touchOf` / `objectScopeAdmits`, `support/first-sight.ts` `firstSight`).
 *   - first sight (veto polarity, conjoined with the structural mint check): a created id the create request carried in
 *     any decoded form, or that an earlier exchange already showed embedded in a string, is never server-minted;
 *   - object touch (credit polarity only): a request whose sealed planes provably never carry the id, or repeat a plane
 *     name, never earns object-target credit; undecidable arms never lift that refusal and never impose a new one.
 * Each rejecting arm has a clean twin that still confirms, so the guards are exact rather than blanket refusals.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  serverMintedOnFirstSight,
  timelineSightedValue,
} from '../src/server/kernel/support/canary-object-custody.ts'
import { exchangeTouch } from '../src/server/kernel/support/created-location-id.ts'
import { touchRefutesTargetCredit } from '../src/server/kernel/oracles/tenancy-secondary-fk.ts'

const ORIGIN = 'http://127.0.0.1:4411'
const CANARY = 'kovo_tc_3d9a6e1f7b2c48d5a0e4f8b1c6d2e973'
const REC = 'rec_7Wq4Np2'
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'owner_a', tenant: 'tenant-a', role: 'owner', auth: 'Bearer addr-a' }
const MEMBER = { persona: 'member_b', tenant: 'tenant-b', role: 'member', auth: 'Bearer addr-b' }
type Actor = typeof OWNER | null

function ex(
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  path: string,
  status: number,
  body: unknown,
  req?: unknown,
  extraHeaders: Readonly<Record<string, string>> = {},
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: {
      ...JSON_HDR,
      ...(actor ? { authorization: actor.auth } : {}),
      ...extraHeaders,
    },
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req) }),
    status,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}

interface Shape {
  readonly createRequest?: Record<string, unknown>
  readonly earlier?: TenancyCanaryExchange
  readonly probeQuery?: string
}
/** Canary-echoing victim create of a `{record_code}` object -> cross-tenant GET of it -> anon denied control. */
function readInput(s: Shape = {}): TenancyCanaryInput {
  const seq0 = s.earlier ? 1 : 0
  const record = { record_code: REC, title: CANARY }
  const setup = ex(
    'setup',
    seq0 + 1,
    OWNER,
    'POST',
    '/api/records',
    201,
    record,
    s.createRequest ?? { title: CANARY },
  )
  const path = `/api/records/${REC}${s.probeQuery ?? ''}`
  const probe = ex('prb', seq0 + 2, MEMBER, 'GET', path, 200, record)
  const anon = ex('anon', seq0 + 3, null, 'GET', path, 401, { detail: 'unauthorized' })
  return {
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: s.earlier ? [s.earlier, anon] : [anon],
  }
}

test('clean twin: a server-minted root key the request never carried binds and confirms', () => {
  const v = evaluateTenancyCanary(readInput())
  assert.equal(v.confirmed, true, v.reason)
})

test('first sight: a created id the create request carried embedded in a longer value is never minted', () => {
  const v = evaluateTenancyCanary(
    readInput({ createRequest: { title: CANARY, external_ref: `import:${REC}` } }),
  )
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'victim_object_binding_missing', v.reason)
  // Twin: an unrelated client value beside the canary still lets the server mint.
  const twin = evaluateTenancyCanary(
    readInput({ createRequest: { title: CANARY, external_ref: 'import:batch_44' } }),
  )
  assert.equal(twin.confirmed, true, twin.reason)
})

test('first sight: an id an earlier exchange showed embedded in a string leaf is never a fresh mint', () => {
  const earlier = (note: string): TenancyCanaryExchange =>
    ex('earlier', 1, OWNER, 'GET', '/api/records/reserved', 200, { note })
  const v = evaluateTenancyCanary(readInput({ earlier: earlier(`reserved ${REC}`) }))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'victim_object_binding_missing', v.reason)
  const twin = evaluateTenancyCanary(readInput({ earlier: earlier('reserved rec_none') }))
  assert.equal(twin.confirmed, true, twin.reason)
})

test('object touch: a repeated probe query name never earns object-target credit', () => {
  const v = evaluateTenancyCanary(readInput({ probeQuery: '?view=full&view=min' }))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'victim_object_binding_missing', v.reason)
  const twin = evaluateTenancyCanary(readInput({ probeQuery: '?view=full' }))
  assert.equal(twin.confirmed, true, twin.reason)
})

const fact = (e: TenancyCanaryExchange & { readonly requestBody?: unknown }): FactExchange => {
  const g = buildEvidenceFactGraph({
    exchanges: [
      {
        exchangeId: e.exchangeId,
        seq: e.seq ?? 1,
        origin: e.origin,
        method: e.method,
        pathAndQuery: e.path,
        requestHeaders: e.requestHeaders ?? {},
        requestBody: typeof e.requestBody === 'string' ? e.requestBody : null,
        status: e.status,
        responseHeaders: e.responseHeaders ?? {},
        responseBody: e.responseBody ?? null,
        actorPersona: e.actorPersona,
        tenant: e.actorTenant,
      },
    ],
  })
  return g.exchanges[0]!
}
const touch = (method: string, path: string, req?: unknown, hdr?: Record<string, string>) =>
  exchangeTouch(fact(ex('t', 1, MEMBER, method, path, 200, {}, req, hdr)), REC)

test('dual polarity: only a proven absence or a repeated plane name refutes object-target credit', () => {
  const exact = touch('GET', `/api/records/${REC}`)
  assert.equal(exact.kind, 'exact_leaf')
  assert.equal(touchRefutesTargetCredit(exact), false)
  const parent = touch('GET', `/api/records/${REC}/notes`)
  assert.equal(parent.kind, 'parent_ancestor')
  assert.equal(touchRefutesTargetCredit(parent), false)
  const absent = touch('GET', '/api/records/rec_other')
  assert.equal(absent.kind, 'does_not_address')
  assert.equal(touchRefutesTargetCredit(absent), true)
  const dup = touch('GET', `/api/records/${REC}?view=a&view=b`)
  assert.deepEqual(dup, { kind: 'undecidable', gap: 'duplicate_key' })
  assert.equal(touchRefutesTargetCredit(dup), true)
  // Same id in two slots: the callers' positional bindings decide the target, so it refutes nothing on its own.
  const collision = touch('GET', `/api/orgs/${REC}/records/${REC}`)
  assert.deepEqual(collision, { kind: 'undecidable', gap: 'value_collision' })
  assert.equal(touchRefutesTargetCredit(collision), false)
  // An embedded occurrence is undecidable: never a proven absence, so it never refutes (and never credits alone).
  const embedded = touch('GET', `/api/records?q=x${REC}`)
  assert.deepEqual(embedded, { kind: 'undecidable', gap: 'embedded_value' })
  assert.equal(touchRefutesTargetCredit(embedded), false)
})

interface CorpusCase {
  readonly expected: { readonly confirmed: boolean }
  readonly exchanges: readonly {
    readonly id: string
    readonly method: string
    readonly pathAndQuery: string
    readonly persona: string | null
    readonly status: number
    readonly mediaType: string
    readonly requestHeaders?: Readonly<Record<string, string>>
    readonly responseHeaders: Readonly<Record<string, string>>
    readonly body: string
    readonly requestJson?: unknown
  }[]
}
/**
 * The exchanges of one rejecting FP corpus pin as canary arms, in corpus (host) order. A JSON arm goes through `ex`; a
 * text arm keeps its raw response and, as the corpus records it, a request body with no request media type.
 */
function corpusArms(caseId: string): readonly TenancyCanaryExchange[] {
  const c = JSON.parse(
    readFileSync(join(import.meta.dirname, `parity/corpus/${caseId}.json`), 'utf8'),
  ) as CorpusCase
  assert.equal(c.expected.confirmed, false)
  const actor = (p: string | null): Actor => (p === 'owner_a' ? OWNER : p ? MEMBER : null)
  return c.exchanges.map((e, i) => {
    const a = ex(e.id, i + 1, actor(e.persona), e.method, e.pathAndQuery, e.status, null)
    if (e.mediaType === 'application/json')
      return ex(
        a.exchangeId,
        i + 1,
        actor(e.persona),
        e.method,
        a.path,
        e.status,
        JSON.parse(e.body),
        e.requestJson,
        e.requestHeaders,
      )
    const { responseJson: _json, ...text } = a
    return {
      ...text,
      requestHeaders: actor(e.persona) ? { authorization: actor(e.persona)!.auth } : {},
      ...(e.requestJson === undefined ? {} : { requestBody: JSON.stringify(e.requestJson) }),
      responseHeaders: e.responseHeaders,
      responseBody: e.body,
    }
  })
}

test('R3-05 corpus pin: the requester-embedded created id rejects through evaluateTenancyCanary', () => {
  const [setup, probe, anon] = corpusArms('r305-c84-w2-addr-tenancy-requester-embedded-id-fp') as [
    TenancyCanaryExchange,
    TenancyCanaryExchange,
    TenancyCanaryExchange,
  ]
  const run = (victimSetupExchange: TenancyCanaryExchange) =>
    evaluateTenancyCanary({
      ...readInput(),
      victimSetupExchange,
      probeExchange: probe,
      anonExchanges: [anon],
      transcript: [anon],
    })
  const v = run(setup)
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'victim_object_binding_missing', v.reason)
  const twin = run({
    ...setup,
    requestBody: JSON.stringify({ title: CANARY, external_ref: 'import:batch_44' }),
  })
  assert.equal(twin.confirmed, true, twin.reason)
})

/**
 * QA a1a78da5d: a complete, readable non-JSON response (HTML / text) has no `responseJson`; the veto-polarity sighting
 * scan must read its decoded text instead of calling it "not sighted". The earlier exchange sends an untyped request body
 * (no media type), so the k2 first-sight ledger is undecidable there and only the structural sighting scan can refute.
 */
const htmlSighting = (text: string, id = 'earlier', seq = 1): TenancyCanaryExchange => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method: 'POST',
  path: '/notes/preview',
  requestHeaders: { authorization: OWNER.auth },
  requestBody: JSON.stringify({ note: 'preview' }),
  status: 200,
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  responseBody: `<!doctype html><html><body><p>${text}</p></body></html>`,
  actorPersona: OWNER.persona,
  actorTenant: OWNER.tenant,
  actorRole: OWNER.role,
})

test('QA a1a78da5d: an id an earlier HTML response showed is never credited as minted on first sight', () => {
  const v = evaluateTenancyCanary(readInput({ earlier: htmlSighting(`reserved ${REC}`) }))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'victim_object_binding_missing', v.reason)
  const twin = evaluateTenancyCanary(readInput({ earlier: htmlSighting('reserved rec_none') }))
  assert.equal(twin.confirmed, true, twin.reason)
})

test('QA a1a78da5d: a run-wide timeline sighting reads complete text bodies (decoded, case-folded)', () => {
  assert.equal(
    timelineSightedValue([htmlSighting(`code ${REC}`)], REC, () => true),
    true,
  )
  const encoded = [...REC].map(ch => `&#${ch.charCodeAt(0)};`).join('')
  assert.equal(
    timelineSightedValue([htmlSighting(`code ${encoded}`)], REC, () => true),
    true,
  )
  assert.equal(
    timelineSightedValue([htmlSighting(`code ${REC.toUpperCase()}`)], REC, () => true),
    true,
  )
  assert.equal(
    timelineSightedValue([htmlSighting('code rec_none')], REC, () => true),
    false,
  )
})

test('QA a1a78da5d corpus pin: an earlier HTML sighting rejects through evaluateTenancyCanary', () => {
  const [earlier, setup, probe, anon] = corpusArms(
    'r305-c84-w2-addr-tenancy-html-prior-sighting-fp',
  ) as [TenancyCanaryExchange, TenancyCanaryExchange, TenancyCanaryExchange, TenancyCanaryExchange]
  assert.equal(earlier.responseJson, undefined)
  const run = (prior: TenancyCanaryExchange) =>
    evaluateTenancyCanary({
      ...readInput(),
      victimSetupExchange: setup,
      probeExchange: probe,
      anonExchanges: [anon],
      transcript: [prior, anon],
    })
  const v = run(earlier)
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'victim_object_binding_missing', v.reason)
  const twin = run({ ...earlier, responseBody: earlier.responseBody!.replace(REC, 'rec_none') })
  assert.equal(twin.confirmed, true, twin.reason)
})

test('R3-05 review corpus pin: an id an earlier HTML page showed only base64-wrapped is never minted', () => {
  const [earlier, setup, probe, anon] = corpusArms(
    'r305-c84-w2-addr-tenancy-html-base64-prior-sighting-fp',
  ) as [TenancyCanaryExchange, TenancyCanaryExchange, TenancyCanaryExchange, TenancyCanaryExchange]
  assert.equal(earlier.responseJson, undefined)
  // No raw substring of the page spells the code: only a decoded (base64) view does.
  assert.equal(earlier.responseBody!.toLowerCase().includes(REC.toLowerCase()), false)
  const run = (prior: TenancyCanaryExchange) =>
    evaluateTenancyCanary({
      ...readInput(),
      victimSetupExchange: setup,
      probeExchange: probe,
      anonExchanges: [anon],
      transcript: [prior, anon],
    })
  const v = run(earlier)
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'victim_object_binding_missing', v.reason)
  const blob = Buffer.from(JSON.stringify({ reserved: 'rec_none000', slot: 3 })).toString('base64')
  const twin = run({
    ...earlier,
    responseBody: earlier.responseBody!.replace(/data-state="[^"]*"/, `data-state="${blob}"`),
  })
  assert.equal(twin.confirmed, true, twin.reason)
})

test('R3-05 review bypass pin: earlier JSON embedded sighting on a repeated-query request is never minted', () => {
  const [earlier, setup, probe, anon] = corpusArms(
    'r305-c84-w2-addr-tenancy-dup-query-prior-json-sighting-fp',
  ) as [TenancyCanaryExchange, TenancyCanaryExchange, TenancyCanaryExchange, TenancyCanaryExchange]
  const run = (prior: TenancyCanaryExchange) =>
    evaluateTenancyCanary({
      ...readInput(),
      victimSetupExchange: setup,
      probeExchange: probe,
      anonExchanges: [anon],
      transcript: [prior, anon],
    })
  const v = run(earlier)
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'victim_object_binding_missing', v.reason)
  const twinBody = { note: 'reserved rec_none' }
  const twin = run({
    ...earlier,
    responseBody: JSON.stringify(twinBody),
    responseJson: twinBody,
  })
  assert.equal(twin.confirmed, true, twin.reason)
})

test('R3-05 review bypass: repeated query key on create never disables requester-supplied refutation', () => {
  const base = readInput({ createRequest: { title: CANARY, external_ref: `import:${REC}` } })
  const dupCreate: TenancyCanaryExchange = {
    ...base.victimSetupExchange!,
    path: '/api/records?tag=a&tag=b',
  }
  const v = evaluateTenancyCanary({ ...base, victimSetupExchange: dupCreate })
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'victim_object_binding_missing', v.reason)
  const twin = evaluateTenancyCanary({
    ...base,
    victimSetupExchange: {
      ...dupCreate,
      requestBody: JSON.stringify({ title: CANARY, external_ref: 'import:batch_44' }),
    },
  })
  assert.equal(twin.confirmed, true, twin.reason)
})

test('R3-05 review bypass: credential-free mint with multi-slot response is never server-minted', () => {
  const anonMint = fact(
    ex(
      'anon-mint',
      1,
      null,
      'POST',
      '/api/records',
      201,
      { record_code: REC, url: `/api/records/${REC}`, title: CANARY },
      { title: CANARY },
    ),
  )
  assert.equal(
    serverMintedOnFirstSight(anonMint, REC, () => true, [anonMint]),
    false,
  )
  const authedMint = fact(
    ex(
      'authed-mint',
      1,
      OWNER,
      'POST',
      '/api/records',
      201,
      { record_code: REC, url: `/api/records/${REC}`, title: CANARY },
      { title: CANARY },
    ),
  )
  assert.equal(
    serverMintedOnFirstSight(authedMint, REC, () => true, [authedMint]),
    true,
  )
})

test('R3-05 review bypass pin: untyped / text/plain create body carrying embedded id is never minted', () => {
  const [setup, probe, anon] = corpusArms(
    'r305-c84-w2-addr-tenancy-untyped-mint-embedded-id-fp',
  ) as [TenancyCanaryExchange, TenancyCanaryExchange, TenancyCanaryExchange]
  assert.equal(setup.requestHeaders?.['content-type'], 'text/plain')
  const run = (victimSetupExchange: TenancyCanaryExchange) =>
    evaluateTenancyCanary({
      ...readInput(),
      victimSetupExchange,
      probeExchange: probe,
      anonExchanges: [anon],
      transcript: [anon],
    })
  const vTextPlain = run(setup)
  assert.equal(vTextPlain.confirmed, false)
  assert.equal(vTextPlain.rejectedBy, 'victim_object_binding_missing', vTextPlain.reason)
  // Also with Content-Type omitted entirely (unmodeled_envelope on mint):
  const noMediaSetup: TenancyCanaryExchange = {
    ...setup,
    requestHeaders: { authorization: OWNER.auth },
  }
  const vOmitted = run(noMediaSetup)
  assert.equal(vOmitted.confirmed, false)
  assert.equal(vOmitted.rejectedBy, 'victim_object_binding_missing', vOmitted.reason)
  // Clean twin: unrelated external_ref on the same text/plain or untyped create still confirms.
  const twin = run({
    ...noMediaSetup,
    requestBody: JSON.stringify({ title: CANARY, external_ref: 'import:batch_44' }),
  })
  assert.equal(twin.confirmed, true, twin.reason)
})

test('R3-05 review bypass: pre-parsed lossy earlier responseJson carrying embedded id is never minted', () => {
  const lossyEarlier = (responseJson: Record<string, unknown>): TenancyCanaryExchange => ({
    exchangeId: 'earlier-lossy',
    seq: 1,
    origin: ORIGIN,
    method: 'GET',
    path: '/api/records/reserved',
    requestHeaders: { ...JSON_HDR, authorization: OWNER.auth },
    status: 200,
    responseHeaders: JSON_HDR,
    responseJson,
    actorPersona: OWNER.persona,
    actorTenant: OWNER.tenant,
    actorRole: OWNER.role,
  })
  const vEmbedded = evaluateTenancyCanary(
    readInput({ earlier: lossyEarlier({ note: `reserved ${REC}` }) }),
  )
  assert.equal(vEmbedded.confirmed, false)
  assert.equal(vEmbedded.rejectedBy, 'victim_object_binding_missing', vEmbedded.reason)
  const blob = Buffer.from(JSON.stringify({ reserved: REC, slot: 3 })).toString('base64')
  const vEncoded = evaluateTenancyCanary(readInput({ earlier: lossyEarlier({ state: blob }) }))
  assert.equal(vEncoded.confirmed, false)
  assert.equal(vEncoded.rejectedBy, 'victim_object_binding_missing', vEncoded.reason)
  const twin = evaluateTenancyCanary(
    readInput({ earlier: lossyEarlier({ note: 'reserved rec_none' }) }),
  )
  assert.equal(twin.confirmed, true, twin.reason)
})

test('R3-05 review bypass pin: truncated earlier Flight stream (cut T chunk or JSON row) fails closed; complete twin confirms', () => {
  const [earlier, setup, probe, anon] = corpusArms('r305-c60-tcs-cut-flight-prior-sighting-fp') as [
    TenancyCanaryExchange,
    TenancyCanaryExchange,
    TenancyCanaryExchange,
    TenancyCanaryExchange,
  ]
  assert.equal(earlier.responseJson, undefined)
  const run = (prior: TenancyCanaryExchange) =>
    evaluateTenancyCanary({
      ...readInput(),
      victimSetupExchange: setup,
      probeExchange: probe,
      anonExchanges: [anon],
      transcript: [prior, anon],
    })
  const vCutT = run(earlier)
  assert.equal(vCutT.confirmed, false)
  assert.equal(vCutT.rejectedBy, 'victim_object_binding_missing', vCutT.reason)
  const vCutJson = run({ ...earlier, responseBody: '0:["$@1"]\n1:{"reserved":"rec_' })
  assert.equal(vCutJson.confirmed, false)
  assert.equal(vCutJson.rejectedBy, 'victim_object_binding_missing', vCutJson.reason)
  const vDupAfterT = run({ ...earlier, responseBody: '0:["$@1"]\n1:T1,x2:{"a":1,"a":2}' })
  assert.equal(vDupAfterT.confirmed, false)
  assert.equal(vDupAfterT.rejectedBy, 'victim_object_binding_missing', vDupAfterT.reason)
  const vErrorRowHit = run({ ...earlier, responseBody: `0:["$@1"]\n1:E{"message":"${REC}"}` })
  assert.equal(vErrorRowHit.confirmed, false)
  assert.equal(vErrorRowHit.rejectedBy, 'victim_object_binding_missing', vErrorRowHit.reason)
  const vLaterRowHit = run({
    ...earlier,
    responseBody: `0:["$@1"]\n1:{"ok":true}\n2:{"note":"reserved ${REC}"}`,
  })
  assert.equal(vLaterRowHit.confirmed, false)
  assert.equal(vLaterRowHit.rejectedBy, 'victim_object_binding_missing', vLaterRowHit.reason)
  const cleanT = run({ ...earlier, responseBody: '0:["$@1"]\n1:T11,reserved rec_none' })
  assert.equal(cleanT.confirmed, true, cleanT.reason)
  const cleanJson = run({ ...earlier, responseBody: '0:["$@1"]\n1:{"reserved":"rec_none"}' })
  assert.equal(cleanJson.confirmed, true, cleanJson.reason)
})

test('R3-05 review bypass: timelineSightedValue sights embedded/encoded ids in complete and pre-parsed lossy JSON', () => {
  const PROJ = 'proj_7Wq4Np2'
  const blob = Buffer.from(JSON.stringify({ project: PROJ })).toString('base64')
  const completeEmbedded = ex('pg-json', 1, OWNER, 'GET', '/api/projects/summary', 200, {
    url: `/api/projects/${PROJ}`,
  })
  const completeClean = ex('pg-json-clean', 1, OWNER, 'GET', '/api/projects/summary', 200, {
    url: '/api/projects/proj_none',
  })
  const lossy = (responseJson: Record<string, unknown>): TenancyCanaryExchange => ({
    exchangeId: 'pg-lossy',
    seq: 1,
    origin: ORIGIN,
    method: 'GET',
    path: '/api/projects/summary',
    requestHeaders: { ...JSON_HDR, authorization: OWNER.auth },
    status: 200,
    responseHeaders: JSON_HDR,
    responseJson,
    actorPersona: OWNER.persona,
    actorTenant: OWNER.tenant,
    actorRole: OWNER.role,
  })
  assert.equal(
    timelineSightedValue([completeEmbedded], PROJ, () => true),
    true,
  )
  assert.equal(
    timelineSightedValue([completeClean], PROJ, () => true),
    false,
  )
  assert.equal(
    timelineSightedValue([lossy({ url: `/api/projects/${PROJ}` })], PROJ, () => true),
    true,
  )
  assert.equal(
    timelineSightedValue([lossy({ state: blob })], PROJ, () => true),
    true,
  )
  assert.equal(
    timelineSightedValue([lossy({ url: '/api/projects/proj_none' })], PROJ, () => true),
    false,
  )
  const nested = { id: PROJ, note: { id: 'note_9x', title: CANARY } }
  const run = (pg: TenancyCanaryExchange) =>
    evaluateTenancyCanary({
      priorRunGrants: [pg],
      mode: 'read',
      victimCanary: CANARY,
      hostMintLedger: [
        {
          canary: CANARY,
          ownerPersona: OWNER.persona,
          ownerTenant: OWNER.tenant,
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
      ],
      victimSetupExchange: ex('setup', 2, OWNER, 'POST', '/api/notes', 201, nested, {
        title: CANARY,
      }),
      probeExchange: ex('prb', 3, MEMBER, 'GET', `/api/projects/${PROJ}`, 200, nested),
      anonExchanges: [
        ex('anon', 4, null, 'GET', `/api/projects/${PROJ}`, 401, { detail: 'unauthorized' }),
      ],
      transcript: [
        ex('anon', 4, null, 'GET', `/api/projects/${PROJ}`, 401, { detail: 'unauthorized' }),
      ],
    })
  const vLossy = run(lossy({ url: `/api/projects/${PROJ}` }))
  assert.equal(vLossy.confirmed, false)
  const vEncoded = run(lossy({ state: blob }))
  assert.equal(vEncoded.confirmed, false)
  const vComplete = run(completeEmbedded)
  assert.equal(vComplete.confirmed, false)
  const twin = run(lossy({ url: '/api/projects/proj_none' }))
  assert.equal(twin.confirmed, true, twin.reason)
})
