/**
 * QA 6bade8aad (@kernel, hermetic, <5s): repeated / case-folded request header names never bind a header plane.
 *
 * A folded header plane keeps one copy of `Prefer` + `prefer` (or ` Accept` + `accept`) while a first-wins server reads
 * the other. Two fences close the class:
 *  1. source (`fact-graph/builder.ts` `lowerHeaders`, FIX-QA-6BADE8AAD-BUILDER-LOWER-HEADERS): a built exchange that
 *     repeats a name fails graph integrity, so every corpus pin below rejects at `transcript_integrity_failed`;
 *  2. sibling sites (FIX-QA-6BADE8AAD-HEADER-FOLD-SIBLINGS): `buildOracleFactGraph` dedups same-id records on a folded
 *     header fingerprint, so a clean copy in an earlier slot hides the raw repeat of the transcript copy the premise
 *     cites. The raw record guards (`repeatsHeaderName`) in the transcript index (`indexTx`: owner / member / alive /
 *     specificity / re-denial witnesses), the dynamic-premise seal (`sealCtx`: the probe) and the tenancy audience
 *     witness (`scopesAudience`: control, probe, anchor) reject those past the integrity fence.
 * Every clean twin (the shadowed first copy dropped) still confirms.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  type IntraTenantRbacExchange,
  type IntraTenantRolePremise,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { validateDynamicPremise } from '../src/server/kernel/causal/rbac-dynamic-premise-eval.ts'
import {
  nonCredHeadersMatch,
  repeatsHeaderName,
} from '../src/server/kernel/support/request-credentials.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { scopesAudience } from '../src/server/kernel/oracles/tenancy-control-audience.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { principalRelationOf } from '../src/server/kernel/oracles/intra-tenant-rbac-twin.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'

const ORIGIN = 'http://127.0.0.1'
const CORPUS_DIR = join(import.meta.dirname, 'parity', 'corpus')
const PREFIX = 'r305-qa-6bade8aad-header-fold-'
const TENANCY_CANARY_RE = /kovo_tc_[0-9a-fA-F]{32}/i

interface CorpusEx {
  readonly id: string
  readonly arm: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly requestHeaders: Readonly<Record<string, string>>
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly requestJson?: unknown
  readonly body: string
}
interface Persona {
  readonly handle: string
  readonly role: string
  readonly tenant: string
  readonly headerName: string
  readonly headerValue: string
}
interface RbacPin {
  readonly premise: IntraTenantRolePremise
  readonly privilegedControl: string
  readonly before?: string
  readonly after?: string
  readonly anon: readonly string[]
  readonly targetTenant: string
  readonly readbackMarker?: string
  readonly readbackField?: string
}
interface TenancyPin {
  readonly mode: 'read'
  readonly anchor: string
  readonly anon: readonly string[]
  readonly controls: readonly string[]
}
interface HeaderFoldPin {
  readonly oracle: 'intra_tenant_rbac_bfla' | 'tenancy_canary'
  readonly expectedRejectedBy: string
  readonly cleanTwin: { readonly exchange: string; readonly dropHeader: string }
  readonly rbac?: RbacPin
  readonly tenancy?: TenancyPin
}
interface Case {
  readonly id: string
  readonly side: 'fp'
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly personas: readonly Persona[]
  readonly exchanges: readonly CorpusEx[]
  readonly headerFoldPin: HeaderFoldPin
}
type Remap = (e: CorpusEx) => CorpusEx
interface Verdict {
  readonly confirmed: boolean
  readonly rejectedBy: string | null | undefined
  readonly reason: string
}

const load = (suffix: string): Case =>
  JSON.parse(readFileSync(join(CORPUS_DIR, `${PREFIX}${suffix}.json`), 'utf8')) as Case

const parseQuery = (pq: string): Record<string, string> => {
  const i = pq.indexOf('?')
  return i < 0 ? {} : Object.fromEntries(new URLSearchParams(pq.slice(i + 1)))
}
const parseJson = (b: string): unknown => {
  try {
    return JSON.parse(b)
  } catch {
    return undefined
  }
}
/** The parity harness's corpus -> oracle exchange mapping (persona credential first, then the recorded headers). */
function toExchange(c: Case, e: CorpusEx, seq: number): Ex {
  const p = e.persona ? c.personas.find(x => x.handle === e.persona) : undefined
  const json = parseJson(e.body)
  return {
    exchangeId: e.id,
    seq,
    origin: ORIGIN,
    method: e.method,
    path: e.pathAndQuery,
    query: parseQuery(e.pathAndQuery),
    requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...e.requestHeaders },
    ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
    status: e.status,
    responseHeaders: e.responseHeaders,
    responseBody: e.body,
    ...(json !== undefined ? { responseJson: json } : {}),
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
  }
}

type ExRemap = (e: Ex) => Ex
type Ex = IntraTenantRbacExchange & TenancyCanaryExchange
/**
 * `cleanAhead`: same-id clean copies (the case before `exRemap`) ride `controlExchanges`, ahead of the transcript in the
 * oracle graph, so the folded dedup keeps the clean copy and graph integrity holds.
 */
function rbacVerdict(
  c: Case,
  remap: Remap,
  exRemap: ExRemap = e => e,
  cleanAhead: readonly string[] = [],
): Verdict {
  const pin = c.headerFoldPin.rbac!
  const clean = c.exchanges.map(remap).map((e, i) => toExchange(c, e, i + 1))
  const exs = clean.map(exRemap)
  const byId = new Map(exs.map(e => [e.exchangeId, e]))
  const probe = exs[c.exchanges.findIndex(e => e.arm === 'probe')]!
  const res = evaluateIntraTenantRbac({
    probeExchange: probe,
    premise: pin.premise,
    targetTenant: pin.targetTenant,
    privilegedControlExchange: byId.get(pin.privilegedControl)!,
    ...(pin.before ? { beforeReadExchange: byId.get(pin.before)! } : {}),
    ...(pin.after ? { afterReadExchange: byId.get(pin.after)! } : {}),
    ...(pin.readbackMarker ? { readbackMarker: pin.readbackMarker } : {}),
    ...(pin.readbackField ? { readbackField: pin.readbackField } : {}),
    anonExchanges: pin.anon.map(id => byId.get(id)!),
    ...(cleanAhead.length > 0
      ? { controlExchanges: clean.filter(e => cleanAhead.includes(e.exchangeId)) }
      : {}),
    transcript: exs.filter(e => e.exchangeId !== probe.exchangeId),
  })
  return { confirmed: res.confirmed, rejectedBy: res.rejectedBy, reason: res.reason }
}

function tenancyVerdict(c: Case, remap: Remap): Verdict {
  const pin = c.headerFoldPin.tenancy!
  const exs = c.exchanges.map(remap).map((e, i) => toExchange(c, e, i + 1))
  const byId = new Map(exs.map(e => [e.exchangeId, e]))
  const probe = exs[c.exchanges.findIndex(e => e.arm === 'probe')]!
  const anchor = byId.get(pin.anchor)!
  const victimCanary = TENANCY_CANARY_RE.exec(anchor.responseBody ?? '')?.[0] ?? ''
  const excluded = new Set([anchor.exchangeId, probe.exchangeId])
  const res = evaluateTenancyCanary({
    mode: pin.mode,
    victimCanary,
    hostMintLedger: [
      {
        canary: victimCanary,
        ownerPersona: anchor.actorPersona ?? '',
        ownerTenant: anchor.actorTenant ?? '',
        purpose: 'victim_seed',
        mintedInExchangeId: anchor.exchangeId,
      },
    ],
    victimSetupExchange: anchor,
    probeExchange: probe,
    anonExchanges: pin.anon.map(id => byId.get(id)!),
    controlExchanges: pin.controls.map(id => byId.get(id)!),
    transcript: exs.filter(e => !excluded.has(e.exchangeId)),
    priorRunGrants: [],
  })
  return { confirmed: res.confirmed, rejectedBy: res.rejectedBy, reason: res.reason }
}

const verdict = (c: Case, remap: Remap = e => e): Verdict =>
  c.headerFoldPin.oracle === 'tenancy_canary' ? tenancyVerdict(c, remap) : rbacVerdict(c, remap)

/** Drop header `name` (exact case) from exchange `id`. */
const dropHeader =
  (id: string, name: string): Remap =>
  e =>
    e.id !== id
      ? e
      : {
          ...e,
          requestHeaders: Object.fromEntries(
            Object.entries(e.requestHeaders).filter(([k]) => k !== name),
          ),
        }
/** Prepend a first, shadowed copy `name: value` to exchange `id` (the folded plane keeps the later copy). */
const shadowFirst =
  (id: string, name: string, value: string): Remap =>
  e =>
    e.id !== id ? e : { ...e, requestHeaders: { [name]: value, ...e.requestHeaders } }
const both =
  (a: Remap, b: Remap): Remap =>
  e =>
    b(a(e))
const twinOf = (c: Case): Remap =>
  dropHeader(c.headerFoldPin.cleanTwin.exchange, c.headerFoldPin.cleanTwin.dropHeader)

function assertRejects(v: Verdict, code: string, label: string): void {
  assert.equal(v.confirmed, false, `${label}: expected a rejection, got confirmed`)
  assert.equal(v.rejectedBy, code, `${label}: ${v.reason}`)
}

/** Prepend a first, differently-cased copy of the record's first request header (another value): folds onto it. */
const shadowRaw =
  (id: string): ExRemap =>
  e => {
    if (e.exchangeId !== id) return e
    const [name] = Object.keys(e.requestHeaders ?? {})
    assert.ok(name, `${id} carries no request header to shadow`)
    const shadow = name === name.toUpperCase() ? ` ${name}` : name.toUpperCase()
    return { ...e, requestHeaders: { [shadow]: 'kovo-shadow-copy', ...e.requestHeaders } }
  }

test('QA 6bade8aad: repeatsHeaderName fails closed on trimmed, case-folded repeats of the raw record', () => {
  assert.equal(repeatsHeaderName({ requestHeaders: { accept: 'a', 'x-api-version': '2' } }), false)
  assert.equal(repeatsHeaderName({ requestHeaders: { Prefer: 'a', prefer: 'b' } }), true)
  assert.equal(
    repeatsHeaderName({ requestHeaders: { 'x-role ': 'admin', 'x-role': 'member' } }),
    true,
  )
  // A credential name repeats too: a first-wins server authenticates the first copy.
  assert.equal(repeatsHeaderName({ requestHeaders: { Cookie: 'sid=a', cookie: 'sid=b' } }), true)
  // Whitespace-padded names fold onto the bare name exactly as the fact plane trims them.
  assert.equal(repeatsHeaderName({ requestHeaders: { ' Accept': 'text/html', accept: 'a' } }), true)
  assert.equal(repeatsHeaderName({ requestHeaders: { '\tPREFER\t': 'x', ' prefer ': 'y' } }), true)
  // Empty / whitespace-only names fold onto one another; a lone one repeats nothing.
  assert.equal(repeatsHeaderName({ requestHeaders: { '': 'a', '  ': 'b' } }), true)
  assert.equal(repeatsHeaderName({ requestHeaders: { '': 'a', accept: 'b' } }), false)
  assert.equal(repeatsHeaderName({ requestHeaders: null }), false)
  assert.equal(repeatsHeaderName({}), false)
  // A folded plane agrees with its clean twin: only the raw record still shows the repeat.
  const fold = (raw: Record<string, string>) => ({
    requestHeaders: Object.fromEntries(
      Object.entries(raw).map(([k, v]) => [k.trim().toLowerCase(), v]),
    ),
    attestedAuthHeaders: [],
  })
  const padded = { cookie: 'sid=b', ' Accept': 'text/html', accept: 'application/json' }
  assert.equal(
    nonCredHeadersMatch(fold({ cookie: 'sid=a', accept: 'application/json' }), fold(padded)),
    true,
  )
  assert.equal(repeatsHeaderName({ requestHeaders: padded }), true)
})

test('QA 6bade8aad corpus pins: every header-fold FP rejects at the integrity fence and its clean twin confirms', () => {
  const ids = readdirSync(CORPUS_DIR)
    .filter(f => f.startsWith(PREFIX) && f.endsWith('.json'))
    .map(f => f.slice(PREFIX.length, -'.json'.length))
  assert.deepEqual(ids.sort(), [
    'control-audience-fp',
    'padded-owner-sib-fp',
    'page-gate-fp',
    'read-framing-fp',
    'sibling-denial-fp',
  ])
  const covered = new Set<string>()
  for (const id of ids) {
    const c = load(id)
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    for (const f of c.covers.files) covered.add(f)
    assertRejects(verdict(c), c.headerFoldPin.expectedRejectedBy, c.id)
    const twin = verdict(c, twinOf(c))
    assert.equal(twin.confirmed, true, `${c.id} clean twin: ${twin.rejectedBy} ${twin.reason}`)
  }
  for (const f of [
    'src/server/kernel/oracles/intra-tenant-rbac-read-premise.ts',
    'src/server/kernel/oracles/tenancy-control-audience.ts',
    'src/server/kernel/oracles/intra-tenant-rbac-premises.ts',
  ])
    assert.ok(covered.has(f), `no header-fold pin covers ${f}`)
})

/** Witness ids of each dynamic premise pin, with the code a raw repeat on the transcript copy rejects at. */
const PAST_FENCE: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  'sibling-denial-fp': {
    owner_sib: 'sibling_witness_not_found',
    member_sib: 'sibling_witness_not_found',
    member_alive: 'denial_witness_session_unproven',
  },
  'page-gate-fp': {
    owner_page: 'page_gate_owner_not_ok',
    member_page: 'page_gate_member_not_denied',
    member_alive: 'denial_witness_session_unproven',
  },
  'read-framing-fp': {
    own_w: 'sibling_witness_not_found',
    member_w: 'sibling_witness_not_found',
    // `member_spec` (the member's 2xx on another object) cannot ride `controlExchanges`: a lower-role control serving
    // the probed handler vetoes the clean twin itself. It indexes through the same `indexTx` void.
    member_redeny: 'sibling_witness_not_found',
  },
}

test('QA 6bade8aad premises past the integrity fence: a raw repeat on any transcript witness voids it', () => {
  for (const [id, witnesses] of Object.entries(PAST_FENCE)) {
    const c = load(id)
    const twin = twinOf(c)
    for (const [w, code] of Object.entries(witnesses)) {
      // The clean same-id copy alone changes nothing: the twin still confirms.
      const base = rbacVerdict(c, twin, e => e, [w])
      assert.equal(
        base.confirmed,
        true,
        `${id}/${w} clean copy ahead: ${base.rejectedBy} ${base.reason}`,
      )
      const v = rbacVerdict(c, twin, shadowRaw(w), [w])
      assert.notEqual(v.rejectedBy, 'transcript_integrity_failed', `${id}/${w}: fence must hold`)
      assertRejects(v, code, `${id}/${w}`)
    }
  }
})

test('QA 6bade8aad premises: a probe whose raw record repeats a header name never seals the premise', () => {
  for (const id of Object.keys(PAST_FENCE)) {
    const c = load(id)
    const pin = c.headerFoldPin.rbac!
    const exs = c.exchanges.map(twinOf(c)).map((e, i) => toExchange(c, e, i + 1))
    const probe = exs[c.exchanges.findIndex(e => e.arm === 'probe')]!
    const graph = buildOracleFactGraph(exs)
    assert.equal(graph.integrity.ok, true)
    const ctx = (p: Ex) => ({
      graph,
      transcript: exs.filter(e => e.exchangeId !== probe.exchangeId),
      probe: p,
      pf: graph.exchangesById.get(oracleFactId(probe))!,
      tenant: probe.actorTenant ?? '',
      atLeast: (r: string | null) => r === pin.premise.requiredRole,
      privControlKey: oracleFactId(exs.find(e => e.exchangeId === pin.privilegedControl)!),
      readbackMarker: pin.readbackMarker ?? null,
      principals: principalRelationOf(graph, exs),
    })
    const premise = pin.premise as Parameters<typeof validateDynamicPremise>[0]
    const shadowed = shadowRaw(probe.exchangeId)(probe)
    const v = validateDynamicPremise(premise, ctx(shadowed))
    assert.equal(v.ok, false, `${id}: shadowed probe sealed`)
    assert.equal(v.ok ? null : v.code, 'unverified_role_restriction_premise', id)
    // The clean probe seals and the premise holds on the same graph.
    const clean = validateDynamicPremise(premise, ctx(probe))
    assert.equal(clean.ok, true, `${id}: ${clean.ok ? '' : `${clean.code} ${clean.reason}`}`)
  }
})

test('QA 6bade8aad n9: a raw repeat on the audience control, the probe or the anchor never scopes', () => {
  const c = load('control-audience-fp')
  const pin = c.headerFoldPin.tenancy!
  const exs = c.exchanges.map(twinOf(c)).map((e, i) => toExchange(c, e, i + 1))
  const byId = new Map(exs.map(e => [e.exchangeId, e]))
  const graph = buildOracleFactGraph(exs)
  const fact = (e: Ex) => graph.exchangesById.get(oracleFactId(e))!
  const [ctl, probe, anchor] = [
    byId.get(pin.controls[0]!)!,
    byId.get('prb')!,
    byId.get(pin.anchor)!,
  ]
  const scopes = (cx: Ex, px: Ex, ax: Ex): boolean =>
    scopesAudience(cx, fact(ctl), fact(probe), px, ax, fact(anchor))
  assert.equal(scopes(ctl, probe, anchor), true)
  for (const id of [ctl, probe, anchor].map(e => e.exchangeId)) {
    const s = shadowRaw(id)
    assert.equal(scopes(s(ctl), s(probe), s(anchor)), false, id)
  }
})

test('QA 6bade8aad R3-05 review pin: a whitespace-padded repeat on the owner sibling transcript copy voids it', () => {
  const c = load('padded-owner-sib-fp')
  const twin = twinOf(c)
  // The padded first copy (the corpus record) re-added to the transcript copy only; the clean twin rides ahead.
  const padded: ExRemap = e =>
    e.exchangeId !== 'owner_sib'
      ? e
      : { ...e, requestHeaders: { ' Accept': 'text/html', ...e.requestHeaders } }
  assert.equal(repeatsHeaderName(padded(toExchange(c, c.exchanges[0]!, 1))), true)
  const base = rbacVerdict(c, twin, e => e, ['owner_sib'])
  assert.equal(base.confirmed, true, `clean copy ahead: ${base.rejectedBy} ${base.reason}`)
  const v = rbacVerdict(c, twin, padded, ['owner_sib'])
  assert.notEqual(v.rejectedBy, 'transcript_integrity_failed', 'fence must hold')
  assertRejects(v, 'sibling_witness_not_found', 'padded owner_sib past the fence')
})
