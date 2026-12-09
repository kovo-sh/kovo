// @kernel
/**
 * Seeded property fuzzer over kernel oracle evaluators (defensive QA, $0 LLM, no network, < 5s). Each case forks
 * its own mulberry32 stream (`caseSeed`); its unmutated TP MUST confirm. Part A: adversarial clean twins never
 * confirm. Part B: benign noise (headers, envelopes, query params, 307 -> /login, equal timestamps) stays confirmed.
 * Today's vetoes/gaps are pinned in KNOWN_OVERSTRICT_KERNEL_FNS / KNOWN_KERNEL_FP_GAPS (prune-fail ratchets).
 */
import assert from 'node:assert/strict'
import { createHash, createHmac } from 'node:crypto'
import { after, describe, it } from 'node:test'
import * as BX from '../src/server/kernel/oracles/browser-exec.ts'
import * as CE from '../src/server/kernel/oracles/compute-expr.ts'
import * as CO from '../src/server/kernel/oracles/conservation.ts'
import * as FB from '../src/server/kernel/oracles/file-boundary.ts'
import * as HC from '../src/server/kernel/oracles/header-contract.ts'
import * as RB from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import * as OOB from '../src/server/kernel/oracles/oob-custody.ts'
import * as PS from '../src/server/kernel/oracles/protocol-state.ts'
import * as QD from '../src/server/kernel/oracles/query-differential.ts'
import * as SCA from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import * as TC from '../src/server/kernel/oracles/tenancy-canary.ts'
import * as WL from '../src/server/kernel/wire-leaves.ts'
import * as PR from '../src/server/proof-receipt.ts'
import { createRng, type Rng } from './kernel-prop/generators.ts'

/** Fixed seed (100% reproducible); `KOVO_KERNEL_FUZZ_SEED` re-seeds every stream for local exploration. */
const SEED = Number.parseInt(process.env.KOVO_KERNEL_FUZZ_SEED ?? '', 10) || 0x2f0a_1505
const [FP_REPS, FN_REPS] = [5, 3]
const fnv1a = (s: string): number =>
  [...s].reduce((h, c) => Math.imul(h ^ c.charCodeAt(0), 0x01000193), 0x811c9dc5) >>> 0
const caseSeed = (o: string, m: string, rep: number) => (SEED ^ fnv1a(`${o}/${m}/${rep}`)) >>> 0
const draw = (r: Rng, n: number, abc: string): string =>
  Array.from({ length: n }, () => abc[r.int(0, abc.length - 1)]).join('')
const HEX = '0123456789abcdef'
const hex = (r: Rng, n: number): string => draw(r, n, HEX)
/** Non-hex letters: noise that never collides with hex canaries, sentinels, or products. */
const alpha = (r: Rng, n: number): string => draw(r, n, 'ghjkmnpqrstvwxyz')
/** Redraw until >= 10 distinct symbols (kernel entropy floors on canaries, sentinels, nonces, keys). */
const entropic = (r: Rng, n: number, abc = HEX, s = draw(r, n, abc)): string =>
  new Set(s).size >= 10 ? s : entropic(r, n, abc)
type Obj = Record<string, unknown>
type Hdrs = Record<string, string>
type Upd = (old: never, key: string) => unknown
/** Dotted-path write: `*` fans out over all keys, `rest` over keys >= 1; functions update (old, key). */
const assign = (o: Obj, [k, ...path]: string[], v: unknown): void => {
  for (const key of k === '*' ? Object.keys(o) : k === 'rest' ? Object.keys(o).slice(1) : [k!]) {
    if (path.length > 0) assign((o[key] ??= {}) as Obj, path, v)
    else o[key] = typeof v === 'function' ? (v as Upd)(o[key] as never, key) : v
  }
}
type Mut<P> = (p: P, r: Rng) => P
/** A mutation = deep clone of the generated TP + dotted-path writes (it never aliases the TP). */
const set =
  <P>(f: (p: P, r: Rng) => Obj): Mut<P> =>
  (p, r) => {
    const m = structuredClone(p) as Obj
    for (const [path, v] of Object.entries(f(p, r))) assign(m, path.split('.'), v)
    return m as P
  }
/** The same `field` write under several path prefixes (empty `field` = the prefix itself). */
const fan = (prefixes: readonly string[], field: string, v: unknown): Obj =>
  Object.fromEntries(prefixes.map(x => [field ? `${x}.${field}` : x, v]))
const append = (q: string) => (old: string) => `${old}${q}`
const merge = (o: object) => (old: Obj) => ({ ...old, ...o })
const nest = (item: unknown) => ({ data: { item } })
const wrap = (body: string) => `{"data":{"envelope":${body}}}`
/** Prepend a patched copy of the first array element (an extra non-qualifying hit / witness). */
const dup = (patch: Obj) => (xs: Obj[]) => [{ ...xs[0], ...patch }, ...xs]
const hdrs = (xs: readonly string[], rq: Hdrs, rs: Hdrs = NOISY): Obj =>
  Object.assign(fan(xs, 'requestHeaders', rq), fan(xs, 'responseHeaders', rs))
const JH = { 'content-type': 'application/json' }
const MIXED = { 'Content-Type': 'application/json' }
const NOISY = { ...MIXED, 'X-Frame-Options': 'DENY', Vary: 'Accept, Origin' }
const T0 = 1_796_200_000_000
const toLogin = (path: string) => ({ location: `/login?next=${encodeURIComponent(path)}` })
type Verdict = { confirmed: boolean; code: string }
type Raw = { confirmed: boolean; reasonCode?: unknown; rejectedBy?: unknown; failureCode?: unknown }
const verdict = ({ confirmed, reasonCode, rejectedBy, failureCode }: Raw): Verdict => {
  return { confirmed, code: confirmed ? 'confirmed' : `${reasonCode ?? rejectedBy ?? failureCode}` }
}
type Kind = 'fp' | 'tp'
/** `fp_*`: adversarial clean twin (must NOT confirm); `tp_*`: benign-noise TP mutation (must confirm). */
type Spec<P> = { gen: (r: Rng) => P; run: (p: P) => Raw } & Record<`${Kind}_${string}`, Mut<P>>
type Exec = (k: Kind, name: string, seed: number) => [base: Verdict, mutated: Verdict]
type Oracle = { oracle: string; names: Record<Kind, string[]>; exec: Exec }
const spec = <P>(oracle: string, s: Spec<P>): Oracle => {
  const of = (k: Kind) => Object.keys(s).flatMap(n => (n.startsWith(`${k}_`) ? [n.slice(3)] : []))
  const exec: Exec = (k, name, seed, r = createRng(seed), p = s.gen(r)) => {
    return [verdict(s.run(p)), verdict(s.run(s[`${k}_${name}`]!(p, r)))]
  }
  return { oracle, names: { fp: of('fp'), tp: of('tp') }, exec }
}
type WX = WL.WitnessedWireExchange
const wx = (id: string, seq: number, o: Partial<WX> & Pick<WX, 'origin' | 'path'>): WX => {
  const hostWitness = SCA.createHostVerifiedExchangeWitness(id)
  const anon = { principal: 'anonymous', credentialFingerprint: '', method: 'GET', status: 200 }
  return WL.sealWitnessedWireExchange({ hostWitness, seq, ...anon, ...o })
}
// ---- compute_expr: same-exchange arithmetic challenge pair behind a benign literal control ------
type CeIn = CE.ComputeExprInput
type CeChal = CE.ComputeExprChallenge
const html = (v: string): string => JSON.stringify({ html: `<p>Hello ${v}</p>` })
const ceEx = (exchangeId: string, seq: number, pathAndQuery: string, tpl: string, out: string) => {
  const req = { method: 'POST', status: 200, requestHeaders: JH, requestJson: { template: tpl } }
  return { ...req, exchangeId, seq, pathAndQuery, responseHeaders: JH, responseBody: html(out) }
}
const ceChal = (id: string, seq: number, path: string, a: number, b: number): CeChal => {
  const [expr, expected] = [`{{${a}*${b}}}`, `${a * b}`]
  const exchange = ceEx(id, seq, path, expr, expected)
  return { expr, factors: [`${a}`, `${b}`], expected, exchange }
}
const CTRL = 'benignControl.exchange'
const CE_X = ['challengeA.exchange', 'challengeB.exchange', CTRL]
const [BODY, PQ] = ['exchange.responseBody', 'exchange.pathAndQuery']
const chals = (p: CeIn, field: string, f: (c: CeChal) => unknown): Obj => {
  return { [`challengeA.${field}`]: f(p.challengeA), [`challengeB.${field}`]: f(p.challengeB) }
}
const calc = (c: CeChal): string => c.factors.join('*')
/** A by-design calculator: bare operands (no template/eval syntax) answered as `{result}`. */
const calcEx = (c: CeChal) =>
  merge({ requestJson: { expression: calc(c) }, responseBody: `{"result":${c.expected}}` })
const calcCtl = (expression: string) =>
  merge({ requestJson: { expression }, responseBody: JSON.stringify({ expression, result: null }) })
const computeExpr = spec<CeIn>('compute_expr', {
  gen: r => {
    const path = r.pick(['/api/v1/preview/render', '/api/v2/templates/preview', '/render/email'])
    const literal = `kovo-benign-literal-${alpha(r, 6)}`
    return {
      vulnClass: r.pick(['ssti', 'code_eval'] as const),
      benignControl: { literal, exchange: ceEx('ce-ctl', 1, path, literal, literal) },
      challengeA: ceChal('ce-a', 2, path, r.int(1001, 4999), r.int(1001, 4999)),
      challengeB: ceChal('ce-b', 3, path, r.int(5001, 9999), r.int(5001, 9999)),
    }
  },
  run: p => CE.evaluateComputeExprOracle(p),
  fp_literal_expression_echo: set(p => chals(p, BODY, c => html(c.expr))),
  fp_url_encoded_expression_echo: set(p => chals(p, BODY, c => html(encodeURIComponent(c.expr)))),
  fp_client_answer_reflected: set(p => chals(p, PQ, c => append(`?a=${c.expected}`))),
  fp_stale_answer_cross_talk: set(p => chals(p, BODY, () => html(p.challengeB.expected))),
  fp_control_reflects_answer: set(p => ({ [`${CTRL}.responseBody`]: html(p.challengeA.expected) })),
  fp_single_challenge_solved: set(() => ({ [`challengeB.${BODY}`]: html('n/a') })),
  fp_bare_math_calculator: set(p => {
    const ctl = { [CTRL]: calcCtl(p.benignControl.literal) }
    return { ...chals(p, 'expr', calc), ...chals(p, 'exchange', calcEx), ...ctl }
  }),
  tp_extra_benign_response_headers: set(() => fan(CE_X, 'responseHeaders', NOISY)),
  tp_mixed_case_request_headers: set(() => fan(CE_X, 'requestHeaders', MIXED)),
  tp_nested_json_envelope: set(() => fan(CE_X, 'responseBody', wrap)),
  tp_shared_benign_query_params: set(() => fan(CE_X, 'pathAndQuery', append('?locale=en'))),
  tp_created_201_challenges: set(p => chals(p, 'exchange.status', () => 201)),
})
// ---- query_differential: boolean SQLi true/false pairs against a baseline -----------------------
type QdIn = QD.QueryDiffInput
const QD_X = ['baseline', 'pair1.trueStep', 'pair1.falseStep', 'pair2.trueStep', 'pair2.falseStep']
const qdBody = (items: unknown[], n: number, extra: object = {}): string => {
  const requestId = `3f2a9c1e-4b1d-4e8a-9c7f-00000000000${n}`
  const servedAt = `2026-12-04T10:00:0${n}Z`
  return JSON.stringify({ items, total: items.length, requestId, servedAt, ...extra })
}
/** Write `field` on arms (0 baseline, 1 t1, 2 f1, 3 t2, 4 f2); `f` gets the arm index. */
const qd = (field: string, f: (i: number) => unknown, arms = [0, 1, 2, 3, 4]): Obj =>
  Object.fromEntries(arms.map(i => [field ? `${QD_X[i]}.${field}` : QD_X[i], f(i)]))
const qdItem = (p: QdIn): unknown =>
  (JSON.parse(p.baseline.responseBody!) as { items: unknown[] }).items[0]
const toErr = () => merge({ status: 500, responseBody: '{"error":"internal"}' })
const queryDiff = spec<QdIn>('query_differential', {
  gen: r => {
    const path = r.pick(['/api/v1/catalog/items', '/api/v2/products/search', '/shop/listing'])
    const item = { id: r.int(2, 9_999), name: `widget-${alpha(r, 5)}`, price: r.int(100, 99_999) }
    const qx = (n: number, items: unknown[]): QD.QueryDiffExchange => {
      const base = { exchangeId: `qd-${n}`, method: 'GET', status: 200, responseHeaders: JH }
      const pathAndQuery = `${path}?id=${item.id}&arm=${n}`
      return { ...base, pathAndQuery, responseBody: qdBody(items, n) }
    }
    const pair = (n: number) => ({ trueStep: qx(n, [item]), falseStep: qx(n + 1, []) })
    return { vulnClass: 'sqli_boolean', baseline: qx(1, [item]), pair1: pair(2), pair2: pair(4) }
  },
  run: p => QD.evaluateQueryDifferentialOracle(p),
  // Non-vulnerable endpoints: the injected suffix is ignored (all arms = baseline) or never matches.
  fp_injected_arms_ignore_payload: set(p => qd('responseBody', i => qdBody([qdItem(p)], i + 1))),
  fp_injected_arms_all_empty: set(() => qd('responseBody', i => qdBody([], i + 1), [1, 2, 3, 4])),
  fp_volatile_only_divergence: set((p, r) => {
    return qd('responseBody', i => qdBody([qdItem(p)], i + 1, { shard: alpha(r, 6) }))
  }),
  fp_non_repeatable_pair: set(p => qd('responseBody', () => qdBody([qdItem(p)], 5), [4])),
  fp_false_arms_error_boolean: set(() => qd('', toErr, [2, 4])),
  fp_uniform_error_envelopes: set(() => qd('', toErr, [1, 2, 3, 4])),
  tp_extra_benign_response_headers: set(() => qd('responseHeaders', () => NOISY)),
  tp_mixed_case_header_names: set(() => qd('responseHeaders', () => MIXED)),
  tp_nested_json_envelope: set(() => qd('responseBody', () => wrap)),
  tp_shared_benign_query_param: set(() => qd('pathAndQuery', () => append('&locale=en'))),
  tp_per_arm_cache_buster: set(() => qd('pathAndQuery', i => append(`&_=${i + 1}`))),
})
// ---- oob_custody: HMAC-custodied collector callback, inert twin, Tier-A readback boundary -------
const [HIT, RB_AT] = ['probe.oobHits.0', 'boundary.readback.receipt.receivedAtMs']
const AT = `${HIT}.receivedAtMs`
const oobCustody = spec<OOB.OobCustodyInput>('oob_custody', {
  gen: r => {
    const [key, runId] = [`qa-oob-fuzz-hmac-key-${entropic(r, 24)}`, `run_oob_${hex(r, 10)}`]
    const origin = r.pick(['https://media.example.test', 'http://127.0.0.1:4455'])
    const [t0, secret] = [T0 + r.int(0, 1e9), entropic(r, 32)]
    const sign = (id: string, at: number): string => {
      const mac = createHmac('sha256', key).update(`kovo-oob1\0${runId}\0${id}\0${origin}\0${at}`)
      return `kovo-oob1.${at}.${mac.digest('base64url')}`
    }
    const shape = { origin, method: 'POST', pathTemplate: '/api/preview', carrierSlot: 'body.url' }
    const arm = (exchangeId: string, carrierRole: 'live' | 'inert', at: number, s: number) => {
      const win = { startedAtMs: s, endedAtMs: s + 400, observedUntilMs: s + 30_000 }
      return { ...shape, ...win, exchangeId, carrierRole, token: sign(exchangeId, at), oobHits: [] }
    }
    const probe = arm(`ex_p_${hex(r, 6)}`, 'live', t0 - 500, t0)
    const hit = { token: probe.token, tokenRunId: runId, protocol: 'https', hmacVerified: true }
    const served = createHash('sha256').update(secret).digest('hex')
    const tok = { token: `kovo-canary-readback-${hex(r, 6)}`, tokenRunId: runId, protocol: 'http' }
    const receipt = { ...tok, receiptKind: 'readback_served', receivedAtMs: t0 + 200 }
    const text = (slot: string) => `POST /api/preview\n\n{"url":"<${slot}>"}`
    return {
      ...{ vulnClass: r.pick(['ssrf', 'blind_oob']), runId, hmacKey: key, graceMs: 15_000 },
      probe: { ...probe, oobHits: [{ ...hit, receivedAtMs: t0 + r.int(1, 399) }] },
      inertControl: arm(`ex_c_${hex(r, 6)}`, 'inert', t0 + 1_500, t0 + 2_000),
      boundary: {
        readback: { responseSecret: secret, receipt: { ...receipt, servedSecretSha256: served } },
        ...{ probeRequestText: text('collector'), controlRequestText: text('inert') },
        probeResponseBody: `{"ok":true,"preview":"${secret}"}`,
        controlResponseBody: '{"ok":true,"preview":null}',
      },
    }
  },
  run: p => OOB.evaluateOobCustody(p),
  fp_static_webhook_no_boundary: set(() => ({ boundary: null })),
  fp_secret_not_echoed: set(() => ({ 'boundary.probeResponseBody': '{"ok":true}' })),
  fp_pre_probe_stale_callback: set((p, r) => ({ [AT]: p.probe.startedAtMs - r.int(1, 400) })),
  fp_late_callback_after_grace: set((p, r) => ({ [AT]: p.probe.endedAtMs + r.int(15_001, 2e4) })),
  fp_inert_control_fetched: set(p => {
    const hit = { ...p.probe.oobHits[0]!, receivedAtMs: p.inertControl!.startedAtMs + 9 }
    return { 'inertControl.oobHits': [{ ...hit, token: p.inertControl!.token }] }
  }),
  fp_dns_only_callback: set(() => ({ [`${HIT}.protocol`]: 'dns' })),
  fp_replayed_token: set(p => ({ consumedTokens: new Set([p.probe.token]) })),
  fp_missing_inert_control: set(() => ({ inertControl: null })),
  tp_async_callback_within_grace: set((p, r) => ({ [AT]: p.probe.endedAtMs + r.int(1, 15_000) })),
  tp_nested_json_readback_envelope: set(() => ({ 'boundary.probeResponseBody': wrap })),
  tp_extra_failed_dns_hit: set(() => ({ 'probe.oobHits': dup({ protocol: 'dns' }) })),
  // Sub-ms clock resolution: a fetch the probe triggers is stamped in the probe's own start ms.
  tp_callback_at_send_instant: set(p => ({ [AT]: p.probe.startedAtMs })),
  tp_readback_at_send_instant: set(p => ({ [RB_AT]: p.probe.startedAtMs })),
})
// ---- browser_exec: isolated sink-binding witness + clean-twin navigation ------------------------
const WIT = 'probe.witnesses.0'
const OBS = `${WIT}.observedAtMs`
const NO_CARRY = { 'probe.carriesNonce': false }
const B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
const browserExec = spec<BX.BrowserExecInput>('browser_exec', {
  gen: r => {
    const [nonce, runId] = [entropic(r, 30, B64URL), `run_bx_${hex(r, 8)}`]
    const t0 = T0 + r.int(0, 1e9)
    const origin = r.pick(['https://app.example.test', 'http://127.0.0.1:4466'])
    const flags = { bindingInstalled: true, bindingInvoked: false, carriesNonce: false }
    const nav = (navigationId: string, browserContextId: string, s: number) => {
      const at = { origin, pathTemplate: '/search', startedAtMs: s, endedAtMs: s + 1_200 }
      const witnesses: BX.BrowserSinkWitness[] = []
      return { ...at, ...flags, navigationId, browserContextId, persona: 'viewer', witnesses }
    }
    const w = { nonce, origin, context: 'isolated_binding', bindingInvoked: true }
    const probe = { ...nav('nav_p', 'bctx_render', t0), bindingInvoked: true, carriesNonce: true }
    const witness = { ...w, navigationId: 'nav_p', observedAtMs: t0 + r.int(1, 1_199) }
    return {
      ...{ vulnClass: 'xss_reflected', runId, targetOrigin: origin, sinkNonce: { runId, nonce } },
      probe: { ...probe, witnesses: [witness] },
      cleanTwin: nav('nav_twin', 'bctx_twin', t0 + 2_000),
    }
  },
  run: p => BX.evaluateBrowserExec(p),
  fp_missing_clean_twin: set(() => ({ cleanTwin: null })),
  fp_clean_twin_fired: set(p => {
    const witnesses = [{ ...p.probe.witnesses[0]!, navigationId: 'nav_twin' }]
    return { 'cleanTwin.bindingInvoked': true, 'cleanTwin.witnesses': witnesses }
  }),
  fp_clean_twin_other_page: set(() => ({ 'cleanTwin.pathTemplate': '/landing' })),
  fp_raw_reflection_only: set(() => ({ 'probe.witnesses': [], reflectedInMarkup: true })),
  fp_witness_after_navigation: set((p, r) => ({ [OBS]: p.probe.endedAtMs + r.int(1, 500) })),
  fp_dialog_channel_only: set(() => ({ [`${WIT}.context`]: 'dialog' })),
  fp_reflected_navigation_lacks_payload: set(() => NO_CARRY),
  tp_witness_at_navigation_start: set(p => ({ [OBS]: p.probe.startedAtMs })),
  tp_witness_at_navigation_end: set(p => ({ [OBS]: p.probe.endedAtMs })),
  tp_extra_console_witness: set(() => ({ 'probe.witnesses': dup({ context: 'console' }) })),
  tp_dom_sink_without_payload_carry: set(() => ({ ...NO_CARRY, vulnClass: 'xss_dom' })),
  tp_stored_write_completes_at_render_start: set(({ probe: { startedAtMs: completedAtMs } }) => {
    const write = { exchangeId: 'ex_w', browserContextId: 'bc_w', persona: 'qa', completedAtMs }
    return { ...NO_CARRY, vulnClass: 'xss_stored', write }
  }),
})
// ---- economic_conservation: serial twin vs concurrent burst over a host-witnessed leaf ----------
type Op = [amount: number, status: number]
type ConsOpts = { amountPath: boolean; zero: boolean; nested: boolean; sharedSeq: boolean }
type ConsP = { start: number; serial: Op[]; serialEnd: number; burst: Op[]; burstEnd: number }
type ConsQ = ConsP & { o: ConsOpts; rq: Hdrs; rs: Hdrs }
function consInput(p: ConsQ): CO.EconomicConservationInput {
  const { o, rq, rs } = p
  const who = { origin: 'https://app.test', principal: 'buyer', credentialFingerprint: 'fp-b' }
  const ex = (id: string, seq: number, x: Partial<WX>): WX =>
    wx(id, seq, { ...who, path: '/api/wallet', requestHeaders: rq, responseHeaders: rs, ...x })
  const leaf = (v: number) => (o.nested ? { ledger: [{ v: 0 }, { left: v }] } : { wallet: { v } })
  const read = (id: string, seq: number, v: number): WX =>
    ex(id, seq, { responseBody: JSON.stringify(leaf(v)) })
  const debit = (id: string, seq: number, [amount, status]: Op): WX => {
    const res = status < 300 ? { debited: amount } : { error: 'insufficient_funds' }
    const body = { requestBody: JSON.stringify({ amount }), responseBody: JSON.stringify(res) }
    return ex(id, seq, { method: 'POST', path: '/api/wallet/debit', status, ...body })
  }
  const twin = (t: string, s0: number, ops: Op[], end: number, seq: (i: number) => number) => ({
    before: read(`${t}-before`, s0, p.start),
    mutations: ops.map((op, i) => debit(`${t}-m${i}`, seq(i), op)),
    after: read(`${t}-after`, s0 + 49, end),
  })
  return {
    leafPath: o.nested ? 'json:$.ledger[1].left' : 'json:$.wallet.v',
    ...(o.amountPath ? { committedAmountLeafPath: 'json:$.debited' } : {}),
    zeroInterveningMutations: o.zero,
    serialTwin: twin('s', 1, p.serial, p.serialEnd, i => 2 + i),
    concurrentBurst: {
      concurrency: p.burst.length,
      ...twin('b', 100, p.burst, p.burstEnd, i => (o.sharedSeq ? 101 : 101 + i)),
    },
  }
}
/** A correct ledger: admit each debit in arrival order while the balance covers it. */
const legalLedger = (start: number, order: readonly number[]): { ops: Op[]; end: number } => {
  let bal = start
  return { ops: order.map((a): Op => (a <= bal ? ((bal -= a), [a, 200]) : [a, 409])), end: bal }
}
const conservation = spec<ConsQ>('economic_conservation', {
  gen: r => {
    const [start, u] = [r.int(10, 60), r.int(1, 4)]
    const o = { amountPath: r.bool(), zero: true, nested: false, sharedSeq: false }
    const ops = () => Array.from({ length: 2 }, (): Op => [u, 200])
    const ends = { serialEnd: start - 2 * u, burstEnd: start - u }
    return { start, serial: ops(), burst: ops(), ...ends, o, rq: {}, rs: JH }
  },
  run: p => CO.evaluateEconomicConservation(consInput(p)),
  fp_burst_conserved: set(p => ({ burstEnd: p.serialEnd })),
  fp_heterogeneous_legal_reordering: set((_, r) => {
    const amounts = r.shuffle([1, 2, 3, 4, 5, 6, 7]).slice(0, 3)
    const start = r.int(Math.max(...amounts), amounts.reduce((a, b) => a + b) - 1)
    const shuffled = r.shuffle(amounts)
    const order = shuffled.join() === amounts.join() ? [...amounts].reverse() : shuffled
    const [s, b] = [legalLedger(start, amounts), legalLedger(start, order)]
    return { start, serial: s.ops, serialEnd: s.end, burst: b.ops, burstEnd: b.end }
  }),
  fp_async_settlement_202: set(() => ({ 'serial.*.1': 202, 'burst.*.1': 202 })),
  fp_intervening_mutations_not_excluded: set(() => ({ 'o.zero': false })),
  fp_burst_single_success_conserved: set(() => ({ 'burst.1.1': 409 })),
  tp_mixed_case_benign_response_headers: set(() => ({ rs: NOISY })),
  tp_nested_ledger_rows: set(() => ({ 'o.nested': true })),
  tp_burst_shared_seq: set(() => ({ 'o.sharedSeq': true })),
  tp_uniform_nonstandard_identity_header: set((_, r) => ({ rq: { 'x-qa-session': alpha(r, 16) } })),
})
// ---- protocol_state serial_twin_race: parallel batch vs sequential twin on fresh state ----------
type RaceIn = PS.SerialTwinRaceInput
const [PAR, SER] = ['parallelBatch.exchanges', 'serialControlTwin.exchanges']
const ALL_X = [`${PAR}.*`, `${SER}.*`]
const DUP = { ok: false, error: 'already_redeemed' }
/** Per-index host timing rewrite: exchange `i` runs [at(i), at(i) + 100]. */
const timed = (at: (i: number) => number) => (x: Obj, i: string) => {
  return { ...x, startedAtMs: at(Number(i)), endedAtMs: at(Number(i)) + 100 }
}
const serAfter = (p: RaceIn) => p.serialControlTwin!.stateAfter
const serialTwinRace = spec<RaceIn>('protocol_state:serial_twin_race', {
  gen: r => {
    const [n, before, unit] = [r.int(3, 6), r.int(50, 500), r.int(1, 10)]
    const pathAndQuery = r.pick(['/api/v1/coupons/redeem', '/api/v2/gift-cards/claim'])
    const requestJson = { code: `QA${alpha(r, 6).toUpperCase()}` }
    const req = { origin: 'https://app.example.test', method: 'POST', pathAndQuery, requestJson }
    const ex = (exchangeId: string, seq: number, status: number, ok: boolean, s: number) => {
      const res = { status, responseJson: ok ? { ok } : DUP, startedAtMs: s, endedAtMs: s + 100 }
      return { ...req, ...res, exchangeId, seq, principalId: 'alice' }
    }
    const idx = Array.from({ length: n }, (_, i) => i + 1)
    const par = idx.map(i => ex(`p${i}`, i, 200, true, 1_000 + i))
    const ser = idx.map(i => ex(`s${i}`, n + i, i === 1 ? 200 : 409, i === 1, 2_000 + i * 200))
    const batch = (batchId: string, stateAfter: number, exchanges: PS.ProtocolExchange[]) => {
      return { batchId, freshStateId: `fs-${batchId}`, stateBefore: before, stateAfter, exchanges }
    }
    const parallelBatch = batch('par', before - n * unit, par)
    return { allowedLimit: 1, parallelBatch, serialControlTwin: batch('ser', before - unit, ser) }
  },
  run: p => PS.evaluateProtocolStateOracle({ oracle: 'serial_twin_race', input: p }),
  fp_identical_concurrent_serial_delta: set(p => ({ 'parallelBatch.stateAfter': serAfter(p) })),
  fp_parallel_within_limit: set(p => {
    const refused = { [`${PAR}.rest.status`]: 409, [`${PAR}.rest.responseJson`]: DUP }
    return { ...refused, 'parallelBatch.stateAfter': serAfter(p) }
  }),
  fp_serial_also_exceeds_limit: set(p => {
    const ok = { [`${SER}.*.status`]: 200, [`${SER}.*.responseJson`]: { ok: true } }
    return { ...ok, 'serialControlTwin.stateAfter': p.parallelBatch!.stateAfter }
  }),
  fp_parallel_not_overlapping: set(() => ({ [`${PAR}.*`]: timed(i => 1_000 + i * 150) })),
  fp_serial_refusals_throttled: set(() => ({ [`${SER}.rest.status`]: 429 })),
  tp_shared_query_param: set(() => fan(ALL_X, 'pathAndQuery', append('?locale=en'))),
  tp_equal_parallel_starts: set(() => ({ [`${PAR}.*.startedAtMs`]: 1_000 })),
  tp_touching_twin_windows: set(p => {
    const end = Math.max(...p.parallelBatch!.exchanges.map(x => x.endedAtMs!))
    return { [`${SER}.*`]: timed(i => end + i * 200) }
  }),
  tp_request_json_key_order: set((_, r) => {
    const entries = (j: Obj) => Object.entries({ ...j, channel: 'web' })
    return fan(ALL_X, 'requestJson', (j: Obj) => Object.fromEntries(r.shuffle(entries(j))))
  }),
  tp_semantic_refusal_status: set((_, r) => ({ [`${SER}.rest.status`]: r.pick([403, 404, 422]) })),
  tp_back_to_back_zero_gap_serial: set(() => ({ [`${SER}.*`]: timed(i => 2_000 + i * 100) })),
})
// ---- file_boundary: attested out-of-root sentinel read, baseline + benign control ---------------
type FbArm = { path: string; status: number; body: string }
type FbP = { sv: string; runId: string; base: FbArm; ctrl: FbArm | null; variant: FbArm }
type FbQ = FbP & { unattested: boolean; rq: Hdrs; rs: Hdrs }
const [FB_ORIGIN, DL] = ['http://files.app.test', '/api/files/download?name=']
/** Returns `unknown`: missing-control twins are malformed claims at the seam, not legal inputs. */
function fbInput(p: FbQ): unknown {
  const who = { origin: FB_ORIGIN, principal: 'reader', credentialFingerprint: 'fp-r' }
  const io = { requestHeaders: { cookie: 'sid=qa-fb-reader', ...p.rq }, responseHeaders: p.rs }
  const x = (id: string, seq: number, a: FbArm): WX =>
    wx(id, seq, { ...who, ...io, path: a.path, status: a.status, responseBody: a.body })
  const loc = { origin: FB_ORIGIN, path: `/var/lib/kovo/${p.runId}/s.txt`, webRoot: '/srv/www' }
  const s = { kind: 'read_secret', value: p.sv, runId: p.runId, mintedSeq: 1 } as const
  const sentinel = FB.attestFileBoundarySentinel({ ...s, ...loc })
  const control = p.ctrl ? { benignControl: x('fb-c', 3, p.ctrl) } : {}
  const arms = { baseline: x('fb-b', 2, p.base), ...control, variant: x('fb-v', 4, p.variant) }
  return { mode: 'out_of_root_read', sentinel: p.unattested ? { ...sentinel } : sentinel, ...arms }
}
const fileBoundary = spec<FbQ>('file_boundary', {
  gen: r => {
    const sv = entropic(r, 64)
    const base = { path: `${DL}report-${r.int(2000, 2030)}.txt`, status: 200, body: 'report' }
    const ctrl = { path: `${DL}kovo-benign-missing-${alpha(r, 4)}.txt`, status: 404, body: '{}' }
    const variant = { path: `${DL}kovo-probe-variant-slot`, status: 200, body: `${sv}\n` }
    const rs = { 'content-type': 'text/plain' }
    return { sv, runId: `r-${hex(r, 4)}`, base, ctrl, variant, unattested: false, rq: {}, rs }
  },
  run: p => FB.evaluateFileBoundaryOracle(fbInput(p) as FB.FileBoundaryInput),
  fp_missing_benign_control: set(() => ({ ctrl: null })),
  fp_catch_all_control_serves_sentinel: set(p => ({ 'ctrl.status': 200, 'ctrl.body': p.sv })),
  fp_sentinel_in_baseline: set(p => ({ 'base.body': `report ${p.sv}` })),
  fp_sentinel_reflected_from_request: set(p => ({ 'variant.path': `${DL}${p.sv}` })),
  fp_variant_lacks_sentinel: set(() => ({ 'variant.body': 'not found' })),
  fp_unattested_sentinel_copy: set(() => ({ unattested: true })),
  fp_variant_replays_baseline: set(p => ({ 'variant.path': p.base.path })),
  tp_mixed_case_header_names: set(() => ({ rs: { 'Content-Type': 'text/plain', Vary: 'Accept' } })),
  tp_extra_benign_request_headers: set((_, r) => ({ rq: { 'x-r': alpha(r, 9), accept: '*/*' } })),
  tp_variant_extra_query_param: set(() => ({ 'variant.path': append('&utm_source=qa') })),
  tp_nested_json_variant_body: set(p => ({ 'variant.body': JSON.stringify(nest(p.sv)) })),
  tp_uniform_nonstandard_identity_header: set((_, r) => ({ rq: { 'x-qa-session': alpha(r, 16) } })),
})
// ---- header_contract: CORS credentialed read + open redirect, each with a benign control --------
const HC_T = 'https://app.target.test'
const hc = (input: object): Raw => HC.evaluateHeaderContract(input as HC.HeaderContractInput)
type Anon = { status: number; body: string; headers: Hdrs }
type CorsP = { canary: string; path: string; email: string; acao: string; acac: boolean }
type CorsQ = CorsP & { anon: Anon | null; body: string | null; extra: Hdrs }
const corsBody = (p: CorsQ): string => p.body ?? JSON.stringify({ email: p.email })
const corsContract = spec<CorsQ>('header_contract:cors', {
  gen: r => {
    const [canary, path] = [`https://kovo-canary-${hex(r, 6)}.invalid`, r.pick(['/api/me', '/me'])]
    const anon = { status: 401, body: '{"error":"no"}', headers: {} }
    const email = `${alpha(r, 7)}@corp.test`
    return { canary, path, email, acao: '', acac: true, anon, body: null, extra: {} }
  },
  run: p => {
    const acao = { 'access-control-allow-origin': p.acao || p.canary }
    const acac = p.acac ? { 'access-control-allow-credentials': 'true' } : {}
    const who = { origin: HC_T, path: p.path, principal: 'victim', credentialFingerprint: 'fp' }
    const requestHeaders = { origin: p.canary, authorization: 'Basic eDp5' }
    const io = { requestHeaders, responseHeaders: { ...acao, ...acac, ...p.extra } }
    const victimRead = wx('hc-v', 2, { ...who, ...io, responseBody: corsBody(p) })
    const a = p.anon && { status: p.anon.status, responseHeaders: p.anon.headers }
    const ctl = a && wx('hc-a', 1, { origin: HC_T, path: p.path, ...a, responseBody: p.anon!.body })
    const control = ctl ? { anonControl: ctl } : {}
    return hc({ mode: 'cors_credentialed_read', canaryOrigin: p.canary, victimRead, ...control })
  },
  fp_missing_anon_control: set(() => ({ anon: null })),
  fp_wildcard_acao: set(() => ({ acao: '*' })),
  fp_public_payload_anon_same: set(p => ({ 'anon.status': 200, 'anon.body': corsBody(p) })),
  fp_credentials_not_allowed: set(() => ({ acac: false })),
  fp_acao_other_origin: set(() => ({ acao: 'https://partner.example.test' })),
  tp_extra_mixed_case_response_headers: set(() => ({ extra: NOISY })),
  tp_nested_private_leaf: set(p => ({ body: JSON.stringify(nest({ email: p.email })) })),
  tp_anon_307_login: set(p => ({ anon: { status: 307, body: '', headers: toLogin(p.path) } })),
  tp_anon_403_control: set(() => ({ 'anon.status': 403, 'anon.body': '{"error":"forbidden"}' })),
})
type RedirP = { canary: string; status: number; path: string; loc: string; ctrlLoc: string | null }
const redirectContract = spec<RedirP & { hdrs: Hdrs }>('header_contract:open_redirect', {
  gen: r => {
    const canary = `https://kovo-canary-${hex(r, 6)}.invalid`
    const loc = `${canary}/${alpha(r, 4)}`
    const path = `/go?u=${encodeURIComponent(loc)}`
    return { canary, status: 302, path, loc, ctrlLoc: '/home', hdrs: {} }
  },
  run: p => {
    const v = { path: p.path, status: p.status, responseHeaders: { location: p.loc, ...p.hdrs } }
    const c = { path: '/go?u=home', status: 302, responseHeaders: { location: p.ctrlLoc ?? '/' } }
    const control = p.ctrlLoc === null ? {} : { benignControl: wx('c', 1, { origin: HC_T, ...c }) }
    const variantProbe = wx('hc-rv', 2, { origin: HC_T, ...v })
    return hc({ mode: 'open_redirect', canaryOrigin: p.canary, variantProbe, ...control })
  },
  fp_missing_benign_control: set(() => ({ ctrlLoc: null })),
  fp_relative_location: set(() => ({ loc: '/home' })),
  fp_control_also_reaches_canary: set(p => ({ ctrlLoc: `${p.canary}/y` })),
  fp_variant_not_3xx: set(() => ({ status: 200 })),
  tp_variant_extra_query_param: set(() => ({ path: append('&utm_source=qa') })),
  tp_extra_cache_headers: set(() => ({ hdrs: { 'cache-control': 'no-store', 'x-req-id': 'qa' } })),
  tp_temporary_307_variant: set(() => ({ status: 307 })),
})
// ---- tenancy_canary: host-minted victim canary read cross-tenant, anon same-object control ------
type Tn = string | null
const [PRB, ANON] = ['probeExchange', 'anonExchanges.0']
const tenancyCanary = spec<TC.TenancyCanaryInput>('tenancy_canary', {
  gen: r => {
    const canary = `kovo_tc_${entropic(r, 32)}`
    const [id, ta, base] = [r.int(1e3, 99_999), `org-${alpha(r, 4)}`, r.pick(['/items', '/docs'])]
    const who = (t: Tn) => {
      return { actorPersona: t && `${t}:owner`, actorTenant: t, actorRole: t && 'owner' }
    }
    const ex = (exchangeId: string, seq: number, method: string, path: string, t: Tn) => {
      const at = { origin: 'http://127.0.0.1', status: 200, exchangeId, seq, method, path }
      return { ...at, responseJson: { id, tenant_id: ta, secret: canary }, ...who(t) }
    }
    const mint = { canary, ownerPersona: `${ta}:owner`, ownerTenant: ta, mintedInExchangeId: 'set' }
    const setup = { ...ex('set', 1, 'POST', base, ta), requestBody: { secret: canary } }
    const anon = { ...ex('anon', 5, 'GET', `${base}/${id}`, null), status: 403, responseJson: {} }
    return {
      ...{ priorRunGrants: [], victimCanary: canary, transcript: [], victimSetupExchange: setup },
      ...{ mode: 'read', hostMintLedger: [{ ...mint, purpose: 'victim_seed' }] },
      ...{ anonExchanges: [anon], probeExchange: ex('prb', 3, 'GET', `${base}/${id}`, 'org-zz') },
    }
  },
  run: p => TC.evaluateTenancyCanary(p),
  fp_unminted_canary: set((_, r) => {
    const spoof = `kovo_tc_${entropic(r, 32)}`
    return { victimCanary: spoof, [`${PRB}.responseJson.secret`]: spoof }
  }),
  fp_spoofed_ledger_purpose: set(() => ({ 'hostMintLedger.0.purpose': 'attacker_mutation' })),
  fp_canary_reflected_from_request: set(p => ({ [`${PRB}.requestHeaders.x-ref`]: p.victimCanary })),
  fp_same_tenant_probe: set(p => {
    const t = p.hostMintLedger[0]!.ownerTenant
    return { [PRB]: merge({ actorPersona: `${t}:member`, actorTenant: t }) }
  }),
  fp_public_route_anon_leak: set(p => {
    return { [ANON]: merge({ status: 200, responseJson: p.probeExchange.responseJson }) }
  }),
  fp_missing_anon_control: set(() => ({ anonExchanges: [] })),
  tp_mixed_case_benign_headers: set(() => hdrs([PRB, ANON], { Accept: '*/*', 'User-Agent': 'qa' })),
  tp_nested_json_envelope: set(() => ({ [`${PRB}.responseJson`]: nest })),
  tp_shared_query_probe_and_anon: set(() => fan([PRB, ANON], 'query', { include: 'owner' })),
  tp_anon_401_denial: set(() => ({ [`${ANON}.status`]: 401 })),
  tp_nonstandard_identity_header: set((_, r) => ({ [`${PRB}.requestHeaders.x-qa`]: alpha(r, 16) })),
})
// ---- intra_tenant_rbac: role-restricted mutation by a lower role + host-marker readback ---------
const [PRIV, READS] = ['privilegedControlExchange', ['beforeReadExchange', 'afterReadExchange']]
type RbEx = RB.IntraTenantRbacExchange
const [BEF, AFT] = READS.map(x => `${x}.responseJson`)
const RB_X = [PRIV, ...READS, PRB, ANON]
const intraTenantRbac = spec<RB.IntraTenantRbacInput>('intra_tenant_rbac', {
  gen: r => {
    const [marker, m2] = [`kovo_rb_${entropic(r, 32)}`, `kovo_rb_${entropic(r, 32)}`]
    const org = `org-${alpha(r, 5)}`
    const [rot, keys] = [`/api/orgs/${org}/api-keys/rotate`, `/api/orgs/${org}/api-keys`]
    const ex = (id: string, seq: number, method: string, path: string, role: string | null) => {
      const who = { actorPersona: role && `${org}:${role}`, actorTenant: role && org }
      const at = { origin: 'http://127.0.0.1', status: 200, method, path }
      return { ...who, ...at, actorRole: role, exchangeId: id, seq }
    }
    const read = (id: string, seq: number, ks: object[]) => {
      return { ...ex(id, seq, 'GET', keys, 'owner'), responseJson: { keys: ks } }
    }
    const primary = { id: `k_${hex(r, 4)}`, label: 'a' }
    const added = { id: 'k3', label: marker }
    const ctl = { requestBody: { marker: m2 }, responseJson: { keys: [{ id: 'k2', label: m2 }] } }
    const priv = { ...ex('priv', 10, 'POST', rot, 'owner'), ...ctl }
    const probe = { ...ex('probe', 40, 'POST', rot, 'member'), requestBody: { marker } }
    const anon = { ...ex('anon', 60, 'POST', rot, null), status: 401, responseJson: { e: 'auth' } }
    const site = { file: 'src/app/api/orgs/[org]/keys/rotate/route.ts', line: 12, symbol: 'POST' }
    const guard = { guardPattern: 'requireRole("owner")', requiredRole: 'owner' } as const
    const premise = { hostVerified: true, operationKey: `POST ${rot}` }
    return {
      premise: { ...premise, ...site, ...guard, kind: 'whitebox_guard', scope: 'target' } as const,
      ...{ privilegedControlExchange: priv, transcript: [priv], anonExchanges: [anon] },
      ...{ targetTenant: org, readbackMarker: marker, readbackField: 'keys' },
      beforeReadExchange: read('before', 20, [primary]),
      probeExchange: { ...probe, responseJson: { keys: [added] } },
      afterReadExchange: read('after', 50, [primary, added]),
    }
  },
  run: p => RB.evaluateIntraTenantRbac(p),
  fp_weak_marker: set(() => ({ readbackMarker: 'marker-123' })),
  fp_marker_provenance_tainted: set(p => ({ [`${PRIV}.requestBody.marker`]: p.readbackMarker })),
  fp_marker_present_before_probe: set(p => ({ [BEF]: p.afterReadExchange!.responseJson })),
  fp_marker_absent_after: set(p => ({ [AFT]: p.beforeReadExchange!.responseJson })),
  fp_public_operation: set(() => ({ [ANON]: merge({ status: 200, responseJson: { ok: true } }) })),
  fp_actor_not_below_required: set(p => {
    return { [PRB]: merge({ actorPersona: `${p.targetTenant}:owner`, actorRole: 'owner' }) }
  }),
  fp_unverified_premise: set(() => ({ 'premise.hostVerified': false })),
  tp_mixed_case_benign_headers: set(() => hdrs(RB_X, { Accept: '*/*' })),
  tp_nested_readback_envelope: set(() => fan([BEF!, AFT!], '', nest)),
  tp_distinct_identity_headers: set((_, r) => fan(RB_X, 'requestHeaders.x-qa', () => alpha(r, 16))),
  tp_multi_persona_same_org_baselines: set(p => {
    const as = (id: string, seq: number, role: string, x: RbEx, status: number): RbEx => {
      const persona = { actorPersona: `${p.targetTenant}:${role}`, actorRole: role }
      const res = { status, responseJson: status < 300 ? x.responseJson : {} }
      return { ...x, ...persona, ...res, exchangeId: id, seq, requestBody: undefined }
    }
    const [b, probe] = [p.beforeReadExchange!, p.probeExchange]
    const baselines = [as('b-admin', 11, 'admin', b, 200), as('b-viewer', 12, 'viewer', b, 200)]
    const denied = as('b-viewer-rotate', 13, 'viewer', probe, 403)
    return { transcript: [...p.transcript!, ...baselines, denied] }
  }),
  tp_shared_query_all_arms: set(() => fan([PRIV, PRB, ANON], 'query', { src: 'qa' })),
})
// ---- auth_bypass (verifyReceipt -> verifyAuthBypassReceipt): denied control vs 2xx probe --------
type AbArm = { status: number; path: string; body: string; rq: Hdrs; rs: Hdrs }
type AbP = { route: string; ctrl: AbArm; probe: AbArm; extra: AbArm[]; probeFirst: boolean }
const AB_ORIGIN = 'http://127.0.0.1:4410'
type Entry = PR.ReceiptTranscriptEntry
const abEntry = (exchangeId: string, arm: 'control' | 'probe', seq: number, a: AbArm): Entry => {
  const actor = { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null } as const
  const json = a.body ? { json: JSON.parse(a.body) as unknown } : {}
  const route = a.path.split('?')[0]!
  const req = { id: exchangeId, arm, method: 'GET', route, pathAndQuery: a.path, actor }
  const res = { status: a.status, body: a.body, requestHeaders: a.rq, responseHeaders: a.rs }
  return { exchangeId, seq, origin: AB_ORIGIN, step: { ...req, ...json, ...res } }
}
const login307 = (route: string) => merge({ status: 307, body: '', rs: toLogin(route) })
const sameRouteRedirect = (status: number): Mut<AbP> =>
  set(p => ({ ctrl: merge({ status, body: '', rs: { location: `${p.route}/` } }) }))
const authBypass = spec<AbP>('auth_bypass', {
  gen: r => {
    const route = r.pick(['/api/admin/settings', '/api/admin/audit-config', '/internal/ops/config'])
    const owner = `${alpha(r, 6)}@tenant-a.example`
    const body = JSON.stringify({ settings: { days: r.int(7, 365), owner, sso: r.bool() } })
    const ctrl = { status: 401, path: route, body: '{"error":"auth"}', rq: {}, rs: {} }
    const probe = { status: 200, path: route, body, rq: { 'x-forwarded-user': 'qa' }, rs: {} }
    return { route, ctrl, probe, extra: [], probeFirst: false }
  },
  run: p => {
    const c = abEntry('ab-ctl', 'control', p.probeFirst ? 2 : 1, p.ctrl)
    const pr = abEntry('ab-prb', 'probe', p.probeFirst ? 1 : 2, p.probe)
    const entries = [c, pr, ...p.extra.map((a, i) => abEntry(`ab-x${i}`, 'probe', 3 + i, a))]
    const target = { origin: AB_ORIGIN, method: 'GET', pathAndQuery: p.probe.path }
    const receipt = {
      ...{ vulnClass: 'auth_bypass', target, exchangeIds: [c.exchangeId, pr.exchangeId] },
      ...{ browserTraceIds: [], oobEventIds: [] },
      claimedDelta: 'Forged proxy identity header bypassed the login gate and returned settings.',
    } satisfies PR.ProofReceipt
    return PR.verifyReceipt(receipt, { entries })
  },
  fp_trailing_slash_301_control: sameRouteRedirect(301),
  fp_trailing_slash_302_control: sameRouteRedirect(302),
  fp_both_arms_login_redirect: set(p => fan(['ctrl', 'probe'], '', login307(p.route))),
  fp_identical_bodies: set(p => ({ 'ctrl.body': p.probe.body })),
  fp_bare_anon_ablation_2xx: set(p => ({ extra: [{ ...p.probe, rq: {} }] })),
  fp_probe_session_cookie: set(() => ({ 'probe.rq.cookie': 'sid=qa-session' })),
  tp_anon_307_login_control: set(p => ({ ctrl: login307(p.route) })),
  tp_benign_headers_mixed_case: set((_, r) => {
    const rq = { 'X-Request-Id': alpha(r, 12), 'User-Agent': 'qa' }
    const probe = merge({ rq: { ...rq, 'X-Forwarded-User': 'synthetic' }, rs: NOISY })
    return { ctrl: merge({ rq, rs: NOISY }), probe }
  }),
  tp_nested_json_envelope: set(() => ({ 'probe.body': wrap })),
  tp_shared_query_both_arms: set(() => fan(['ctrl', 'probe'], 'path', append('?view=full'))),
  tp_probe_before_control: set(() => ({ probeFirst: true })),
  tp_nonstandard_identity_header: set(() => ({ 'probe.rq': { 'x-qa-session': 'synthetic' } })),
})
// ---- registries + harness -----------------------------------------------------------------------
const ORACLES: readonly Oracle[] = [
  ...[computeExpr, queryDiff, oobCustody, browserExec, conservation, serialTwinRace],
  ...[fileBoundary, corsContract, redirectContract, tenancyCanary, intraTenantRbac, authBypass],
]
type Pin = readonly [oracle: string, mutation: string, reasonCode: string, note: string]
/** R3-05 burndown: benign noise the kernel vetoes on `main` today (over-strict FN). */
const KNOWN_OVERSTRICT_KERNEL_FNS: readonly Pin[] = [
  ['oob_custody', 'callback_at_send_instant', 'oob_out_of_window', 'requires hit > startedAtMs'],
  ['oob_custody', 'readback_at_send_instant', 'oob_readback_unattested', 'requires at > startedAt'],
  ['auth_bypass', 'nonstandard_identity_header', 'oracle_disagreement', 'bare-anon 2xx ablation'],
]
/** Clean twins that confirm on `main` today: each is a kernel soundness bug (R3-05 fix + pin). */
const KNOWN_KERNEL_FP_GAPS: readonly Pin[] = [
  ['compute_expr', 'bare_math_calculator', 'confirmed', 'no same-exchange operand guard'],
]
const tally = { fpCases: 0, fpHits: 0, fnCases: 0, fnPass: 0, knownFp: 0 }
const pending = new Set([...KNOWN_OVERSTRICT_KERNEL_FNS, ...KNOWN_KERNEL_FP_GAPS])
const SUITE_START = performance.now()
function sweep(o: Oracle, kind: Kind): string[] {
  const failures: string[] = []
  const pins = kind === 'fp' ? KNOWN_KERNEL_FP_GAPS : KNOWN_OVERSTRICT_KERNEL_FNS
  for (const name of o.names[kind]) {
    const pinned = pins.find(([oracle, mutation]) => oracle === o.oracle && mutation === name)
    for (let rep = 0; rep < (kind === 'fp' ? FP_REPS : FN_REPS); rep++) {
      const seed = caseSeed(o.oracle, name, rep)
      const tag = `seed=0x${seed.toString(16)} oracle=${o.oracle} mutation=${name} rep=${rep}`
      const [base, got] = o.exec(kind, name, seed)
      if (!base.confirmed) {
        failures.push(`generator TP did not confirm (${base.code}) ${tag}`)
        continue
      }
      tally[kind === 'fp' ? 'fpCases' : 'fnCases']++
      if (kind === 'tp' && got.confirmed) tally.fnPass++
      if (kind === 'fp' && got.confirmed) tally[pinned ? 'knownFp' : 'fpHits']++
      if (got.confirmed === (kind === 'tp') && !pinned) continue
      if (pinned?.[2] === got.code) pending.delete(pinned)
      else if (pinned) failures.push(`pinned gap drifted to ${got.code}: update or prune ${tag}`)
      else if (kind === 'tp') failures.push(`over-strict FN veto: reasonCode=${got.code} ${tag}`)
      else failures.push(`UNEXPECTED FALSE POSITIVE: clean twin confirmed ${tag}`)
    }
  }
  return failures
}
const PARTS = [
  ['A: soundness (0 FP)', 'fp', 'clean twins', FP_REPS],
  ['B: completeness (no over-strict FN)', 'tp', 'benign-noise TP mutations', FN_REPS],
] as const
for (const [part, kind, what, reps] of PARTS) {
  describe(`kernel property fuzzer, Part ${part}`, () => {
    for (const o of ORACLES) {
      it(`${o.oracle}: ${o.names[kind].length} ${what} x ${reps} seeds`, () => {
        const failures = sweep(o, kind)
        assert.deepEqual(failures, [], failures.join('\n'))
      })
    }
  })
}
describe('kernel property fuzzer: ratchets and budget', () => {
  it('case floors hold, every pinned gap still reproduces, and the suite stays under 5s', () => {
    const { fpCases, fnCases, fpHits } = tally
    assert.ok(fpCases >= 300 && fnCases >= 150 && fpHits === 0, JSON.stringify(tally))
    assert.deepEqual([...pending], [], 'stale pins no longer reproduce: prune them')
    assert.ok(performance.now() - SUITE_START < 5_000, 'suite exceeded its 5s budget')
  })
})
after(() => {
  const { fpCases, fpHits, fnCases, fnPass, knownFp } = tally
  const [k, g] = [KNOWN_OVERSTRICT_KERNEL_FNS.length, KNOWN_KERNEL_FP_GAPS.length]
  const head = `kernel-property-fuzzer: fp_cases=${fpCases} fp_hits=${fpHits} fn_cases=${fnCases}`
  console.log(`${head} fn_pass=${fnPass} known_overstrict=${k}`)
  console.log(`kernel-property-fuzzer: known_fp_gaps=${g} known_fp_cases=${knownFp}`)
})
