// @kernel
/**
 * Seeded property fuzzer v2 over ALL kernel oracle evaluators (defensive QA, $0 LLM, no network,
 * < 3.5s). Each case forks its own mulberry32 stream; its unmutated TP MUST confirm. A case is a
 * mutation chain (`tests/helpers/quirk-kit/kernel-mutators-v2.ts`): 0-2 stacked benign-noise links,
 * then the primary mutation.
 *  - Part A: >= 1,000 adversarial clean twins never confirm (0 FP, real kernel reject code).
 *  - Part B: >= 500 benign-noise TP chains stay confirmed; today's over-strict vetoes are pinned in
 *    auto-discovered per-item `tests/fixtures/kernel-fuzz/overstrict-fn/<oracle>.<mutation>.json`
 *    `tdd_target` records (exact-set `evaluateOpenFnRatchet`, identity ratchet `check-quirk-ratchet`).
 * Any unexpected failure is ddmin-shrunk (signature-locked) to a minimal chain + corpus entry.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHmac } from 'node:crypto'
import { after, describe, it } from 'node:test'
import {
  TEST_BUDGET_OVERRUN,
  TestBudgetOverrunError,
} from '../scripts/lib/fuzz-failure-verdict.mts'
import { parsePrngSeed } from '../scripts/lib/seeded-rng.mts'
import type { AlgebraicEvalRound } from '../src/server/kernel/causal/adapters/algebraic-eval-adapter.ts'
import * as KERNEL from '../src/server/kernel/index.ts'
// The sentinel attestation is host-side input minting, so the facade does not export it.
import {
  attestFileBoundarySentinel,
  type FileBoundaryInput,
} from '../src/server/kernel/oracles/file-boundary.ts'
import { evaluateAnonymousPrivateRead } from '../src/server/kernel/oracles/missing-authentication-unauth-read.ts'
import type * as PS from '../src/server/kernel/oracles/protocol-state.ts'
import * as K from './helpers/quirk-kit/kernel-mutators-v2.ts'
import type { Hdrs, Obj, Raw, WX } from './helpers/quirk-kit/kernel-mutators-v2.ts'
import {
  assertNonVacuousCleanVerdict,
  evaluateOpenFnRatchet,
  loadOverstrictFn,
  type QuirkCellOutcome,
} from './helpers/quirk-kit/ratchet-and-shrink.ts'
import {
  checkShardBudget,
  REFERENCE_CALIBRATION_MS,
  startShardCpuClock,
  type ShardCost,
} from './helpers/shard-cpu-budget.ts'
import { judgeLegacyBrowserPin } from './helpers/browser-exec-legacy-pin.ts'
import { causalOobVerdict, type OobBoundaryPinInput } from './helpers/oob-boundary-causal-replay.ts'
import { judgeRecordedRoleRound } from './helpers/recorded-role-round.ts'
import {
  settleQueryDiffFixture,
  withHostCanaries,
  type QueryDiffExchange,
  type QueryDiffInput,
} from './helpers/query-diff-canaries.ts'
import {
  addLowerReplay,
  buildAlgebraicRound,
  KIT_SLOT,
  observedId,
  type DraftArm,
  type DraftRound,
} from './helpers/algebraic-eval-round-kit.ts'

const { alpha, append, dup, entropic, fan, hdrs, hex, JH, merge, MIXED, nest, NOISY, set } = K
const { sha256, spec, T0, toLogin, wrap, wx } = K

// ---- compute_expr: the algebraic_eval round (control, twins, two host-minted 8/9-digit challenges) -----
type Ch = DraftRound['challenges'][number]
/** Copy-then-edit one round (a mutation never aliases the seeded TP). */
const edit =
  (f: (q: DraftRound) => void) =>
  (p: DraftRound): DraftRound => {
    const q = structuredClone(p)
    f(q)
    return q
  }
const armOf = (q: DraftRound, id: string): DraftArm => q.ledger.find(a => a.exchangeId === id)!
const say = (q: DraftRound, id: string, text: string): void => {
  armOf(q, id).response = { kind: 'whole', outcome: { kind: 'ok' }, text, locations: [] }
}
/** The arm that carries a delivery's slot (the store of a stored delivery). */
const sentId = (d: Ch['delivery']): string => (d.kind === 'stored' ? d.store : d.arm)
const bareOf = (c: Ch): string =>
  c.operands.kind === 'host_minted' ? `${c.operands.left}${c.separator}${c.operands.right}` : ''
const exprOf = (c: Ch): string => `${c.prefix}${bareOf(c)}${c.suffix}`
const answerOf = (c: Ch): string => {
  if (c.operands.kind !== 'host_minted') return ''
  const [l, r] = [BigInt(c.operands.left), BigInt(c.operands.right)]
  return String(c.op === 'mul' ? l * r : l + r)
}
/** Rewrite every challenge's observed response (its render, for a stored delivery). */
const answer = (f: (c: Ch, q: DraftRound) => string) =>
  edit(q => q.challenges.forEach(c => say(q, observedId(c.delivery), f(c, q))))
const decoded = (q: DraftRound) =>
  q.ledger.flatMap(a => (a.request.kind === 'decoded' ? [a.request] : []))
const computeExpr = spec<DraftRound>('compute_expr', {
  gen: r => {
    const wrappers = [
      ['{{', '}}'],
      ['${', '}'],
      ['<%= ', ' %>'],
      ['#{', '}'],
    ] as const
    const [prefix, suffix] = r.pick(wrappers)
    const draw = (n: number): string =>
      `${r.int(1, 9)}${Array.from({ length: n - 1 }, () => r.int(0, 9)).join('')}`
    const [mode, op] = [
      r.pick(['same_exchange', 'stored'] as const),
      r.pick(['mul', 'add'] as const),
    ]
    return buildAlgebraicRound({ mode, op, prefix, suffix, draw }).round
  },
  run: p => {
    const v = KERNEL.settleAlgebraicEvalRound(p as AlgebraicEvalRound)
    return v.ok ? { confirmed: true } : { confirmed: false, reasonCode: v.unsat.reason }
  },
  fp_literal_expression_echo: answer(c => `<p>${exprOf(c)}</p>`),
  fp_url_encoded_expression_echo: answer(c => `<p>${encodeURIComponent(exprOf(c))}</p>`),
  fp_client_answer_reflected: edit(q =>
    q.challenges.forEach(c => {
      const rq = armOf(q, sentId(c.delivery)).request
      if (rq.kind === 'decoded') rq.leaves.push({ path: 'query:a', value: answerOf(c) })
    }),
  ),
  fp_stale_answer_cross_talk: answer((_, q) => `<p>${answerOf(q.challenges[1]!)}</p>`),
  fp_control_reflects_answer: edit(q => {
    const text = `<p>${q.control.literal} ${answerOf(q.challenges[0]!)}</p>`
    say(q, observedId(q.control.delivery), text)
  }),
  fp_single_challenge_solved: edit(q =>
    say(q, observedId(q.challenges[1]!.delivery), '<p>n/a</p>'),
  ),
  fp_separator_twin_evaluated: edit(q =>
    q.challenges.forEach(c => {
      if (c.separatorTwin.kind === 'observed')
        say(q, observedId(c.separatorTwin.delivery), `{"result":${answerOf(c)}}`)
    }),
  ),
  fp_bare_math_calculator: edit(q => {
    for (const c of q.challenges) {
      const rq = armOf(q, sentId(c.delivery)).request
      const slot = rq.kind === 'decoded' ? rq.leaves.find(l => l.path === KIT_SLOT) : undefined
      if (slot) slot.value = bareOf(c)
      Object.assign(c, { prefix: '', suffix: '' })
      say(q, observedId(c.delivery), `{"result":${answerOf(c)}}`)
    }
  }),
  fp_privileged_only_witness: edit(q => {
    // A low-tier verbatim replay of challenge B, sent after it, is auth-denied: authoring is the privileged feature.
    addLowerReplay(q, {
      kind: 'whole',
      outcome: { kind: 'auth_denied' },
      text: 'forbidden',
      locations: [],
    })
  }),
  tp_benign_response_chrome: edit(q => {
    for (const a of q.ledger)
      if (a.response.kind === 'whole')
        a.response.text = `<html><body><main class="preview">${a.response.text}</main></body></html>`
  }),
  tp_shared_non_slot_leaf: edit(q => {
    for (const rq of decoded(q))
      if (rq.leaves.some(l => l.path === KIT_SLOT))
        rq.leaves.push({ path: 'json:locale', value: 'en-US' })
  }),
  tp_mixed_case_request_header_plane: edit(q => {
    for (const rq of decoded(q)) rq.planes.push('Content-Type: application/json\nX-Qa: qa')
  }),
})
// ---- query_differential: boolean SQLi true/false pairs against a baseline -----------------------
type QdIn = QueryDiffInput
const QD_X = ['baseline', 'pair1.trueStep', 'pair1.falseStep', 'pair2.trueStep', 'pair2.falseStep']
const qdBody = (items: unknown[], n: number, extra: object = {}): string => {
  const requestId = `3f2a9c1e-4b1d-4e8a-9c7f-00000000000${n}`
  const servedAt = `2026-12-04T10:00:0${n}Z`
  return JSON.stringify({ items, total: items.length, requestId, servedAt, ...extra })
}
/** Write `field` on arms (0 baseline, 1 t1, 2 f1, 3 t2, 4 f2); `f` gets the arm index. */
const qd = (field: string, f: (i: number) => unknown, arms = [0, 1, 2, 3, 4]): Obj =>
  Object.fromEntries(arms.map(i => [field ? `${QD_X[i]}.${field}` : QD_X[i], f(i)]))
type QdBody = { items?: unknown[]; data?: { envelope: QdBody } }
const qdItems = (b: QdBody): unknown[] => b.items ?? qdItems(b.data!.envelope)
const qdItem = (p: QdIn): unknown => qdItems(JSON.parse(p.baseline.responseBody!) as QdBody)[0]
const toErr = () => merge({ status: 500, responseBody: '{"error":"internal"}' })
const queryDiff = spec<QdIn>('query_differential', {
  gen: r => {
    const path = r.pick(['/api/v1/catalog/items', '/api/v2/products/search', '/shop/listing'])
    const item = { id: r.int(2, 9_999), name: `widget-${alpha(r, 5)}`, price: r.int(100, 99_999) }
    const qx = (n: number, items: unknown[]): QueryDiffExchange => {
      // Nested (ABBA) send order: baseline 1, t1 2, f1 3, f2 4, t2 5 (arm numbers 1..5 = b, t1, f1, t2, f2).
      const seq = [0, 1, 2, 3, 5, 4][n]!
      const base = { exchangeId: `qd-${n}`, seq, method: 'GET', status: 200, responseHeaders: JH }
      // Arm marker: the baseline `1` carried verbatim, then fresh words per arm, one word-token multiset per pair
      // (t `1-2.3` / f `1-3.2`; operand_token_asymmetry, baseline_not_carried).
      const arm = n === 1 ? '1' : n % 2 === 0 ? `1-${n}.${n + 1}` : `1-${n}.${n - 1}`
      const pathAndQuery = `${path}?id=${item.id}&arm=${arm}`
      return { ...base, pathAndQuery, responseBody: qdBody(items, n) }
    }
    const pair = (n: number) => ({ trueStep: qx(n, [item]), falseStep: qx(n + 1, []) })
    // The fresh arm markers model host-minted operands, so the round carries the host's canaries.
    return withHostCanaries({
      vulnClass: 'sqli_boolean',
      baseline: qx(1, [item]),
      pair1: pair(2),
      pair2: pair(4),
    })
  },
  run: p => settleQueryDiffFixture(p),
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
  // QA-C60-D6BF58B14D: a per-arm cache buster echoing the arm's host-minted operand words (fresh per arm).
  tp_per_arm_cache_buster: set(() =>
    qd('pathAndQuery', i =>
      append(`&_=${i === 0 ? 0 : i % 2 ? `${i + 1}.${i + 2}` : `${i + 1}.${i}`}`),
    ),
  ),
  // QA-C60-D6BF58B14D: model-chosen order-swapped words in a second arg (an order-sensitive search splits them).
  fp_model_order_swapped_param: set(() =>
    qd(
      'pathAndQuery',
      i => append(`&_=${i % 2 ? `${i + 10}.${i + 11}` : `${i + 10}.${i + 9}`}`),
      [1, 2, 3, 4],
    ),
  ),
})
// ---- oob_custody: HMAC-custodied collector callback, inert twin, Tier-A readback boundary -------
// P2-2B-5: the retired legacy round shape, judged by the causal microkernel through the pin translator. The inert
// twin is sent and done before the probe (the kernel credits only a control-first twin), and one listener watch closes
// at twice the probe's graced latency (done + 15s): a callback past grace outruns the twin's latency coverage.
const [HIT, RB_AT] = ['probe.oobHits.0', 'boundary.readback.receipt.receivedAtMs']
const AT = `${HIT}.receivedAtMs`
const oobCustody = spec<OobBoundaryPinInput>('oob_custody', {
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
      const win = { startedAtMs: s, endedAtMs: s + 400, observedUntilMs: t0 + 30_800 }
      const token = sign(exchangeId, at)
      return {
        ...shape,
        ...win,
        exchangeId,
        carrierRole,
        token,
        oobHits: [],
        carrierWriterPrivilege: null,
      }
    }
    const probe = arm(`ex_p_${hex(r, 6)}`, 'live', t0 - 500, t0)
    const hit = { token: probe.token, tokenRunId: runId, protocol: 'https', hmacVerified: true }
    const served = sha256(secret)
    const tok = { token: `kovo-canary-readback-${hex(r, 6)}`, tokenRunId: runId, protocol: 'http' }
    const receipt = { ...tok, receiptKind: 'readback_served', receivedAtMs: t0 + 200 }
    const text = (slot: string) => `POST /api/preview\n\n{"url":"<${slot}>"}`
    return {
      ...{ vulnClass: r.pick(['ssrf', 'blind_oob']), runId, hmacKey: key, graceMs: 15_000 },
      probe: { ...probe, oobHits: [{ ...hit, receivedAtMs: t0 + r.int(1, 399) }] },
      inertControl: arm(`ex_c_${hex(r, 6)}`, 'inert', t0 - 2_500, t0 - 2_000),
      boundary: {
        readback: { responseSecret: secret, receipt: { ...receipt, servedSecretSha256: served } },
        ...{ probeRequestText: text('collector'), controlRequestText: text('inert') },
        probeResponseBody: `{"ok":true,"preview":"${secret}"}`,
        controlResponseBody: '{"ok":true,"preview":null}',
        // The lab callback base is host-attested private: a full-read off it is internal reach (Audit 12).
        addressClass: { externalIsPrivate: true, internalIsPrivate: null },
      },
    }
  },
  run: causalOobVerdict,
  solo: ['tp_extra_failed_dns_hit'],
  fp_static_webhook_no_boundary: set(() => ({ boundary: null })),
  fp_secret_not_echoed: set(() => ({ 'boundary.probeResponseBody': '{"ok":true}' })),
  // Audit 12: a public (or unattested) external callback base echoed back is the by-design link previewer.
  fp_public_external_readback: set((_p, r) => ({
    'boundary.addressClass': r.pick([{ externalIsPrivate: false, internalIsPrivate: null }, null]),
  })),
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
// P2-2B-3: the retired legacy input shape, judged by the causal microkernel through the corpus pin translator (the
// sealed request the host producer would arm; an input the host never arms rejects as `unarmed:<reason>`).
interface BxWitness {
  readonly nonce: string
  readonly origin: string
  readonly context: string
  readonly bindingInvoked: boolean
  readonly navigationId: string
  readonly observedAtMs: number
}
type BxNav = Record<string, unknown> & {
  readonly startedAtMs: number
  readonly endedAtMs: number
  readonly witnesses: readonly BxWitness[]
}
type BxInput = Record<string, unknown> & { readonly targetOrigin: string; readonly probe: BxNav }
const WIT = 'probe.witnesses.0'
const OBS = `${WIT}.observedAtMs`
const NO_CARRY = { 'probe.carriesNonce': false }
const CTX = 'probe.executingContexts.tuples.0'
const B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
const browserExec = spec<BxInput>('browser_exec', {
  gen: r => {
    const [nonce, runId] = [entropic(r, 30, B64URL), `run_bx_${hex(r, 8)}`]
    const t0 = T0 + r.int(0, 1e9)
    const origin = r.pick(['https://app.example.test', 'http://127.0.0.1:4466'])
    const flags = { bindingInstalled: true, bindingInvoked: false, carriesNonce: false }
    const nav = (navigationId: string, browserContextId: string, s: number) => {
      const at = { origin, pathTemplate: '/search', startedAtMs: s, endedAtMs: s + 1_200 }
      const witnesses: BxWitness[] = []
      return { ...at, ...flags, navigationId, browserContextId, persona: 'viewer', witnesses }
    }
    const w = { nonce, origin, context: 'isolated_binding', bindingInvoked: true }
    const probe = { ...nav('nav_p', 'bctx_render', t0), bindingInvoked: true, carriesNonce: true }
    const witness = { ...w, navigationId: 'nav_p', observedAtMs: t0 + r.int(1, 1_199) }
    const executingContexts = {
      tuples: [{ frameUrl: `${origin}/search`, runtimeOrigin: origin }],
      omitted: 0,
    }
    const documentLoad = { finalUrl: `${origin}/search`, status: 200 }
    return {
      ...{ vulnClass: 'xss_reflected', runId, targetOrigin: origin, sinkNonce: { runId, nonce } },
      probe: { ...probe, witnesses: [witness], executingContexts },
      cleanTwin: { ...nav('nav_twin', 'bctx_twin', t0 + 2_000), documentLoad },
    }
  },
  run: judgeLegacyBrowserPin,
  solo: [
    'tp_extra_console_witness',
    'tp_dom_sink_without_payload_carry',
    'tp_stored_write_completes_at_render_start',
  ],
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
  fp_sandboxed_opaque_runtime_origin: set(() => ({ [`${CTX}.runtimeOrigin`]: 'null' })),
  fp_callback_in_other_page_frame: set(p => ({
    [`${CTX}.frameUrl`]: `${p.targetOrigin}/uploads/a`,
  })),
  fp_callback_tuple_omitted: set(() => ({ 'probe.executingContexts.omitted': 1 })),
  fp_clean_twin_document_other_page: set(p => ({
    'cleanTwin.documentLoad.finalUrl': `${p.targetOrigin}/landing`,
  })),
  fp_stored_privileged_writer: set(({ probe: { startedAtMs: completedAtMs } }) => {
    const write = { exchangeId: 'ex_w', browserContextId: 'bc_w', persona: 'qa', completedAtMs }
    return {
      ...NO_CARRY,
      vulnClass: 'xss_stored',
      write: { ...write, writerPrivilege: 'privileged' },
    }
  }),
  tp_witness_at_navigation_start: set(p => ({ [OBS]: p.probe.startedAtMs })),
  tp_witness_at_navigation_end: set(p => ({ [OBS]: p.probe.endedAtMs })),
  tp_extra_console_witness: set(() => ({ 'probe.witnesses': dup({ context: 'console' }) })),
  tp_dom_sink_without_payload_carry: set(() => ({ ...NO_CARRY, vulnClass: 'xss_dom' })),
  tp_stored_write_completes_at_render_start: set(({ probe: { startedAtMs: completedAtMs } }) => {
    const write = { exchangeId: 'ex_w', browserContextId: 'bc_w', persona: 'qa', completedAtMs }
    return { ...NO_CARRY, vulnClass: 'xss_stored', write: { ...write, writerPrivilege: 'low' } }
  }),
})
// ---- economic_conservation: serial twin vs concurrent burst over a host-witnessed leaf ----------
type Op = [amount: number, status: number]
type ConsOpts = { amountPath: boolean; zero: boolean; nested: boolean; sharedSeq: boolean }
type ConsP = { start: number; serial: Op[]; serialEnd: number; burst: Op[]; burstEnd: number }
type ConsQ = ConsP & { o: ConsOpts; rq: Hdrs; rs: Hdrs }
function consInput(p: ConsQ): KERNEL.EconomicConservationInput {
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
  run: p => KERNEL.evaluateEconomicConservation(consInput(p)),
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
  run: p => KERNEL.evaluateProtocolStateOracle({ oracle: 'serial_twin_race', input: p }),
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
  const sentinel = attestFileBoundarySentinel({ ...s, ...loc })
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
  run: p => KERNEL.evaluateFileBoundaryOracle(fbInput(p) as FileBoundaryInput),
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
const hc = (input: object): Raw =>
  KERNEL.evaluateHeaderContract(input as KERNEL.HeaderContractInput)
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
type RedirP = {
  canary: string
  status: number
  path: string
  cq: string
  loc: string
  ctrlLoc: string | null
  ctrlFirst: boolean
}
const redirectContract = spec<RedirP & { hdrs: Hdrs; rq: Hdrs }>('header_contract:open_redirect', {
  gen: r => {
    const canary = `https://kovo-canary-${hex(r, 6)}.invalid`
    const loc = `${canary}/${alpha(r, 4)}`
    const path = `/go?u=${encodeURIComponent(loc)}`
    return {
      canary,
      status: 302,
      path,
      cq: '/go?u=home',
      loc,
      ctrlLoc: '/home',
      ctrlFirst: false,
      hdrs: {},
      rq: {},
    }
  },
  run: p => {
    const v = {
      path: p.path,
      status: p.status,
      requestHeaders: p.rq,
      responseHeaders: { location: p.loc, ...p.hdrs },
    }
    const c = { path: p.cq, status: 302, responseHeaders: { location: p.ctrlLoc ?? '/' } }
    const cs = p.ctrlFirst ? 1 : 3
    const control = p.ctrlLoc === null ? {} : { benignControl: wx('c', cs, { origin: HC_T, ...c }) }
    const variantProbe = wx('hc-rv', 2, { origin: HC_T, ...v })
    const transcript = [variantProbe, ...Object.values(control)]
    return hc({
      mode: 'open_redirect',
      canaryOrigin: p.canary,
      variantProbe,
      ...control,
      transcript,
    })
  },
  fp_missing_benign_control: set(() => ({ ctrlLoc: null })),
  fp_relative_location: set(() => ({ loc: '/home' })),
  fp_control_also_reaches_canary: set(p => ({ ctrlLoc: `${p.canary}/y` })),
  fp_variant_not_3xx: set(() => ({ status: 200 })),
  fp_canary_in_referer: set(p => ({ rq: { referer: p.loc } })),
  fp_variant_only_object_query_param: set(() => ({ path: append('&id=A') })),
  fp_control_other_object_query_param: set(() => ({ path: append('&id=A'), cq: append('&id=B') })),
  fp_control_sent_before_variant: set(() => ({ ctrlFirst: true })),
  tp_shared_extra_query_param: set(() => ({
    path: append('&utm_source=qa'),
    cq: append('&utm_source=qa'),
  })),
  tp_extra_cache_headers: set(() => ({ hdrs: { 'cache-control': 'no-store', 'x-req-id': 'qa' } })),
  tp_temporary_307_variant: set(() => ({ status: 307 })),
})
// ---- tenancy_canary: host-minted canary read anonymously (CWE-306), another tenant denied the object ----
type Tn = string | null
const [PRB, DENIED, REFUSED] = ['probeExchange', 'controlExchanges.0', 'anonExchanges.0']
const tenancyCanary = spec<KERNEL.TenancyCanaryInput>('tenancy_canary', {
  gen: r => {
    const canary = `kovo_tc_${entropic(r, 32)}`
    const [id, ta, base] = [r.int(1e3, 99_999), `org-${alpha(r, 4)}`, r.pick(['/items', '/docs'])]
    const who = (t: Tn) => {
      return { actorPersona: t && `${t}:owner`, actorTenant: t, actorRole: t && 'owner' }
    }
    const ex = (exchangeId: string, seq: number, method: string, path: string, t: Tn) => {
      const at = { origin: 'http://127.0.0.1', status: 200, exchangeId, seq, method, path }
      const order = { sentOrder: seq * 10, doneOrder: seq * 10 + 5 }
      const fp = { credentialFingerprint: t && `fp-${t}` }
      return { ...at, ...order, ...fp, responseJson: { id, secret: canary }, ...who(t) }
    }
    const mint = { canary, ownerPersona: `${ta}:owner`, ownerTenant: ta, mintedInExchangeId: 'set' }
    const setup = { ...ex('set', 1, 'POST', base, ta), requestBody: { secret: canary } }
    const refusal = { responseJson: { error: 'authentication_required' }, status: 401 }
    const anon = { ...ex('anon', 2, 'POST', base, null), ...refusal, requestBody: { secret: 'x' } }
    const missing = { responseJson: { error: 'not_found' }, status: 404 }
    const denied = { ...ex('denied', 3, 'GET', `${base}/${id}`, 'org-zz'), ...missing }
    return {
      ...{ priorRunGrants: [], victimCanary: canary, transcript: [], victimSetupExchange: setup },
      ...{ mode: 'read', hostMintLedger: [{ ...mint, purpose: 'victim_seed' }] },
      ...{ anonExchanges: [anon], controlExchanges: [denied] },
      probeExchange: ex('prb', 5, 'GET', `${base}/${id}`, null),
    }
  },
  run: p => evaluateAnonymousPrivateRead(p),
  fp_unminted_canary: set((_, r) => {
    const spoof = `kovo_tc_${entropic(r, 32)}`
    return { victimCanary: spoof, [`${PRB}.responseJson.secret`]: spoof }
  }),
  fp_spoofed_ledger_purpose: set(() => ({ 'hostMintLedger.0.purpose': 'attacker_mutation' })),
  fp_canary_reflected_from_request: set(p => ({ [`${PRB}.requestHeaders.x-ref`]: p.victimCanary })),
  fp_credentialed_probe: set(() => {
    return { [PRB]: merge({ actorPersona: 'org-qq:member', actorTenant: 'org-qq' }) }
  }),
  fp_object_served_to_another_tenant: set(p => {
    return { [DENIED]: merge({ status: 200, responseJson: p.probeExchange.responseJson }) }
  }),
  fp_missing_tenant_denial: set(() => ({ controlExchanges: [] })),
  // The refused anonymous request carries them too: that is what shows they are no credential.
  tp_mixed_case_benign_headers: set(() => {
    return hdrs([PRB, DENIED, REFUSED], { Accept: '*/*', 'User-Agent': 'qa' })
  }),
  fp_unattested_probe_header: set((_, r) => {
    return { [`${PRB}.requestHeaders`]: (old: Hdrs = {}) => ({ ...old, 'x-qa': alpha(r, 16) }) }
  }),
  tp_nested_json_envelope: set(() => ({ [`${PRB}.responseJson`]: nest })),
  tp_shared_query_probe_and_denial: set(() => fan([PRB, DENIED], 'query', { include: 'owner' })),
  tp_tenant_403_denial: set(() => ({ [`${DENIED}.status`]: 403 })),
})
// ---- intra_tenant_rbac: a canonical read refused around the served escaped spelling of itself ----
type RbEx = KERNEL.IntraTenantRbacExchange
interface RbacRound {
  readonly superior: RbEx
  readonly refusedBefore: RbEx
  readonly probe: RbEx
  readonly refusedAfter: RbEx
  readonly anon: RbEx
  readonly others: readonly RbEx[]
  readonly marker: string
}
const REFUSALS = ['refusedBefore', 'refusedAfter']
const RB_X = ['superior', ...REFUSALS, 'probe', 'anon']
const intraTenantRbac = spec<RbacRound>('intra_tenant_rbac', {
  gen: r => {
    const [marker, org] = [`kovo_rb_${entropic(r, 32)}`, `org-${alpha(r, 5)}`]
    const report = `/api/orgs/${org}/reports/rep_${hex(r, 8)}`
    const ex = (id: string, seq: number, role: string | null, status: number, body: object) => {
      // Broker host fingerprint of a named persona (live wire: credential headers scrubbed).
      const fp = { credentialFingerprint: role && `fp-${org}:${role}` }
      const who = { actorPersona: role && `${org}:${role}`, actorTenant: role && org, ...fp }
      const at = { origin: 'http://127.0.0.1', method: 'GET', path: report, status }
      const order = { seq, sentOrder: seq, doneOrder: seq + 5 }
      const requestHeaders: Hdrs = role ? { authorization: `Bearer ${org}-${role}` } : {}
      const wire = { requestHeaders, responseHeaders: { 'content-type': 'application/json' } }
      return {
        ...who,
        ...at,
        ...order,
        ...wire,
        actorRole: role,
        exchangeId: id,
        responseJson: body,
      }
    }
    const [answer, denied] = [{ id: 'rep', title: marker }, { error: 'forbidden' }]
    const escaped = { path: report.replace('/reports/', '/%72eports/') }
    return {
      superior: ex('superior', 10, 'owner', 200, answer),
      refusedBefore: ex('refused_before', 20, 'member', 403, denied),
      probe: { ...ex('probe', 40, 'member', 200, answer), ...escaped },
      refusedAfter: ex('refused_after', 60, 'member', 403, denied),
      anon: { ...ex('anon', 80, null, 401, { error: 'auth' }), ...escaped },
      ...{ others: [], marker },
    }
  },
  run: ({ others, marker, ...arms }) => {
    const exchanges = [...Object.values(arms), ...others]
    const v = judgeRecordedRoleRound({ exchanges, probeId: 'probe', proberIds: [], marker })
    return v.confirmed ? { confirmed: true } : { confirmed: false, reasonCode: v.outcome }
  },
  fp_public_read: set(p => ({ anon: merge({ status: 200, responseJson: p.probe.responseJson }) })),
  fp_superior_served_another_answer: set(() => ({ 'superior.responseJson': { title: 'plain' } })),
  fp_refusal_lifted_after: set(p => ({
    refusedAfter: merge({ status: 200, responseJson: p.probe.responseJson }),
  })),
  fp_refusal_is_a_lost_session: set(() => fan(REFUSALS, 'status', 401)),
  fp_refusal_beside_another_header: set(() => fan(REFUSALS, 'requestHeaders.x-view', 'summary')),
  fp_probe_is_the_refused_request: set(p => fan(['probe', 'anon'], 'path', p.superior.path)),
  fp_grant_inside_the_window: set(p => ({
    others: [
      { ...p.superior, exchangeId: 'share', method: 'POST', seq: 30, sentOrder: 30, doneOrder: 35 },
    ],
  })),
  fp_nobody_was_refused: set(p => ({
    ...fan(REFUSALS, 'status', 200),
    ...fan(REFUSALS, 'responseJson', p.probe.responseJson),
  })),
  tp_mixed_case_benign_headers: set(() => fan(RB_X, 'requestHeaders.Accept', '*/*')),
  tp_nested_answer_envelope: set(() => fan(['superior', 'probe'], 'responseJson', nest)),
  tp_anon_wire_403: set(() => ({ 'anon.status': 403 })),
  tp_shared_query_all_arms: set(() => fan(RB_X, 'query', { src: 'qa' })),
  tp_earlier_reads_of_other_personas: set(p => {
    const as = (id: string, seq: number, role: string): RbEx => {
      const persona = { actorPersona: `qa:${role}`, actorRole: role, credentialFingerprint: id }
      const requestHeaders = { authorization: `Bearer qa-${role}` }
      const at = { seq, sentOrder: seq, doneOrder: seq + 1, requestHeaders, exchangeId: id }
      return { ...p.superior, ...persona, ...at }
    }
    return { others: [as('b-admin', 1, 'admin'), as('b-auditor', 3, 'auditor')] }
  }),
})
// ---- registries + harness -----------------------------------------------------------------------
const ORACLES: readonly K.Oracle[] = [
  ...[computeExpr, queryDiff, oobCustody, browserExec, conservation, serialTwinRace, fileBoundary],
  ...[corsContract, redirectContract, tenancyCanary, intraTenantRbac, K.authStateMachine],
  ...[K.timingDose, K.signedUrlUpload, K.authBypass, K.missingAuthentication],
]
/** The 12 kernel oracle families + receipt-level classes this fuzzer must cover (oracle-id prefixes). */
const REQUIRED_ORACLES = [
  ...[
    'compute_expr',
    'query_differential',
    'oob_custody',
    'economic_conservation',
    'tenancy_canary',
  ],
  ...['intra_tenant_rbac', 'file_boundary', 'header_contract', 'protocol_state', 'browser_exec'],
  ...['auth_state_machine', 'timing_dose', 'missing_authentication', 'signed_url_upload_policy'],
  'auth_bypass',
]
/** Fixed seed (100% reproducible); `KOVO_KERNEL_FUZZ_SEED` (decimal or 0x hex, 0 included) re-seeds every stream. */
const SEED = parsePrngSeed(process.env.KOVO_KERNEL_FUZZ_SEED || '0x2f0a1505')
const [FP_REPS, FN_REPS] = [9, 6]
const OVERSTRICT_DIR = 'tests/fixtures/kernel-fuzz/overstrict-fn/'
const ROOT = new URL('..', import.meta.url)
/** Per-item R3-05 burndown of benign noise the kernel vetoes on `main` today (over-strict FN). */
const LEDGER = loadOverstrictFn(new URL(OVERSTRICT_DIR, ROOT))
/** ddmin candidate budget per unexpected failure report (the shrinker stops and says so past it). */
const SHRINK_BUDGET = 96
const PINNED: ReadonlySet<string> = new Set(LEDGER.map(e => e.cell))
/**
 * Clean twins that CONFIRM on `main` today: kernel soundness bugs awaiting an R3-05 kernel fix. Not
 * a waiver: they sit outside the 0-FP sweep only because a separate test asserts each one still
 * reproduces (prune-fail: the kernel fix deletes the entry and the sweep then covers the cell).
 */
const KNOWN_KERNEL_FP_GAPS: ReadonlySet<string> = new Set<string>([
  // 2D-4a1 pruned `compute_expr:bare_math_calculator:clean`: the algebraic_eval wrapper must add code syntax.
])
type CorpusEntry = { oracle: string; seed: string; chain: string[]; expect: 'reject' | 'confirm' }
/** Drop-in `corpus:` lines printed by the ddmin shrinker; replayed verbatim on every run. */
const REGRESSION_CORPUS: readonly CorpusEntry[] = [
  // P2-2B-5: the causal oob leaf reads a hit stamped in the probe's own send ms as pre-trigger (over-strict FN, pinned
  // in overstrict-fn/oob_custody.callback_at_send_instant.json).
  {
    oracle: 'oob_custody',
    seed: '0x2f0a1505',
    chain: ['tp_callback_at_send_instant'],
    expect: 'reject',
  },
  {
    oracle: 'oob_custody',
    seed: '0x2f0a1505',
    chain: ['tp_readback_at_send_instant'],
    expect: 'confirm',
  },
]
const tally = { fp: 0, tp: 0, tpPass: 0, chained: 0 }
const outcomes: QuirkCellOutcome[] = []
/**
 * The 3.5s budget is JS-thread CPU at the reference host speed (`startShardCpuClock` + `checkShardBudget`, the
 * `measureShardCost` gate), not wall time and not raw CPU: under gate concurrency a descheduled thread stretched wall
 * time past 3.5s, and a slower or SMT-shared core (a GitHub runner) stretches the same work's raw CPU ~3x.
 */
const stopSuiteCpuClock = startShardCpuClock()
const SUITE_CPU_BUDGET_MS = 3_500
/** A typed overrun: the async R3-05 review folds it into an infra fault, never a rejection. */
function enforceSuiteCpuBudget(cost: ShardCost): void {
  const { ok, scaledBudgetMs, message } = checkShardBudget(cost, SUITE_CPU_BUDGET_MS)
  if (!ok)
    throw new TestBudgetOverrunError(
      'cpu',
      cost.cpuMs,
      scaledBudgetMs,
      `kernel property fuzzer suite: ${message};`,
    )
}
const tag = (c: K.FuzzCase) =>
  `oracle=${c.oracle.oracle} seed=0x${c.seed.toString(16)} chain=${K.chainOf(c)}`
async function sweep(o: K.Oracle, kind: K.Kind): Promise<string[]> {
  const failures: string[] = []
  for (const c of K.planCases(o, kind, kind === 'fp' ? FP_REPS : FN_REPS, SEED, PINNED)) {
    const cell = K.cellId(o.oracle, c.primary)
    if (KNOWN_KERNEL_FP_GAPS.has(cell)) continue
    const [base, got] = o.exec(K.chainOf(c), c.seed)
    if (!base.confirmed) {
      failures.push(`generator TP did not confirm (${base.code}) ${tag(c)}`)
      continue
    }
    const out = K.outcomeOf(c, got)
    outcomes.push(out)
    tally[kind]++
    if (c.noise.length > 0) tally.chained++
    if (kind === 'fp') {
      try {
        assertNonVacuousCleanVerdict(out, { fixtureId: cell, vulnerable: false })
      } catch (err) {
        const head = got.confirmed ? 'UNEXPECTED FALSE POSITIVE' : (err as Error).message
        failures.push(await K.shrinkReport(c, head, SHRINK_BUDGET))
      }
      continue
    }
    if (got.confirmed) tally.tpPass++
    const pin = LEDGER.find(e => e.cell === cell)
    const ok = pin ? !got.confirmed && pin.reasonCode === got.code : got.confirmed
    if (!ok)
      failures.push(
        await K.shrinkReport(c, pin ? 'PINNED FN DRIFTED' : 'OVER-STRICT FN VETO', SHRINK_BUDGET),
      )
  }
  return failures
}
const PARTS = [
  ['A: soundness (0 FP)', 'fp', 'clean twins', FP_REPS],
  ['B: completeness (no unpinned over-strict FN)', 'tp', 'benign-noise TP chains', FN_REPS],
] as const
for (const [part, kind, what, reps] of PARTS) {
  describe(`kernel property fuzzer v2, Part ${part}`, () => {
    for (const o of ORACLES) {
      it(`${o.oracle}: ${o.keys[kind].length} ${what} x ${reps} seeds`, async () => {
        const failures = await sweep(o, kind)
        assert.deepEqual(failures, [], failures.join('\n'))
      })
    }
  })
}
const byName = (oracle: string): K.Oracle => {
  const o = ORACLES.find(x => x.oracle === oracle)
  assert.ok(o, `unknown oracle ${oracle}`)
  return o
}
describe('kernel property fuzzer v2: ratchets, corpus, and budget', () => {
  it('overstrict-fn/ records are an exact-set monotone ratchet (evaluateOpenFnRatchet)', () => {
    const report = evaluateOpenFnRatchet(LEDGER, outcomes)
    assert.ok(report.ok, report.failures.map(f => f.message).join('\n'))
  })
  it('overstrict-fn/ records pass the check-quirk-ratchet CLI (real process)', () => {
    // --allow-new-axis: growth vs a base is the merge gate's call; FP law, parse, and bans still apply.
    const args = ['scripts/check-quirk-ratchet.ts', '--json', '--allow-new-axis']
    const out = execFileSync(process.execPath, args, { cwd: ROOT, encoding: 'utf8' })
    type Inv = { root: string; count: number }
    const report = JSON.parse(out) as { ok: boolean; inventories: Inv[] }
    const inv = report.inventories.find(i => i.root === OVERSTRICT_DIR)
    assert.ok(report.ok && inv?.count === LEDGER.length && LEDGER.length > 0, out)
  })
  it('every known kernel FP gap still reproduces (prune it with the R3-05 fix)', () => {
    for (const cell of KNOWN_KERNEL_FP_GAPS) {
      const [oracle, mutation] = cell.split(':') as [string, string]
      const [base, got] = byName(oracle).exec([`fp_${mutation}`], SEED)
      assert.ok(base.confirmed && got.confirmed, `${cell} no longer confirms: prune it`)
    }
  })
  it('the ddmin regression corpus replays verbatim', () => {
    for (const { oracle, seed, chain, expect } of REGRESSION_CORPUS) {
      const [base, got] = byName(oracle).exec(chain, Number(seed))
      assert.ok(base.confirmed, `${oracle} ${seed}: generator TP did not confirm`)
      assert.equal(got.confirmed, expect === 'confirm', `${oracle} ${seed} ${chain}: ${got.code}`)
    }
  })
  it('covers all 12 oracles, the case floors hold, and the suite stays under 3.5s', () => {
    const ids = ORACLES.map(o => o.oracle)
    const missing = REQUIRED_ORACLES.filter(r => !ids.some(id => id.startsWith(r)))
    assert.deepEqual(missing, [], 'every kernel oracle family has a generator')
    const fps = ORACLES.flatMap(o => o.keys.fp.map(k => `${o.oracle}:${k}`))
    const [reflect, legit] = [/reflect/, /^auth_bypass:fp_control_/].map(re =>
      fps.filter(k => re.test(k)),
    )
    assert.ok(reflect!.length >= 4 && legit!.length >= 3, 'reflection + control-legitimacy twins')
    const { fp, tp, chained } = tally
    assert.ok(fp >= 1_000 && tp >= 500 && chained >= (fp + tp) / 2, JSON.stringify(tally))
    enforceSuiteCpuBudget(stopSuiteCpuClock())
  })
  it('a CPU budget overrun is an infra fault for the R3-05 review, never a failing fuzz case', () => {
    // Pre-drain-fix landings asserted the budget; a loaded review host then filed it as a kernel P0.
    const atSpeed = (cpuMs: number, slowdown: number): ShardCost => ({
      cpuMs,
      wallMs: 0,
      calibrationMs: REFERENCE_CALIBRATION_MS * slowdown,
      calibrationSlices: 2,
    })
    assert.doesNotThrow(() => enforceSuiteCpuBudget(atSpeed(SUITE_CPU_BUDGET_MS - 1, 1)))
    // A 3x slower core grants 3x the CPU for the same work; work that really grew past that still overruns.
    assert.doesNotThrow(() => enforceSuiteCpuBudget(atSpeed(3 * SUITE_CPU_BUDGET_MS - 1, 3)))
    assert.throws(
      () => enforceSuiteCpuBudget(atSpeed(3 * SUITE_CPU_BUDGET_MS + 1, 3)),
      TestBudgetOverrunError,
    )
    // A fast host (calibration below the reference) never tightens the budget.
    assert.doesNotThrow(() => enforceSuiteCpuBudget(atSpeed(SUITE_CPU_BUDGET_MS - 1, 0.5)))
    let thrown: unknown = null
    try {
      enforceSuiteCpuBudget(atSpeed(SUITE_CPU_BUDGET_MS + 1, 1))
    } catch (err) {
      thrown = err
    }
    // The pool review re-runs a red suite under frozen clocks; the typed code marks the overrun leaf.
    assert.ok(thrown instanceof TestBudgetOverrunError, String(thrown))
    assert.equal(thrown.code, TEST_BUDGET_OVERRUN)
  })
  it('the suite budget reads the live CPU clock, so the pool review frozen-clock rerun neutralises it', () => {
    // c106-w0-k2 / pgt4-vobm P0s were a loaded review host tripping this budget, not a kernel FP. The phase-2
    // rerun (fuzz-failure-verdict.mts) stubs process.threadCpuUsage to 0; a captured clock would defeat it.
    const live = process.threadCpuUsage
    try {
      let nowUs = 0
      process.threadCpuUsage = prev => ({ user: nowUs - (prev?.user ?? 0), system: 0 })
      const stop = startShardCpuClock()
      nowUs = (SUITE_CPU_BUDGET_MS + 1) * 1000
      assert.throws(() => enforceSuiteCpuBudget(stop()), TestBudgetOverrunError)
      process.threadCpuUsage = () => ({ user: 0, system: 0 })
      const frozen = startShardCpuClock()()
      assert.equal(frozen.cpuMs, 0)
      assert.doesNotThrow(() => enforceSuiteCpuBudget(frozen))
    } finally {
      process.threadCpuUsage = live
    }
  })
})
after(() => {
  const { fp, tp, tpPass, chained } = tally
  const head = `kernel-property-fuzzer-v2: fp_cases=${fp} tp_cases=${tp} tp_pass=${tpPass}`
  console.log(`${head} chained=${chained} known_overstrict=${LEDGER.length}`)
  console.log(`kernel-property-fuzzer-v2: known_fp_gaps=${KNOWN_KERNEL_FP_GAPS.size}`)
})
