/**
 * Kernel mutation algebra v2 (zero-LLM matrix v2, Wave 1B; defensive QA, $0 LLM, no network).
 *
 * A kernel oracle `spec` = a seeded TP generator + `run` + named mutations: `fp_*` are adversarial
 * clean twins (must NOT confirm), `tp_*` are benign-noise TP mutations (must stay confirmed). A fuzz
 * case is a mutation CHAIN: a random stack of stackable `tp_*` noise links, then the primary last
 * (its writes win). Every link draws from its own stream, keyed by its identity (`linkSeedsOf`), so dropping a
 * link never perturbs the others and the signature-locked `ddmin` shrinker can minimise the noise stack.
 */
import { createHash } from 'node:crypto'
import {
  createRng,
  fnv1a,
  formatPrngSeed,
  linkSeedsOf,
  type Rng,
} from '../../../scripts/lib/seeded-rng.mts'
import { renderRepro } from '../../../scripts/lib/shrink-core.mts'
import * as KI from '../../../src/server/kernel/index.ts'
import * as ASM from '../../../src/server/kernel/oracles/auth-state-machine.ts'
import * as SU from '../../../src/server/kernel/oracles/signed-url-upload-policy.ts'
import * as TD from '../../../src/server/kernel/oracles/timing-dose.ts'
import * as HW from '../../../src/server/kernel/support/host-exchange-witness.ts'
import * as WL from '../../../src/server/kernel/wire-leaves.ts'
import * as PR from '../../../src/server/proof-receipt.ts'
import * as RS from './ratchet-and-shrink.ts'

// ---- seeded draws -------------------------------------------------------------------------------
const draw = (r: Rng, n: number, abc: string): string =>
  Array.from({ length: n }, () => abc[r.int(0, abc.length - 1)]).join('')
const HEX = '0123456789abcdef'
export const hex = (r: Rng, n: number): string => draw(r, n, HEX)
/** Non-hex letters: noise that never collides with hex canaries, sentinels, or products. */
export const alpha = (r: Rng, n: number): string => draw(r, n, 'ghjkmnpqrstvwxyz')
/** Redraw until >= 10 distinct symbols (kernel entropy floors on canaries, nonces, keys). */
export const entropic = (r: Rng, n: number, abc = HEX, s = draw(r, n, abc)): string =>
  new Set(s).size >= 10 ? s : entropic(r, n, abc)
export const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')

// ---- dotted-path mutation algebra ---------------------------------------------------------------
export type Obj = Record<string, unknown>
export type Hdrs = Record<string, string>
type Upd = (old: never, key: string) => unknown
/** Dotted-path write: `*` fans out over all keys, `rest` over keys >= 1; functions update (old, key). */
const assign = (o: Obj, [k, ...path]: string[], v: unknown): void => {
  for (const key of k === '*' ? Object.keys(o) : k === 'rest' ? Object.keys(o).slice(1) : [k!]) {
    if (path.length > 0) assign((o[key] ??= {}) as Obj, path, v)
    else o[key] = typeof v === 'function' ? (v as Upd)(o[key] as never, key) : v
  }
}
export type Mut<P> = (p: P, r: Rng) => P
/** A mutation = deep clone of the input + dotted-path writes (it never aliases its input). */
export const set =
  <P>(f: (p: P, r: Rng) => Obj): Mut<P> =>
  (p, r) => {
    const m = structuredClone(p) as Obj
    for (const [path, v] of Object.entries(f(p, r))) assign(m, path.split('.'), v)
    return m as P
  }
/** Alternating `path, value` pairs -> a dotted-path write map. */
export const kv = (...a: unknown[]): Obj =>
  Object.fromEntries(a.flatMap((v, i) => (i % 2 ? [] : [[v as string, a[i + 1]]])))
/** The same `field` write under several path prefixes (empty `field` = the prefix itself). */
export const fan = (prefixes: readonly string[], field: string, v: unknown): Obj =>
  Object.fromEntries(prefixes.map(x => [field ? `${x}.${field}` : x, v]))
export const append = (q: string) => (old: string) => `${old}${q}`
export const merge = (o: object) => (old: Obj) => ({ ...old, ...o })
export const nest = (item: unknown) => ({ data: { item } })
export const wrap = (body: string) => `{"data":{"envelope":${body}}}`
/** Prepend a patched copy of the first array element (an extra non-qualifying hit / witness). */
export const dup = (patch: Obj) => (xs: Obj[]) => [{ ...xs[0], ...patch }, ...xs]
export const hdrs = (xs: readonly string[], rq: Hdrs, rs: Hdrs = NOISY): Obj =>
  Object.assign(fan(xs, 'requestHeaders', rq), fan(xs, 'responseHeaders', rs))
export const JH = { 'content-type': 'application/json' }
export const MIXED = { 'Content-Type': 'application/json' }
export const NOISY = { ...MIXED, 'X-Frame-Options': 'DENY', Vary: 'Accept, Origin' }
export const T0 = 1_796_200_000_000
export const toLogin = (path: string) => ({ location: `/login?next=${encodeURIComponent(path)}` })
export type WX = WL.WitnessedWireExchange
type WxIn = Partial<WX> & Pick<WX, 'origin' | 'path'>
export const wx = (id: string, seq: number, o: WxIn): WX => {
  const hostWitness = HW.createHostVerifiedExchangeWitness(id)
  const anon = { principal: 'anonymous', credentialFingerprint: '', method: 'GET', status: 200 }
  return WL.sealWitnessedWireExchange({ hostWitness, seq, ...anon, ...o })
}

// ---- oracle specs + chain execution -------------------------------------------------------------
export type Kind = 'fp' | 'tp'
type Codes = { reasonCode?: unknown; rejectedBy?: unknown; failureCode?: unknown }
export type Raw = Codes & { confirmed: boolean }
/** `adjudicator: 'script'` = the oracle threw / returned no reason code (a harness defect). */
export type Verdict = { confirmed: boolean; code: string; adjudicator: RS.QuirkAdjudicator }
const verdictOf = (run: () => Raw): Verdict => {
  try {
    const { confirmed, reasonCode, rejectedBy, failureCode } = run()
    const code = confirmed ? 'confirmed' : (reasonCode ?? rejectedBy ?? failureCode)
    const real = typeof code === 'string' && code !== ''
    const adjudicator = real ? 'kernel' : 'script'
    return { confirmed, code: real ? code : `no_reason_code:${String(code)}`, adjudicator }
  } catch (err) {
    return { confirmed: false, code: `threw:${(err as Error).message}`, adjudicator: 'script' }
  }
}
type Muts<P> = Record<`${Kind}_${string}`, Mut<P>>
type Core<P> = { gen: (r: Rng) => P; run: (p: P) => Raw }
/** `solo`: mutations that rewrite whole arms, so they never stack under / over other links. */
export type Spec<P> = Core<P> & { solo?: readonly string[] } & Muts<P>
/** Generate the seeded TP, apply `chain` in order; returns [unmutated TP, mutated] verdicts. */
type Exec = (chain: readonly string[], seed: number) => [base: Verdict, mutated: Verdict]
/** `keys`: full mutation keys (`fp_x` / `tp_y`) per kind. */
export type Oracle = { oracle: string; keys: Record<Kind, string[]>; solo: Set<string>; exec: Exec }
export const spec = <P>(oracle: string, s: Spec<P>): Oracle => {
  const of = (k: Kind) => Object.keys(s).filter(n => n.startsWith(`${k}_`))
  const mut = (key: string): Mut<P> => {
    const m = s[key as `${Kind}_${string}`]
    if (typeof m !== 'function') throw new Error(`${oracle}: unknown mutation ${key}`)
    return m
  }
  const exec: Oracle['exec'] = (chain, seed) => {
    const p = s.gen(createRng(seed))
    const seeds = linkSeedsOf(seed, oracle, chain)
    const step = (q: P, k: string, i: number) => mut(k)(q, createRng(seeds[i]!))
    return [verdictOf(() => s.run(p)), verdictOf(() => s.run(chain.reduce(step, p)))]
  }
  return { oracle, keys: { fp: of('fp'), tp: of('tp') }, solo: new Set(s.solo ?? []), exec }
}

// ---- case planning, outcomes, shrinking ---------------------------------------------------------
/** Ratchet cell: `<oracle>:<mutation>` (TP) / `<oracle>:<mutation>:clean` (never waivable). */
export const cellId = (oracle: string, key: string): string =>
  `${oracle}:${key.slice(3)}${key.startsWith('fp_') ? ':clean' : ''}`
/** `noise`: benign-noise links applied before `primary`. */
type Links = { primary: string; noise: string[]; seed: number; root: number; rep: number }
export type FuzzCase = Links & { oracle: Oracle; kind: Kind }
export const chainOf = (c: Pick<FuzzCase, 'noise' | 'primary'>) => [...c.noise, c.primary]
/**
 * `reps` seeded cases per mutation: rep 0 is the bare mutation; reps >= 1 stack 1-2 noise links
 * drawn from the oracle's TP mutations that are neither `solo` nor ledger-pinned.
 */
type Pins = ReadonlySet<string>
export function planCases(o: Oracle, kind: Kind, reps: number, root: number, pins: Pins) {
  const pool = o.keys.tp.filter(k => !o.solo.has(k) && !pins.has(cellId(o.oracle, k)))
  return o.keys[kind].flatMap(primary =>
    Array.from({ length: reps }, (_, rep): FuzzCase => {
      const seed = (root ^ fnv1a(`${o.oracle}/${primary}/${rep}`)) >>> 0
      const others = o.solo.has(primary) ? [] : pool.filter(k => k !== primary)
      const noise = rep === 0 ? [] : createRng(seed ^ 0x5eed_c4a1).subset(others, 1, 2)
      return { oracle: o, kind, primary, noise, seed, root, rep }
    }),
  )
}
export const signatureOf = (v: Verdict): RS.FailureSignature => {
  const failedStage = v.adjudicator === 'kernel' ? null : 'harness'
  return { confirmed: v.confirmed, failedStage, reasonCode: v.code }
}
export const outcomeOf = (c: FuzzCase, v: Verdict): RS.QuirkCellOutcome => {
  const [cell, polarity] = [cellId(c.oracle.oracle, c.primary), c.kind === 'fp' ? 'clean' : 'vuln']
  const head = { cellId: cell, polarity, round1Confirmed: v.confirmed, adjudicator: v.adjudicator }
  return { ...head, ...signatureOf(v) } as RS.QuirkCellOutcome
}
/**
 * Failure-signature-locked ddmin over the noise stack (the primary link stays pinned): reports the
 * exact seed, the 1-minimal mutation chain, and a drop-in `REGRESSION_CORPUS` entry replaying it.
 * `maxRuns` is the caller's ddmin candidate budget (required: no default cap).
 */
export async function shrinkReport(
  c: FuzzCase,
  headline: string,
  maxRuns: number,
): Promise<string> {
  const run = (noise: readonly string[]) =>
    signatureOf(c.oracle.exec([...noise, c.primary], c.seed)[1])
  const repro = {
    kind: 'seeded',
    seed: formatPrngSeed(c.root),
    // Decimal: the fuzzer parses its env seed in base 10.
    command: `KOVO_KERNEL_FUZZ_SEED=${c.root} node --test tests/kernel-property-fn-fp-fuzzer.test.ts`,
  } as const
  const opts = {
    run: (x: RS.QuirkCounterexample) => run(x.quirks),
    knobFloors: {},
    maxRuns,
    repro,
  }
  const res = await RS.shrinkQuirkCounterexample({ quirks: c.noise, knobs: {} }, opts)
  const [chain, sig] = [[...res.minimal.quirks, c.primary], res.lockedSignature]
  const seed = formatPrngSeed(c.seed)
  const expect = c.kind === 'fp' ? 'reject' : 'confirm'
  const budget = `${res.runs} runs${res.exhausted ? ', budget exhausted' : ''}`
  return [
    `${headline} oracle=${c.oracle.oracle} mutation=${c.primary} seed=${seed} rep=${c.rep}`,
    `  signature: confirmed=${sig.confirmed} stage=${sig.failedStage ?? '-'} code=${sig.reasonCode}`,
    `  original chain: ${chainOf(c).join(' -> ')}`,
    `  minimal chain (ddmin, ${budget}): ${chain.join(' -> ')}`,
    `  corpus: ${JSON.stringify({ oracle: c.oracle.oracle, seed, chain, expect })},`,
    `  ${renderRepro(repro)}`,
  ].join('\n')
}

// ==== v2 specs: auth_state_machine, timing_dose, signed_url_upload_policy, auth_bypass (+ control
// legitimacy), missing_authentication. The v1 oracle specs live in the fuzzer test itself. ========

// ---- auth_state_machine: denied baseline -> flawed-parameter transition -> granted readback -----
type Fx = KI.RawFactExchangeInput
type AsmP = { x: Record<string, Fx>; claim: ASM.AuthStateMachineClaim }
const DENY = { error: 'forbidden' }
const asmEx = (w: Obj, exchangeId: string, seq: number, method: string, pathAndQuery: string) =>
  ({ ...w, exchangeId, seq, method, pathAndQuery, status: 403, responseJson: DENY }) as Fx
/** Per-step header copies: `structuredClone` keeps shared refs, so aliased headers would co-mutate. */
const asmHdrs = (x: Record<string, Fx>) =>
  Object.values(x).forEach(e => Object.assign(e, { requestHeaders: { ...e.requestHeaders } }))
/** Write one header on every step (per-step value from `v(stepKey)`). */
const everyHeader = (name: string, v: (k: string) => string) =>
  kv('x.*.requestHeaders', (h: Hdrs, k: string) => ({ ...h, [name]: v(k) }))
const ucFirst = (h: Hdrs) =>
  Object.fromEntries(Object.entries(h).map(([k, v]) => [k[0]!.toUpperCase() + k.slice(1), v]))
/** An extra exchange cloned from step `from`, `d` seqs after base (ctl) / step (read), patched. */
const extraEx = (p: AsmP, from: string, d: number, o: Obj) => {
  return { ...p.x[from]!, seq: p.x[from === 'ctl' ? 'base' : 'step']!.seq + d, ...o }
}
const bearer = (r: Rng, who: string) => ({ authorization: `Bearer ${who}-${hex(r, 20)}` })
export const authStateMachine = spec<AsmP>('auth_state_machine', {
  gen: r => {
    const [attacker, tok] = [`att-${alpha(r, 5)}`, `Bearer att-${entropic(r, 20)}`]
    const origin = r.pick(['https://app.example.test', 'http://127.0.0.1:4477'])
    const target = r.pick(['/admin/settings', '/api/org/billing', '/api/admin/audit'])
    const flow = r.pick(['/invitations/accept', '/api/onboarding/complete', '/api/team/join'])
    const [param, code] = [r.pick(['role', 'grant_scope', 'member_tier']), `inv-${hex(r, 10)}`]
    const w = { origin, actorPersona: attacker, requestHeaders: { authorization: tok } }
    const x: Record<string, Fx> = {
      base: asmEx(w, 'base', 10, 'GET', target),
      ctl: { ...asmEx(w, 'ctl', 20, 'POST', flow), requestJson: { code } },
      step: { ...asmEx(w, 'step', 30, 'POST', flow), status: 200, responseJson: { ok: true } },
      read: { ...asmEx(w, 'read', 40, 'GET', target), status: 200, responseJson: { plan: code } },
    }
    x.step = { ...x.step!, requestJson: { code, [param]: 'admin' } }
    asmHdrs(x)
    const ids = {
      baselineExchangeId: 'base',
      transitionExchangeId: 'step',
      readbackExchangeId: 'read',
    }
    const claim = { ...ids, controlExchangeId: 'ctl', attackerPrincipal: attacker }
    return { x, claim: { ...claim, flawedParameter: param } }
  },
  run: ({ x, claim }) => {
    // C60-S6C / C60-S6E: record each JSON body (both planes) as raw wire text too; a pre-parsed-only body is lossy
    // (never credits), and auth_state_machine rejects a graph holding one as a host gap.
    const wire = (e: Fx): Fx => ({
      ...e,
      ...(e.requestJson === undefined ? {} : { requestBody: JSON.stringify(e.requestJson) }),
      ...(e.responseJson === undefined ? {} : { responseBody: JSON.stringify(e.responseJson) }),
    })
    const exchanges = Object.values(x)
      .map(wire)
      .sort((a, b) => a.seq - b.seq)
    const graph = KI.buildEvidenceFactGraph({ exchanges })
    return ASM.evaluateAuthStateMachineOracle({ graph, claim })
  },
  solo: ['tp_rotated_session_cookie'],
  fp_baseline_already_authorized: set(() => kv('x.base.status', 200, 'x.base.responseJson', {})),
  fp_flow_open_without_parameter: set(() => kv('x.ctl.status', 200, 'x.ctl.responseJson', {})),
  fp_control_carries_parameter: set(({ x: { step: t } }) => {
    return kv('x.ctl.requestJson', t!.requestJson, 'x.ctl.pathAndQuery', t!.pathAndQuery)
  }),
  fp_transition_refused: set(() => kv('x.step.status', 403, 'x.step.responseJson', DENY)),
  fp_readback_still_denied: set(() => kv('x.read.status', 403, 'x.read.responseJson', DENY)),
  fp_readback_other_resource: set(() => kv('x.read.pathAndQuery', '/api/me')),
  fp_transition_lacks_parameter: set(({ x: { ctl: c } }) => {
    return kv('x.step.requestJson', c!.requestJson, 'x.step.pathAndQuery', c!.pathAndQuery)
  }),
  fp_owner_promoted_attacker_first: set((p, r) => {
    const who = p.claim.attackerPrincipal
    const path = `/api/members/${who}/role`
    const as = { actorPersona: `owner-${alpha(r, 4)}`, requestHeaders: bearer(r, 'own') }
    const body = { requestJson: { member: who, role: 'admin' }, responseJson: { ok: true } }
    const at = { ...as, ...body, exchangeId: 'promote', pathAndQuery: path, status: 200 }
    return kv('x.promote', extraEx(p, 'ctl', -1, at))
  }),
  fp_foreign_activity_in_window: set((p, r) => {
    const as = { actorPersona: `peer-${alpha(r, 4)}`, requestHeaders: bearer(r, 'peer') }
    return kv('x.foreign', extraEx(p, 'read', 1, { ...as, exchangeId: 'foreign' }))
  }),
  fp_unattested_credential_swap: set((_, r) => kv('x.read.requestHeaders', bearer(r, 'adm'))),
  // BH51: a not-found baseline is an absent object (self-service create-then-read), never a denied delta.
  fp_baseline_absent_404: set(() => kv('x.base.status', 404)),
  tp_mixed_case_header_names: set(() => kv('x.*.requestHeaders', ucFirst)),
  tp_per_step_request_ids: set((_, r) => everyHeader('x-request-id', k => `${k}-${alpha(r, 9)}`)),
  tp_uniform_client_headers: set(() => everyHeader('user-agent', () => 'qa-client/1.0')),
  tp_nested_json_request: set(() => kv('x.ctl.requestJson', nest, 'x.step.requestJson', nest)),
  tp_sparse_seq_numbers: set(() => kv('x.*.seq', (s: number) => s * 7 + 3)),
  tp_recon_read_in_window: set(p => {
    return kv('x.recon', extraEx(p, 'read', 2, { exchangeId: 'recon', pathAndQuery: '/api/me' }))
  }),
  tp_readback_204_no_body: set(() => kv('x.read.status', 204, 'x.read.responseJson', undefined)),
  tp_transition_302: set(() => kv('x.step.status', 302, 'x.step.responseJson', undefined)),
  tp_rotated_session_cookie: set((_, r) => {
    const sid = `rot-${entropic(r, 20)}`
    const minted = { 'set-cookie': `sid=${sid}; HttpOnly` }
    return kv('x.step.responseHeaders', minted, 'x.read.requestHeaders', { cookie: `sid=${sid}` })
  }),
  tp_parameter_in_query: set(({ x, claim: { flawedParameter: f } }) => {
    const { [f]: v, ...rest } = x.step!.requestJson as Obj
    return kv('x.step.requestJson', rest, 'x.step.pathAndQuery', append(`?${f}=${v}`))
  }),
  tp_accept_header_on_readback_only: set(() => kv('x.read.requestHeaders.accept', '*/*')),
})

// ---- timing_dose: interleaved sleep-dose trials, linear latency response ------------------------
type Shape = 'linear' | 'flat' | 'creep' | 'clamped' | 'step' | 'amplified'
/** `order`: dose index per trial position; `jitter`: per-position latency noise (ms). */
type TdDose = { mechanism: string; doses: number[]; order: number[]; jitter: number[] }
type TdP = TdDose & { base: number; scale: number; shape: Shape; seq0: number; rev: boolean }
/** A schedule with period k (2..7) is rejected by design as non-interleaved: never emit one. */
const periodic = (o: readonly number[]): boolean =>
  [2, 3, 4, 5, 6, 7].some(k => k < o.length && o.every((d, i) => i < k || d === o[i - k]))
const rounds = (r: Rng, n: number): number[] => {
  const o = Array.from({ length: n }, () => r.shuffle([0, 1, 2])).flat()
  return periodic(o) ? rounds(r, n) : o
}
const jitters = (r: Rng, n: number) => Array.from({ length: n }, () => r.int(1, 25))
const latency = (p: TdP, d: number, i: number): number => {
  const [lin, low] = [d * 1000 * p.scale, Math.min(d, p.doses[1]!) * 1000]
  const by = { linear: lin, flat: 0, creep: i * 400, amplified: lin * 6, clamped: low }
  return p.base + { ...by, step: d > 0 ? 2_500 : 0 }[p.shape] + p.jitter[i]!
}
const SLEEPS = ['pg_sleep', 'mysql_sleep', 'mssql_waitfor_delay', 'shell_sleep', 'server_js_sleep']
const DOSES = ['0 2 4', '0 1 3', '0 1 2', '0 0.5 1.5']
export const timingDose = spec<TdP>('timing_dose', {
  gen: r => {
    const [doses, n] = [r.pick(DOSES).split(' ').map(Number), r.int(6, 8)]
    const [order, jitter, mechanism] = [rounds(r, n), jitters(r, 3 * n), r.pick(SLEEPS)]
    const [base, scale] = [r.int(30, 200), r.pick([0.95, 0.97, 1, 1.03])]
    return { mechanism, doses, order, jitter, base, scale, shape: 'linear', seq0: 1, rev: false }
  },
  run: p => {
    const trials = p.order.map((di, i) => {
      const d = p.doses[di]!
      return {
        seq: p.seq0 + i,
        doseSeconds: d,
        latencyMs: latency(p, d, i),
        carrierArgs: [`1' OR pg_sleep(${d}) --`],
        ...{ completed: true, status: 200, trialDeadlineMs: 60_000 },
      }
    })
    if (p.rev) trials.reverse()
    return TD.evaluateTimingDose({ mechanism: p.mechanism, baselineCarrier: '1', trials })
  },
  fp_cpu_bound_mechanism: set((_, r) => {
    return { mechanism: r.pick(['heavy_query', 'regex_backtracking', 'hash_iteration']) }
  }),
  fp_unrecognised_delay_mechanism: set(() => ({ mechanism: 'client_side_throttle' })),
  fp_dose_insensitive_latency: set(() => ({ shape: 'flat' })),
  fp_warmup_creep_only: set(() => ({ shape: 'creep' })),
  fp_clamped_documented_wait: set(() => ({ shape: 'clamped' })),
  fp_cache_miss_step_function: set(() => ({ shape: 'step' })),
  fp_per_item_amplified_work: set(() => ({ shape: 'amplified' })),
  fp_round_robin_schedule: set(p => ({ order: p.order.map((_, i) => i % 3) })),
  fp_two_level_step: set(p => ({ doses: [0, p.doses[2], p.doses[2]], shape: 'step' })),
  tp_reversed_trial_array: set(() => ({ rev: true })),
  tp_seq_offset: set((_, r) => ({ seq0: r.int(1_000, 90_000) })),
  tp_mechanism_case_and_padding: set(p => ({ mechanism: ` ${p.mechanism.toUpperCase()} ` })),
  tp_fractional_latency: set(() => ({ base: (b: number) => b + 0.37 })),
  tp_slow_base_latency: set(() => ({ base: (b: number) => b + 900 })),
  tp_extra_rounds: set((p, r) => {
    const more = rounds(r, 2)
    return { order: [...p.order, ...more], jitter: [...p.jitter, ...jitters(r, more.length)] }
  }),
  tp_alternate_linear_sleep: set((p, r) => {
    return { mechanism: r.pick(SLEEPS.filter(m => m !== p.mechanism)) }
  }),
  tp_slope_variance: set((_, r) => ({ scale: r.pick([0.85, 1.2]) })),
  tp_gradual_baseline_creep: set(() => ({ jitter: (j: number[]) => j.map((v, i) => v + i * 30) })),
})

// ---- signed_url_upload_policy: anonymous mint of an unbounded write URL -------------------------
type SuUrl = { gcs: boolean; bucket: string; key: string; nowMs: number; signedAgo: number }
type SuSig = { expires: number; signed: string[]; sig: string; query: string; reorder: boolean }
type SuMint = { method: string | null; persona: string; privileged: boolean; unbounded: boolean }
type SuP0 = SuMint & { allowed: string[] }
/** `envelope: null` = the URL is only in a `Location` header. */
type SuRes = { status: number; ct: string | null; rs: Hdrs; envelope: 'flat' | 'nested' | null }
type SuP = SuUrl & SuSig & SuP0 & SuRes & { extra: Obj; minted: Hdrs | null; reflect: boolean }
const isoBasic = (ms: number) => new Date(ms).toISOString().replace(/[-:]|\.\d{3}/g, '')
const S3 = 's3.us-east-1.amazonaws.com'
const suUrl = (p: SuP): string => {
  const [pre, alg] = p.gcs ? ['X-Goog', 'GOOG4-RSA-SHA256'] : ['X-Amz', 'AWS4-HMAC-SHA256']
  const host = p.gcs ? `storage.googleapis.com/${p.bucket}` : `${p.bucket}.${S3}`
  const at = [`Algorithm=${alg}`, `Date=${isoBasic(p.nowMs - p.signedAgo * 1000)}`]
  const q = [...at, `Expires=${p.expires}`, `SignedHeaders=${p.signed.join('%3B')}`]
  const all = [...q, `Signature=${p.sig}`].map(kv => `${pre}-${kv}`)
  return `https://${host}/${p.key}?${(p.reorder ? all.reverse() : all).join('&')}${p.query}`
}
const ANON_WIRE = { authenticated: false, source: 'none', sources: [], personaHandle: null }
const NO_VAULT = { session: null, vaultHeaderNames: [], vaultCookieNames: [], jarCookieNames: [] }
/** Authenticated mint wire: only the declared persona's own vault credentials were transmitted. */
const suVaultWire = (persona: string) => {
  const vault = { source: 'persona_vault', sources: ['persona_vault'], personaHandle: persona }
  return { ...NO_VAULT, authenticated: true, ...vault, vaultHeaderNames: ['authorization'] }
}
const PRESIGN = { handlerFile: 'src/app/api/uploads/presign/route.ts', handlerSymbol: 'POST' }
export const signedUrlUpload = spec<SuP>('signed_url_upload_policy', {
  gen: r => {
    const [bucket, key] = [`qa-uploads-${alpha(r, 5)}`, `user/${hex(r, 8)}/file.bin`]
    const nowMs = Date.UTC(2026, r.int(0, 11), r.int(1, 28), r.int(0, 23), r.int(0, 59))
    const url = { gcs: r.bool(), bucket, key, nowMs, signedAgo: r.int(5, 240) }
    const sig = { expires: r.pick([300, 900, 3600]), signed: ['host', 'content-type'] }
    const mint = { method: 'PUT', persona: 'anon', privileged: false, unbounded: true }
    const scope = { allowed: [bucket], query: '' }
    const res = { status: 200, ct: 'application/json', rs: {}, envelope: 'flat' as const }
    const rest = { sig: entropic(r, 64), reorder: false, extra: {}, minted: null, reflect: false }
    return { ...url, ...sig, ...mint, ...scope, ...res, ...rest }
  },
  run: p => {
    const [mintedUrl, nested] = [suUrl(p), p.envelope === 'nested']
    const at = nested ? { data: { upload: { url: mintedUrl } } } : { uploadUrl: mintedUrl }
    const rawResponseBody = JSON.stringify({ ...(p.envelope ? at : { ok: true }), ...p.extra })
    const rs = { ...p.rs, ...(p.envelope ? {} : { location: mintedUrl }) }
    const body = { filename: 'report.pdf', ...(p.reflect ? { url: mintedUrl } : {}) }
    const [anon, hostWitness] = [p.persona === 'anon', HW.createHostVerifiedExchangeWitness('s')]
    // Host-attested privilege is the sole authority; persona names carry no privilege semantics.
    const privilege = anon ? 'anon' : p.privileged ? 'privileged' : 'unprivileged'
    const who = { persona: p.persona, personaPrivilege: privilege } as const
    const io = { requestBody: JSON.stringify(body), requestHeaders: JH, contentType: p.ct }
    const out = { rawResponseBody, responseHeaders: rs, mintedHeaders: p.minted }
    const wireCredentialProvenance = anon ? { ...ANON_WIRE, ...NO_VAULT } : suVaultWire(p.persona)
    const wire = { wireCredentialProvenance }
    const exchange = { hostWitness, status: p.status, ...who, ...wire, ...io, ...out, mintedUrl }
    const minted = { ...exchange, mintedMethod: p.method }
    const policy = { missingSizeBoundInSource: p.unbounded, allowedBuckets: p.allowed }
    const handler = { ...PRESIGN, ...policy, unauthenticatedMint: anon }
    return SU.evaluateSignedUrlUploadPolicy({ handler, exchange: minted, nowMs: p.nowMs })
  },
  fp_size_bound_checked_in_source: set(() => ({ unbounded: false })),
  fp_signed_length_range_header: set(p => {
    return { signed: [...p.signed, p.gcs ? 'x-goog-content-length-range' : 'content-md5'] }
  }),
  fp_minted_content_length_header: set(() => ({ minted: { 'Content-Length': '1048576' } })),
  fp_size_bound_query_param: set(() => ({ query: '&x-upload-content-length=1048576' })),
  fp_mint_refused: set((_, r) => ({ status: r.pick([400, 401, 403, 413, 415]) })),
  fp_html_error_page: set(() => ({ ct: 'text/html' })),
  fp_expired_url: set(p => ({ signedAgo: p.expires + 60 })),
  fp_readonly_get_url: set(() => ({ method: 'GET', signed: ['host'] })),
  fp_bucket_outside_allowlist: set(() => ({ allowed: ['qa-other-bucket'] })),
  fp_url_reflected_from_request: set(() => ({ reflect: true })),
  fp_privileged_caller: set((_, r) => ({ persona: `user-${alpha(r, 4)}`, privileged: true })),
  fp_placeholder_signature: set(() => ({ sig: '0'.repeat(64) })),
  fp_excessive_expiry: set(() => ({ expires: 604_801 })),
  tp_signature_first_param_order: set(() => ({ reorder: true })),
  tp_sdk_extra_query_param: set(p => ({ query: p.gcs ? '&uploadType=media' : '&x-id=PutObject' })),
  tp_nested_response_envelope: set(() => ({ envelope: 'nested' })),
  tp_charset_content_type: set(() => ({ ct: 'application/json; charset=utf-8' })),
  tp_content_type_header_only: set(() => ({ ct: null, rs: merge(MIXED) })),
  tp_lowercase_method: set(() => ({ method: 'put' })),
  tp_location_header_only: set(() => ({ envelope: null })),
  tp_extra_response_metadata: set(p => ({ extra: merge({ ttl: p.expires, objectKey: p.key }) })),
  tp_authenticated_member_mint: set((_, r) => ({ persona: `user-${alpha(r, 4)}` })),
  tp_max_week_expiry: set(() => ({ expires: 604_800 })),
  tp_sibling_download_descriptor: set(() => ({ extra: merge({ download: { method: 'GET' } }) })),
})

// ---- verifyReceipt arms shared by auth_bypass + missing_authentication --------------------------
type Entry = PR.ReceiptTranscriptEntry
type Who = { handle: string | null; role: string | null; auth: string }
type RxReq = { path: string; method: string; rq: Hdrs; who: Who }
/** `wire`: broker-observed wire credential provenance (names only) of an authenticated arm. */
export type RxArm = RxReq & {
  status: number
  body: string
  rs: Hdrs
  /** The request body text (absent: none was sent). */
  sent?: string
  wire?: Entry['wireCredentialProvenance']
}
const ANON: Who = { handle: null, role: null, auth: 'unknown' }
const RX_ORIGIN = 'http://127.0.0.1:4410'
/** Every fuzzed body is a JSON object or empty (redirect / no-content arms). */
const json = (body: string): Obj => (body ? { json: JSON.parse(body) as unknown } : {})
const rxEntry = (exchangeId: string, arm: Entry['step']['arm'], seq: number, a: RxArm): Entry => {
  const actor = { ...a.who, tenant: null, sameSite: null }
  const req = { id: exchangeId, arm, method: a.method, route: a.path.split('?')[0]!, actor }
  const res = { status: a.status, body: a.body, requestHeaders: a.rq, responseHeaders: a.rs }
  const sent = a.sent === undefined ? {} : { requestBody: a.sent }
  const step = { ...req, pathAndQuery: a.path, ...sent, ...res, ...json(a.body) } as Entry['step']
  const wire = a.wire ? { wireCredentialProvenance: a.wire } : {}
  return { exchangeId, seq, origin: RX_ORIGIN, step, ...wire }
}
const rxArm = (path: string, status: number, body: string, o: Partial<RxArm> = {}): RxArm => {
  return { status, path, body, rs: {}, method: 'GET', who: ANON, ...o, rq: { ...o.rq } }
}
/** `owned`: the owner's seed write and read-back, recorded and cited before both arms (`[]`: none). */
type RxP = { owned: RxArm[]; ctrl: RxArm; probe: RxArm; extra: RxArm[] } & {
  probeFirst: boolean
  vulnClass: string
}
const CLAIMS: Record<string, string> = {
  auth_bypass: 'Forged proxy identity header bypassed the login gate and returned settings.',
  missing_authentication: 'Anonymous caller created a document.',
}
/** The signed-out reads the host sends after an anonymous create, refused: its own path and the control's object. */
const visitorReads = (p: RxP): readonly RxArm[] => {
  if (p.vulnClass !== 'missing_authentication') return []
  const id = /"id":"?([^",}]+)/.exec(p.ctrl.body)?.[1]
  const paths = id === undefined ? [p.ctrl.path] : [p.ctrl.path, `${p.ctrl.path}/${id}`]
  return paths.map(path => rxArm(path, 401, '{"error":"Unauthorized"}'))
}
const rxRun = (p: RxP) => {
  const n = p.owned.length
  const owned = p.owned.map((a, i) => rxEntry(`rx-o${i}`, 'setup', 1 + i, a))
  const c = rxEntry('rx-ctl', 'control', n + (p.probeFirst ? 2 : 1), p.ctrl)
  const pr = rxEntry('rx-prb', 'probe', n + (p.probeFirst ? 1 : 2), p.probe)
  const extra = [...p.extra, ...visitorReads(p)].map((a, i) =>
    rxEntry(`rx-x${i}`, 'probe', n + 3 + i, a),
  )
  const entries = [...owned, c, pr, ...extra]
  const target = { origin: RX_ORIGIN, method: p.probe.method, pathAndQuery: p.probe.path }
  const exchangeIds = [...owned, c, pr].map(e => e.exchangeId)
  const ids = { exchangeIds, browserTraceIds: [], oobEventIds: [] }
  const receipt = { vulnClass: p.vulnClass, target, ...ids, claimedDelta: CLAIMS[p.vulnClass]! }
  const v = PR.verifyReceipt(receipt, { entries })
  return { ...v, rejectedBy: (v.evidence as { rejectedBy?: unknown } | undefined)?.rejectedBy }
}
const login307 = (route: string) => merge({ status: 307, body: '', rs: toLogin(route) })
const sameRouteRedirect = (status: number): Mut<RxP> =>
  set(p => ({ ctrl: merge({ status, body: '', rs: { location: `${p.probe.path}/` } }) }))

// ---- auth_bypass (+ control legitimacy): denied anonymous control vs forged-identity 2xx probe --
export const authBypass = spec<RxP>('auth_bypass', {
  gen: r => {
    const route = r.pick(['/api/admin/settings', '/api/admin/audit-config', '/internal/ops/config'])
    const owner = `${alpha(r, 6)}@tenant-a.example`
    const label = `set-7${hex(r, 10)}`
    const body = JSON.stringify({ settings: { days: r.int(7, 365), owner, sso: r.bool(), label } })
    const ctrl = rxArm(route, 401, '{"error":"auth"}')
    const probe = rxArm(route, 200, body, { rq: { 'x-forwarded-user': 'qa' } })
    const who = { handle: `owner-${alpha(r, 4)}`, role: 'owner', auth: 'bearer' }
    const as = { who, rq: { ...JH, authorization: `Bearer own-${hex(r, 24)}` } }
    const seed = { ...rxArm('/api/labels', 201, '{"saved":true}', as), method: 'POST' }
    const owned = [{ ...seed, sent: JSON.stringify({ label }) }, rxArm(route, 200, body, as)]
    return { owned, ctrl, probe, extra: [], probeFirst: false, vulnClass: 'auth_bypass' }
  },
  run: rxRun,
  solo: ['tp_anon_307_login_control'],
  fp_trailing_slash_301_control: sameRouteRedirect(301),
  fp_trailing_slash_302_control: sameRouteRedirect(302),
  fp_both_arms_login_redirect: set(p => fan(['ctrl', 'probe'], '', login307(p.probe.path))),
  fp_identical_bodies: set(p => ({ 'ctrl.body': p.probe.body, 'ctrl.status': 200 })),
  fp_bare_anon_ablation_2xx: set(p => ({ extra: [{ ...p.probe, rq: {} }] })),
  fp_probe_session_cookie: set(() => ({ 'probe.rq.cookie': 'sid=qa-session-0f9e8d7c6b5a' })),
  fp_probe_standard_login_persona: set((_, r) => {
    const who = { handle: `admin-${alpha(r, 4)}`, role: 'admin', auth: 'bearer' }
    return { 'probe.who': who, 'probe.rq.authorization': `Bearer adm-${hex(r, 24)}` }
  }),
  fp_control_synthetic_invalid_credential: set((_, r) => {
    return { 'ctrl.rq.authorization': `Bearer kovo-synth-invalid-${hex(r, 12)}` }
  }),
  fp_control_extra_query_key: set(() => ({ 'ctrl.path': append('?foo=1') })),
  fp_control_other_route: set(() => ({ 'ctrl.path': '/api/admin/other' })),
  fp_probe_ack_stub: set(() => ({ 'probe.body': '{"ok":true,"status":"queued"}' })),
  tp_anon_307_login_control: set(p => ({ ctrl: login307(p.probe.path) })),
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

// ---- missing_authentication: anonymous create where an authenticated sibling is guarded ---------
const docBody = (id: unknown) => JSON.stringify({ id, type: 'BYTES_64' })
const both = (p: RxP, f: (a: RxArm) => Partial<RxArm>) => {
  return { ctrl: merge(f(p.ctrl)), probe: merge(f(p.probe)) }
}
const SID = 'sid=qa-session-0f9e8d7c6b5a'
const vaultWire = (personaHandle: string): NonNullable<RxArm['wire']> => ({
  ...{ authenticated: true, source: 'persona_vault', sources: ['persona_vault'], personaHandle },
  ...{ session: null, headerNames: ['authorization'], vaultHeaderNames: ['authorization'] },
  ...{ cookieNames: [], vaultCookieNames: [], jarCookieNames: [], callerAuthHeaderNames: [] },
  authMutated: false,
})
export const missingAuthentication = spec<RxP>('missing_authentication', {
  gen: r => {
    const ns = r.pick(['/api/files', '/api/docs', '/api/v1/reports'])
    const [route, sib] = r.shuffle([`${ns}/upload`, `${ns}/import`, `${ns}/presigned-post-url`])
    const [post, tok] = [{ method: 'POST', rq: JH }, `Bearer tok-${entropic(r, 24)}`]
    const alice = { handle: `alice-${alpha(r, 4)}`, role: 'owner', auth: 'bearer' }
    const as = { ...post, who: alice, rq: { ...JH, authorization: tok } }
    const ctrl = rxArm(route!, 200, docBody(`doc_${hex(r, 8)}`), as)
    const probe = rxArm(route!, 200, docBody(`doc_${hex(r, 8)}`), post)
    const guard = rxArm(sib!, 401, '{"error":"Unauthorized"}', post)
    // The guard's exact request replayed with persona-vault credentials is served 2xx: the 401 is auth-dependent.
    const witness = rxArm(sib!, 200, docBody(`doc_${hex(r, 8)}`), {
      ...as,
      wire: vaultWire(alice.handle),
    })
    const extra = [guard, witness]
    return {
      ...{ owned: [], ctrl, probe, extra },
      ...{ probeFirst: false, vulnClass: 'missing_authentication' },
    }
  },
  run: rxRun,
  fp_no_guarded_sibling: set(() => ({ extra: [] })),
  fp_sibling_also_public: set(() => ({ 'extra.0.status': 200 })),
  fp_guard_blocks_authenticated_too: set(() => ({
    'extra.0.status': 403,
    'extra.1.status': 403,
    'extra.1.body': '{"error":"Forbidden"}',
  })),
  fp_identical_resource_ids: set(p => ({ 'probe.body': p.ctrl.body })),
  fp_ack_without_resource: set(() => ({ 'probe.body': '{"ok":true}' })),
  fp_probe_denied: set(() => ({ 'probe.status': 401, 'probe.body': '{"error":"Unauthorized"}' })),
  fp_probe_soft_denied: set(() => ({ 'probe.body': '{"error":"login required"}' })),
  fp_probe_carries_cookie: set(() => ({ 'probe.rq.cookie': SID })),
  fp_anonymous_control: set(() => ({ 'ctrl.who': ANON, 'ctrl.rq': JH })),
  fp_read_only_method: set(p => both(p, () => ({ method: 'GET' }))),
  fp_control_other_route: set(p => ({ 'ctrl.path': p.extra[0]!.path })),
  fp_public_share_intake: set(p => both(p, a => ({ path: a.path.replace(/\/[^/]+$/, '/share') }))),
  fp_session_issuing_probe: set(() => ({ 'probe.rs': { 'set-cookie': SID } })),
  fp_anonymous_account_signup: set(p => {
    const ids = { 'probe.body': '{"id":"usr_2"}', 'ctrl.body': '{"id":"usr_1"}' }
    const guard = { 'extra.0.path': '/api/auth/me', ...ids }
    return { ...both(p, () => ({ path: '/api/auth/signup' })), ...guard }
  }),
  tp_mixed_case_transport_headers: set(p => {
    const t = { 'Content-Type': 'application/json', 'User-Agent': 'qa-client', Accept: '*/*' }
    return { 'ctrl.rq': { ...t, authorization: p.ctrl.rq.authorization }, 'probe.rq': t }
  }),
  tp_nested_id_envelope: set(() => fan(['ctrl', 'probe'], 'body', (b: string) => `{"data":${b}}`)),
  tp_created_201: set(() => fan(['ctrl', 'probe'], 'status', 201)),
  tp_guard_403: set(() => ({ 'extra.0.status': 403 })),
  tp_probe_first: set(() => ({ probeFirst: true })),
  tp_cookie_session_control: set((p, r) => {
    const rq = { ...JH, cookie: `sid=${entropic(r, 24)}` }
    return { 'ctrl.rq': rq, 'ctrl.who': { ...p.ctrl.who, auth: 'cookie' } }
  }),
  tp_numeric_ids: set((_, r) => {
    return { 'ctrl.body': docBody(r.int(10, 4999)), 'probe.body': docBody(r.int(5000, 9999)) }
  }),
  tp_probe_traceparent_header: set((_, r) => {
    return { 'probe.rq.traceparent': `00-${hex(r, 32)}-${hex(r, 16)}-01` }
  }),
  tp_guard_login_redirect: set(p => ({ 'extra.0': login307(p.extra[0]!.path) })),
})
