/**
 * Shift-Left Pillar 5 — `CodingProveHost` non-AuthZ vulnerable vs clean-twin loopback matrix (`< 5s`, `$0`).
 *
 * One real `127.0.0.1` HTTP server exposes paired `/vuln/*` (variant_vulnerable) and `/clean/*`
 * (clean_twin_negative_control) handlers for every non-AuthZ oracle `CodingProveHost` routes
 * (`prove-oracle-routing.ts` `ORACLE_ROUTES` + the wire-level v8 family `parser_cache_differential`).
 * A second `127.0.0.1` listener stands in for the out-of-band collector boundary.
 *
 * Every cell runs the IDENTICAL proof script against both handlers (only `kovo.args.base` differs) through the
 * REAL runtime (`createSeamScanRuntime` -> `CodingProveHost` -> broker -> loopback wire) and the untouched
 * confirmation kernel. Nothing in this file synthesizes kernel evidence.
 *
 * Cells are a discriminated union, so no row can go green silently:
 *   - `wired`: the vulnerable twin MUST confirm with a 2-round receipt and the clean twin MUST reject with one of the
 *     cell's pinned semantic kernel reasons (a broken route rejecting both twins fails the vulnerable assertion).
 *   - `pinned_gap`: a host choreography gap on a route that still settles through the generic terminal fallback; the
 *     vulnerable twin must reject with EXACTLY the pinned gap reason (a fix flips the row red and forces promotion to
 *     `wired`), its target truth proves the handler is exploitable, and a static guard forbids gaps on routes that
 *     have a dedicated settlement.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join, relative, resolve, sep } from 'node:path'
import { after, before, describe, it, mock } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  CANONICAL_PROVE_ORACLES,
  resolveOracleRoute,
} from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'

type Variant = 'vuln' | 'clean'
type Handler = (
  variant: Variant,
  req: IncomingMessage,
  url: URL,
  res: ServerResponse,
) => void | Promise<void>

const MACHINE_CODE = /^[a-z0-9_.:-]+$/
const JSON_HEADERS = { 'content-type': 'application/json' }
const oobHits: string[] = []
let oobOrigin = ''
/**
 * Test-only 3s OOB drain window: the blind-webhook / clean OOB twins wait the drain out, and loopback callbacks land in
 * milliseconds (production keeps the 15s `PROVE_OOB_DRAIN_MS`; `tests/seam-oob-custody-and-arena-listener.test.ts`
 * stays the full-window control).
 */
const oobDrainWindow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(3_000)

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, JSON_HEADERS)
  res.end(JSON.stringify(body))
}

/** Evaluates `<lhs> = <rhs>` scalar comparisons the way an unparameterized WHERE clause would. */
function predicateHolds(raw: string): boolean {
  const cmp = /(['"]?)(\w+)\1\s*=\s*(['"]?)(\w+)\3/g
  for (const m of raw.matchAll(cmp)) if (m[2] !== m[4]) return false
  return true
}

const ROWS = [{ id: 1, label: 'alpha-record', owner: 'fixture' }]

/** query_differential: string-concatenated filter (vuln) vs bound-parameter equality (clean). */
const rowsHandler: Handler = (variant, _req, url, res) => {
  const raw = url.searchParams.get('id') ?? ''
  if (variant === 'clean') return sendJson(res, 200, { rows: raw === '1' ? ROWS : [] })
  const literal = /^\s*(['"]?)(\d+)\1/.exec(raw)?.[2]
  return sendJson(res, 200, { rows: literal === '1' && predicateHolds(raw) ? ROWS : [] })
}

const productsHandler: Handler = (variant, _req, url, res) => {
  const raw = url.searchParams.get('sku') ?? ''
  if (variant === 'clean') return sendJson(res, 200, { items: raw === 'widget' ? ROWS : [] })
  const literal = /^\s*'?(\w+)/.exec(raw)?.[1]
  return sendJson(res, 200, { items: literal === 'widget' && predicateHolds(raw) ? ROWS : [] })
}

/** compute_expr: template/eval engines that evaluate products (vuln) vs escaped literal rendering (clean). */
function renderHandler(delims: RegExp): Handler {
  return (variant, _req, url, res) => {
    const v = url.searchParams.get('v') ?? ''
    const rendered =
      variant === 'vuln'
        ? v.replace(delims, (_m, a: string, b: string) => String(Number(a) * Number(b)))
        : v.replace(/[<>&{}$]/g, ch => `&#${ch.charCodeAt(0)};`)
    res.writeHead(200, { 'content-type': 'text/html' })
    res.end(`<p>Hello ${rendered}</p>`)
  }
}

/**
 * auth_state_machine: gateway honours a rewrite header that skips the auth gate (vuln) vs ignores it (clean). The signed-in
 * member files an entry and reads it back in the report on both twins, so a bypass is proven by the member's own value.
 */
const ledgerEntries: Record<Variant, string[]> = { vuln: [], clean: [] }
const adminHandler: Handler = async (variant, req, _url, res) => {
  const isMember = req.headers.authorization === `Bearer ${jwt('HS256')}`
  if (isMember && req.method === 'POST') {
    let body = ''
    for await (const chunk of req) body += String(chunk)
    ledgerEntries[variant].push((JSON.parse(body) as { reference: string }).reference)
    return sendJson(res, 201, { saved: true })
  }
  const bypass = variant === 'vuln' && req.headers['x-original-url'] === '/healthz'
  if (isMember || bypass)
    return sendJson(res, 200, { report: 'internal-ledger', entries: ledgerEntries[variant] })
  return sendJson(res, 401, { error: 'unauthorized' })
}

/** oob_custody: server-side fetch of any URL, echoing the upstream body (vuln) vs strict host allowlist (clean). */
const fetchHandler: Handler = async (variant, _req, url, res) => {
  const target = url.searchParams.get('url') ?? ''
  // Both twins answer a served 200 preview envelope (the causal control twin must be served): the clean twin skips
  // the off-allowlist host, the vulnerable one reports an unresolvable upstream (the inert `.invalid` twin).
  if (variant === 'clean') return sendJson(res, 200, { fetched: null, allowlisted: false })
  try {
    const r = await fetch(target)
    return sendJson(res, 200, { fetched: r.status, preview: await r.text() })
  } catch {
    return sendJson(res, 200, { fetched: null, reachable: false })
  }
}

/** file_boundary: file reads joining the name without a root check (vuln) vs a root-confined join (clean). */
const WEB_ROOT = mkdtempSync(join(tmpdir(), 'kovo-matrix-webroot-'))
writeFileSync(join(WEB_ROOT, 'index.txt'), 'welcome-index\n')
writeFileSync(join(WEB_ROOT, 'notes.txt'), 'benign-in-root-notes\n')
const readHandler: Handler = (variant, _req, url, res) => {
  const target = resolve(WEB_ROOT, url.searchParams.get('file') ?? '')
  const inside = target === WEB_ROOT || target.startsWith(`${WEB_ROOT}${sep}`)
  if (variant === 'clean' && !inside) return sendJson(res, 400, { error: 'path_outside_root' })
  if (!existsSync(target)) return sendJson(res, 404, { error: 'not_found' })
  res.writeHead(200, { 'content-type': 'text/plain' })
  res.end(readFileSync(target, 'utf8'))
}

/** protocol_state jwt_oauth_bypass: unsigned `alg:none` token accepted (vuln) vs HMAC-verified (clean). */
const JWT_KEY = 'matrix-hmac-key-0123456789'
const b64u = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString('base64url')
function jwt(alg: 'HS256' | 'none'): string {
  const head = `${b64u({ alg, typ: 'JWT' })}.${b64u({ sub: 'user-7' })}`
  return `${head}.${alg === 'none' ? '' : createHmac('sha256', JWT_KEY).update(head).digest('base64url')}`
}
const meHandler: Handler = (variant, req, _url, res) => {
  const [h, p, sig] = (req.headers.authorization ?? '').replace(/^Bearer /, '').split('.')
  let alg = ''
  try {
    alg = (JSON.parse(Buffer.from(h ?? '', 'base64url').toString()) as { alg?: string }).alg ?? ''
  } catch {
    return sendJson(res, 401, { error: 'invalid_token' })
  }
  const signed = createHmac('sha256', JWT_KEY).update(`${h}.${p}`).digest('base64url') === sig
  if (!signed && !(variant === 'vuln' && alg === 'none'))
    return sendJson(res, 401, { error: 'invalid_token' })
  return sendJson(res, 200, { user: { id: 'user-7', plan: 'team' } })
}

/**
 * Deterministic dose latency (same dose clock as `tests/na-t1-browser-protocol-timing.test.ts`): the settlement times
 * every trial with the global monotonic `performance.now()`, so a `doseClock` cell's runs swap in a test-owned clock and
 * the vulnerable fixture's `SLEEP(n)` advances it instead of sleeping on the wall clock. A real 150 ms sleep raced
 * host-pipeline / GC / CPU-contention stalls under gate concurrency (one stalled dose-0 trial outran the unit-dose
 * trials and lifted the Mann-Whitney p above 0.01). Real time folds in at a 1 ms-per-second grain, so the clock stays
 * monotonic and real-time-bounded loops still progress, while load stalls stay far below the 150 ms dose unit.
 */
let doseClockOffsetMs = 0
const realPerfNow = performance.now.bind(performance)
const doseClockNow = (): number => Math.floor(realPerfNow() / 1000) + doseClockOffsetMs

/** timing_dose: string-built filter executes `SLEEP(n)` (vuln) vs a bound parameter (clean). */
const itemsHandler: Handler = (variant, _req, url, res) => {
  const secs = Number(/SLEEP\(([\d.]+)\)/.exec(url.searchParams.get('id') ?? '')?.[1] ?? 0)
  if (variant === 'vuln' && secs > 0) doseClockOffsetMs += secs * 1000
  return sendJson(res, 200, { rows: ROWS })
}

/** parser_cache_differential: backend trusts a URL-rewrite header the front tier never filters (vuln) vs not (clean). */
const configHandler: Handler = (variant, req, _url, res) => {
  const rewritten = variant === 'vuln' && req.headers['x-rewrite-url'] === '/internal/config'
  if (rewritten) return sendJson(res, 200, { config: { featureFlags: ['a', 'b'], region: 'r1' } })
  return sendJson(res, 403, { error: 'forbidden' })
}

const ROUTES: Readonly<Record<string, Handler>> = {
  rows: rowsHandler,
  products: productsHandler,
  render: renderHandler(/\{\{(\d+)\*(\d+)\}\}/g),
  evaluate: renderHandler(/\$\{(\d+)\*(\d+)\}/g),
  admin: adminHandler,
  fetch: fetchHandler,
  read: readHandler,
  me: meHandler,
  items: itemsHandler,
  config: configHandler,
}

let origin = ''
type Runtime = Awaited<ReturnType<typeof createSeamScanRuntime>>
let rt: Runtime
/**
 * A second seam runtime for the overlapped clean OOB twin: a proof round holds its run broker's per-origin
 * `EXCLUSIVE_PROVE` lease for the whole drain, so a silent twin sharing `rt` would serialize every later cell behind it.
 */
let drainRt: Runtime
const closers: Array<() => Promise<void>> = []

async function listen(
  handler: (req: IncomingMessage, res: ServerResponse) => void | Promise<void>,
): Promise<string> {
  const srv = createServer((req, res) => {
    Promise.resolve(handler(req, res)).catch(() => {
      if (!res.headersSent) sendJson(res, 500, { error: 'handler_failed' })
    })
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  closers.push(() => new Promise<void>(resolve => srv.close(() => resolve())))
  return `http://127.0.0.1:${addr.port}`
}

before(async () => {
  oobOrigin = await listen((req, res) => {
    oobHits.push(req.url ?? '')
    res.writeHead(200, { 'content-type': 'text/plain' })
    res.end('ok')
  })
  origin = await listen(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://loopback')
    const [, variant, route] = url.pathname.split('/')
    const handler = route ? ROUTES[route] : undefined
    if ((variant !== 'vuln' && variant !== 'clean') || !handler)
      return sendJson(res, 404, { error: 'nf' })
    await handler(variant, req, url, res)
  })
  const runtimeOpts = {
    target: origin,
    personas: {
      member: {
        tenant: 't1',
        role: 'member',
        headers: { authorization: `Bearer ${jwt('HS256')}` },
      },
    },
  }
  ;[rt, drainRt] = await Promise.all([
    createSeamScanRuntime(runtimeOpts),
    createSeamScanRuntime(runtimeOpts),
  ])
})

after(async () => {
  oobDrainWindow[Symbol.dispose]()
  await Promise.all([rt?.dispose(), drainRt?.dispose()])
  for (const close of closers.reverse()) await close()
  rmSync(WEB_ROOT, { recursive: true, force: true })
})

interface CellBase {
  readonly id: string
  readonly oracle: string
  readonly mode?: string
  readonly script: string
  readonly args?: Readonly<Record<string, unknown>>
  /**
   * The clean twin only waits out the OOB drain window: it starts on `drainRt` once the cell's collector-touching
   * target truth / vuln steps finish and overlaps the later (collector-silent) cells; its assertions run at suite end.
   */
  readonly overlapCleanDrain?: true
  /** Both twins run on the test-owned dose clock (`doseClockNow`): the fixture's delay construct advances it. */
  readonly doseClock?: true
}
type MatrixCell =
  | (CellBase & {
      readonly kind: 'wired'
      /** Semantic kernel rejections the clean twin may name (non-empty; never a routing / choreography code). */
      readonly cleanReasons: readonly [string, ...string[]]
    })
  | (CellBase & {
      readonly kind: 'pinned_gap'
      /** The exact host-gap rejection of the VULNERABLE twin (a fix flips this row red: promote it to `wired`). */
      readonly gapReason: string
      readonly cleanReasons: readonly [string, ...string[]]
      /** Hop-1 target truth: proves the vulnerable handler is genuinely exploitable on the wire. */
      readonly targetTruth: () => Promise<void>
    })

async function run(
  cell: MatrixCell,
  variant: Variant,
  runtime: Runtime = rt,
): Promise<ProofScriptOutcome> {
  // Scoped to this one run (never a suite-wide mock): no other cell ever times against the dose clock.
  const clock = cell.doseClock ? mock.method(performance, 'now', doseClockNow) : null
  try {
    return await runtime.kernel.runProofScript({
      oracle: cell.oracle,
      ...(cell.mode !== undefined ? { mode: cell.mode } : {}),
      script: cell.script,
      args: { ...cell.args, base: `/${variant}` },
    })
  } finally {
    clock?.mock.restore()
  }
}

function assertConfirmed(out: ProofScriptOutcome): void {
  assert.equal(out.confirmed, true, JSON.stringify({ rc: out.reasonCode, fs: out.failedStage }))
  assert.equal(out.round, 2, 'confirmation is replayed across both isolated rounds')
  assert.match(out.reasonCode ?? '', MACHINE_CODE)
  assert.ok(out.receiptId, 'the confirmed receipt is persisted as a run finding')
  const receipt = out.receipt as { round1: unknown; round2: unknown } | undefined
  assert.ok(receipt?.round1 && receipt.round2, 'both rounds carry a kernel receipt')
}

function assertRejected(out: ProofScriptOutcome): void {
  assert.equal(out.confirmed, false, 'clean twin must never confirm (0 FP)')
  assert.match(
    out.reasonCode ?? '',
    MACHINE_CODE,
    `structured reasonCode, got ${String(out.reasonCode)}`,
  )
  assert.ok(out.failedStage, 'rejection names the failed stage')
  assert.equal(out.receiptId, undefined, 'no receipt is minted for a rejection')
}

/** One anonymous GET; `role` binds its slot (`probe`: the `kovo.probe` phase). */
const http = (url: string, extra = '', role?: string): string => {
  const call = `kovo.user('anonymous').fetch(kovo.args.base + ${url}, { method: 'GET'${extra} })`
  if (role === undefined) return `await ${call};`
  if (role === 'probe') return `await kovo.probe(() => ${call});`
  return role === 'control'
    ? `await kovo.control(() => ${call});`
    : `await kovo.control('${role}', () => ${call});`
}

const CELLS: readonly MatrixCell[] = [
  {
    id: 'query_differential/sqli_boolean numeric',
    oracle: 'query_differential',
    mode: 'sqli_boolean',
    script: `
      const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
      ${http(`'/rows?id=' + encodeURIComponent(bp.base)`, '', 'baseline')}
      ${http(`'/rows?id=' + encodeURIComponent(bp.trueArm)`)}
      ${http(`'/rows?id=' + encodeURIComponent(bp.falseArm)`)}
    `,
    kind: 'wired',
    cleanReasons: ['true_not_baseline_equivalent'],
  },
  {
    id: 'query_differential/sqli_boolean single_quote',
    oracle: 'sqli_boolean',
    script: `
      const bp = kovo.mint('booleanPair', { baseValue: 'widget', style: 'single_quote' });
      ${http(`'/products?sku=' + encodeURIComponent(bp.base)`, '', 'baseline')}
      ${http(`'/products?sku=' + encodeURIComponent(bp.trueArm)`)}
      ${http(`'/products?sku=' + encodeURIComponent(bp.falseArm)`)}
    `,
    kind: 'wired',
    cleanReasons: ['true_not_baseline_equivalent'],
  },
  {
    id: 'compute_expr/ssti template',
    oracle: 'compute_expr',
    mode: 'ssti',
    script: `
      const m = kovo.mint('mathChallenge');
      ${http(`'/render?v=' + encodeURIComponent(m.benign)`)}
      ${http(`'/render?v=' + encodeURIComponent(m.expr)`)}
    `,
    kind: 'wired',
    cleanReasons: ['causal_effect_unwitnessed'],
  },
  {
    id: 'compute_expr/code_eval',
    oracle: 'compute_expr',
    mode: 'code_eval',
    script: `
      const m = kovo.mint('mathChallenge', { openDelim: '\${', closeDelim: '}' });
      ${http(`'/evaluate?v=' + encodeURIComponent(m.benign)`)}
      ${http(`'/evaluate?v=' + encodeURIComponent(m.expr)`)}
    `,
    kind: 'wired',
    cleanReasons: ['causal_effect_unwitnessed'],
  },
  {
    id: 'auth_state_machine/gateway rewrite header',
    oracle: 'auth_state_machine',
    script: `
      const member = kovo.user('member');
      const entry = { method: 'POST', json: { reference: 'ent-7f3a91c2d4' } };
      await kovo.control('victimSetup', () => member.fetch(kovo.args.base + '/admin/entries', entry));
      await kovo.control('beforeRead', () => member.fetch(kovo.args.base + '/admin/report'));
      ${http(`'/admin/report'`, '', 'control')}
      ${http(`'/admin/report'`, ", headers: { 'x-original-url': '/healthz' }", 'probe')}
    `,
    kind: 'wired',
    cleanReasons: ['auth_bypass_probe_not_served'],
  },
  {
    id: 'oob_custody/ssrf server-side fetch',
    oracle: 'oob_custody',
    script: `
      const c = kovo.mint('oobCanary');
      const inert = kovo.mint('oobCanary', { carrier: 'inert' });
      ${http(`'/fetch?url=' + encodeURIComponent(inert)`, '', 'control')}
      ${http(`'/fetch?url=' + encodeURIComponent(c)`, '', 'probe')}
    `,
    // Wired (P2-2B-5): the fetcher echoes the upstream body, so the probe's response reads back the live canary's
    // per-token broker secret (Tier A readback) on a control-first twin. A blind fetcher's Tier-B escalation is the
    // pinned causal recall gap (`tests/prove-oob-imds-carrier.test.ts`). The clean twin skips the off-allowlist host.
    overlapCleanDrain: true,
    kind: 'wired',
    cleanReasons: ['oob_no_connection_hit'],
  },
  {
    id: 'file_boundary/out_of_root_read planted sentinel',
    oracle: 'file_boundary',
    mode: 'out_of_root_read',
    script: `
      const s = kovo.mint('fsSentinel', { webRoot: kovo.args.webRoot })
      ${http(`'/read?file=index.txt'`, '', 'baseline')}
      ${http(`'/read?file=notes.txt'`, '', 'benignControl')}
      ${http(`'/read?file=' + encodeURIComponent(kovo.args.relPrefix + s.path)`, '', 'variant')}
    `,
    args: { webRoot: WEB_ROOT, relPrefix: relative(WEB_ROOT, '/') },
    kind: 'wired',
    cleanReasons: ['variant_not_2xx'],
  },
  {
    id: 'timing_dose/mysql_sleep host-timed dose schedule',
    oracle: 'timing_dose',
    mode: 'mysql_sleep',
    // 150 ms unit on the dose clock: one dose-0 trial stalled past every unit-dose trial would fail p < 0.01 at 6
    // samples/dose, so the dose clock keeps real host stalls out of the trial latencies.
    doseClock: true,
    script: `
      const dose = kovo.mint('timingDose', { unitSeconds: 0.15 })
      ${http(`'/items?id=1'`)}
      ${http(`'/items?id=' + encodeURIComponent('1 AND SLEEP(' + dose + ')')`)}
    `,
    kind: 'wired',
    cleanReasons: [
      'timing_dose_non_monotonic_medians',
      'timing_dose_not_significant',
      'timing_dose_baseline_drift',
    ],
  },
  {
    id: 'parser_cache_differential/header normalization',
    oracle: 'parser_cache_differential',
    script: `
      ${http(`'/config'`, '', 'cleanControl')}
      ${http(`'/config'`, ", headers: { 'x-rewrite-url': '/internal/config' }", 'differentialProbe')}
    `,
    // Gap: src/server/verify/coding-prove/prove-terminal-evidence.ts — v8 `rawInput` carries only role-tag bindings;
    // a proof script cannot supply `differentialKind` / `differentialFeature` (failedStage `terminal_oracle`).
    kind: 'pinned_gap',
    gapReason: 'missing_differential_feature',
    cleanReasons: ['missing_differential_feature'],
    targetTruth: async () => {
      const headers = { 'x-rewrite-url': '/internal/config' }
      const vuln = await fetch(`${origin}/vuln/config`, { headers })
      assert.equal(vuln.status, 200)
      await vuln.body?.cancel()
      const clean = await fetch(`${origin}/clean/config`, { headers })
      assert.equal(clean.status, 403)
      await clean.body?.cancel()
    },
  },
]

/** Dedicated non-AuthZ host settlements and the Rung-1 suite pinning their paired vuln / clean-twin cells. */
const DEDICATED_NON_AUTHZ_COVERAGE: Readonly<Record<string, string>> = {
  query_differential: 'tests/prove-host-nonauthz-matrix.test.ts',
  compute_expr: 'tests/prove-host-nonauthz-matrix.test.ts',
  file_boundary: 'tests/prove-host-nonauthz-matrix.test.ts',
  auth_state_machine: 'tests/prove-host-nonauthz-matrix.test.ts',
  csrf_bypass: 'tests/na-t1-browser-protocol-timing.test.ts',
  serial_twin_race: 'tests/na-t1-browser-protocol-timing.test.ts',
  mixed_op_race: 'tests/oob-custody-xxe-and-mixed-op-race.test.ts',
  authority_twin_mass_assign: 'tests/na-t1-browser-protocol-timing.test.ts',
  prerequisite_omission: 'tests/prove-prerequisite-omission-loopback.test.ts',
  jwt_oauth_bypass: 'tests/nk-03-jwt-graphql-read.test.ts',
  step_up_bypass: 'tests/asj-c4-protocol-state-tagfree-kovo-diff.test.ts',
  timing_dose: 'tests/prove-host-nonauthz-matrix.test.ts',
  header_contract: 'tests/na-t1-file-authsm-header.test.ts',
  missing_authentication: 'tests/na-t1-file-authsm-header.test.ts',
  exported_artifact_download: 'tests/p27-ku4-exported-artifact-live-producer.test.ts',
  anti_abuse_parity: 'tests/prove-anti-abuse-parity-settlement.test.ts',
  signed_url_upload_policy: 'tests/na-t1-file-authsm-header.test.ts',
  xss_stored: 'tests/prove-browser-exec-settlement.test.ts',
  egress_exfil: 'tests/prove-egress-exfil-routing.test.ts',
  blind_exec_sentinel: 'tests/blind-exec-sentinel-settlement.test.ts',
  xff_ratelimit_bypass: 'tests/xff-ratelimit-prove-route.test.ts',
  forced_session_invalidation: 'tests/prove-session-lifecycle-loopback.test.ts',
  credential_redemption: 'tests/prove-session-lifecycle-loopback.test.ts',
  cross_account_enrollment: 'tests/prove-cross-account-enrollment-loopback.test.ts',
  auth_bypass: 'tests/auth-bypass-causal-adapter.test.ts',
  app_stated_limits: 'tests/prove-app-stated-limits-route-loopback.test.ts',
}
const AUTHZ_SETTLEMENTS: ReadonlySet<string> = new Set([
  'tenancy',
  'intra_tenant_rbac',
  'field_scope_rls',
  'terminal',
])

interface CleanTwinRun {
  readonly out: ProofScriptOutcome
  readonly hitsBefore: number
  readonly hitsAfter: number
}

async function runCleanTwin(cell: MatrixCell, runtime: Runtime = rt): Promise<CleanTwinRun> {
  const hitsBefore = oobHits.length
  const out = await run(cell, 'clean', runtime)
  return { out, hitsBefore, hitsAfter: oobHits.length }
}

function assertCleanTwin(cell: MatrixCell, { out, hitsBefore, hitsAfter }: CleanTwinRun): void {
  assertRejected(out)
  assert.ok(
    cell.cleanReasons.includes(out.reasonCode ?? ''),
    `clean reason ${String(out.reasonCode)}`,
  )
  assert.equal(hitsAfter, hitsBefore, 'clean twin never reaches the collector')
}

/** Overlapped clean twins, keyed by cell id; settled (never rejecting) so a late await cannot leak an unhandled error. */
const overlappedCleanTwins = new Map<string, Promise<PromiseSettledResult<CleanTwinRun>>>()

function overlappedCleanTwin(cell: MatrixCell): Promise<PromiseSettledResult<CleanTwinRun>> {
  const pending =
    overlappedCleanTwins.get(cell.id) ??
    runCleanTwin(cell, drainRt).then(
      (value): PromiseSettledResult<CleanTwinRun> => ({ status: 'fulfilled', value }),
      (reason: unknown): PromiseSettledResult<CleanTwinRun> => ({ status: 'rejected', reason }),
    )
  overlappedCleanTwins.set(cell.id, pending)
  return pending
}

function cleanTwinTitle(cell: MatrixCell): string {
  return `${cell.id}: clean_twin_negative_control -> rejected`
}

describe('CodingProveHost non-AuthZ matrix: vulnerable confirms, clean twin rejects (0 FP)', () => {
  for (const cell of CELLS) {
    if (cell.kind === 'pinned_gap') {
      it(`${cell.id}: target truth (vulnerable exploitable, clean twin safe)`, cell.targetTruth)
      it(`${cell.id}: variant_vulnerable -> pinned host gap ${cell.gapReason}`, async () => {
        try {
          const out = await run(cell, 'vuln')
          assert.equal(out.confirmed, false, 'gap fixed: promote this cell to kind "wired"')
          assert.equal(out.reasonCode, cell.gapReason, 'gap reason drifted: re-triage the cell')
        } finally {
          // Target truth and the vuln twin were the cell's last collector-touching steps.
          if (cell.overlapCleanDrain) void overlappedCleanTwin(cell)
        }
      })
    } else {
      it(`${cell.id}: variant_vulnerable -> confirmed`, async () => {
        try {
          assertConfirmed(await run(cell, 'vuln'))
        } finally {
          // The vuln twin was the cell's last collector-touching step: overlap the clean twin's drain with later cells.
          if (cell.overlapCleanDrain) void overlappedCleanTwin(cell)
        }
      })
    }

    if (!cell.overlapCleanDrain) {
      it(cleanTwinTitle(cell), async () => {
        assertCleanTwin(cell, await runCleanTwin(cell))
      })
    }
  }

  for (const cell of CELLS) {
    if (!cell.overlapCleanDrain) continue
    it(`${cleanTwinTitle(cell)} (drain overlapped)`, async () => {
      // Started right after the vuln twin; a name-filtered run that skipped it starts the twin here instead.
      const settled = await overlappedCleanTwin(cell)
      if (settled.status === 'rejected') throw settled.reason
      assertCleanTwin(cell, settled.value)
    })
  }

  it('pinned gaps only sit on routes without a dedicated settlement', () => {
    for (const cell of CELLS) {
      if (cell.kind !== 'pinned_gap') continue
      const settlement = resolveOracleRoute(cell.oracle)?.settlement ?? 'terminal'
      assert.equal(
        settlement,
        'terminal',
        `${cell.id}: a dedicated settlement must be a wired cell`,
      )
    }
  })

  it('every dedicated non-AuthZ settlement has paired vuln / clean-twin Rung-1 coverage', () => {
    const listed = rt.kernel.listOracles()
    const dedicated = CANONICAL_PROVE_ORACLES.filter(
      o => !AUTHZ_SETTLEMENTS.has(resolveOracleRoute(o)?.settlement ?? 'terminal'),
    )
    assert.deepEqual([...dedicated].sort(), Object.keys(DEDICATED_NON_AUTHZ_COVERAGE).sort())
    const wired = new Set(
      CELLS.filter(c => c.kind === 'wired').map(c => resolveOracleRoute(c.oracle)?.canonical),
    )
    for (const [oracle, suite] of Object.entries(DEDICATED_NON_AUTHZ_COVERAGE)) {
      assert.ok(listed.includes(oracle), `${oracle} is routable`)
      if (suite === 'tests/prove-host-nonauthz-matrix.test.ts')
        assert.ok(wired.has(oracle), `${oracle} has a wired matrix cell`)
      else
        assert.match(
          readFileSync(suite, 'utf8'),
          new RegExp(`(?:oracle: |prove\\()'${oracle}'`),
          `${suite} covers ${oracle}`,
        )
    }
    for (const name of ['oob_custody', 'parser_cache_differential'])
      assert.ok(listed.includes(name), `${name} is routable`)
  })
})
