// @kernel
/**
 * QA-55351BC6B (n11, n12): completion order and raw host clock stamps miss a straddle (`a.sent < b.sent < a.done`), so
 * kernel order goes through `kernel/support/host-order.ts`, and `scripts/check-host-order-window.ts` keeps hand-rolled
 * orders from coming back.
 *   - n11 `tenancy-handle-veto.ts` `publicBeforeIssue`: a persona-less public render that completed before an issuer
 *     completed but was sent after the issuer was sent is no pre-issuance public token (the issuer's write may have
 *     landed first). The well-ordered twin still confirms.
 *   - n12 `stale-privilege-guard.ts`: a re-authentication mint still in flight when the terminal was sent is
 *     `'concurrent'`, never `'before'`, so it earns no elevation credit. The well-ordered twin still confirms.
 *   - the guard (real process): Math.min / Math.max order aggregates, order-aliased properties and inter-exchange host
 *     span bounds are sites; a legacy clock order (any import alias) is allowed only as a primitive's legacy argument.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import { main } from '../scripts/check-host-order-window.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import {
  evaluateStalePrivilegeUseGuard,
  type StalePrivilegeEntry,
} from '../src/server/kernel/support/stale-privilege-guard.ts'
import {
  legacyClockStrictlyBefore,
  strictlyBeforeByHostOrder,
} from '../src/server/kernel/support/host-order.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const REPO = join(import.meta.dirname, '..')

describe('legacyClockStrictlyBefore', () => {
  const at = (timestampMs?: number) => ({
    span: 'unstamped' as const,
    ...(timestampMs === undefined ? {} : { timestampMs }),
  })
  it('orders only a strictly earlier finite stamp (a tie or a missing stamp is no order)', () => {
    assert.equal(legacyClockStrictlyBefore(at(1), at(2)), true)
    assert.equal(legacyClockStrictlyBefore(at(2), at(2)), false)
    assert.equal(legacyClockStrictlyBefore(at(2), at(1)), false)
    assert.equal(legacyClockStrictlyBefore(at(), at(2)), false)
  })
  it('as a legacy argument, spans still decide a straddle', () => {
    const a = { span: { sent: 1, done: 5 }, timestampMs: 5 }
    const b = { span: { sent: 3, done: 9 }, timestampMs: 9 }
    assert.equal(strictlyBeforeByHostOrder(a, b, legacyClockStrictlyBefore), false)
    assert.equal(
      strictlyBeforeByHostOrder(
        a,
        { span: { sent: 6, done: 9 }, timestampMs: 9 },
        legacyClockStrictlyBefore,
      ),
      true,
    )
  })
})

// --- n11: tenancy_canary publicBeforeIssue on host spans ---------------------------------------------------------------
interface CorpusEx {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly body: string
  readonly responseHeaders: Record<string, string>
}
interface CorpusCase {
  readonly personas: readonly {
    handle: string
    role: string
    tenant: string
    headerName: string
    headerValue: string
  }[]
  readonly exchanges: readonly CorpusEx[]
}
const CASE = JSON.parse(
  readFileSync(
    join(REPO, 'tests/parity/corpus/r305-tenancy-public-maxage0-private-fp.json'),
    'utf8',
  ),
) as CorpusCase
const ORIGIN = 'http://127.0.0.1:4461'
const corpusEx = (id: string) => CASE.exchanges.find(e => e.id === id)!
const SETUP = JSON.parse(corpusEx('setup').body) as { id: string; title: string }
const DOC_PATH = `/api/docs/${SETUP.id}`
const CHUNK = corpusEx('chunk').pathAndQuery
const PAGE = `<html><script type="module" src="${CHUNK}"></script></html>`

/** Host event-order span `[sent, done]` of one exchange. */
type Span = readonly [number, number]
function ex(
  id: string,
  fl: number,
  span: Span,
  persona: string | null,
  o: Partial<TenancyCanaryExchange>,
): TenancyCanaryExchange {
  const p = persona ? CASE.personas.find(x => x.handle === persona) : undefined
  return {
    exchangeId: id,
    seq: fl,
    factLogSeq: fl,
    sentOrder: span[0],
    doneOrder: span[1],
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...o,
    requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...o.requestHeaders },
  }
}
const fromCorpus = (id: string, fl: number, span: Span): TenancyCanaryExchange => {
  const e = corpusEx(id)
  const json: unknown = e.body.startsWith('{') ? JSON.parse(e.body) : undefined
  return ex(id, fl, span, e.persona, {
    method: e.method,
    path: e.pathAndQuery,
    status: e.status,
    responseHeaders: e.responseHeaders,
    responseBody: e.body,
    ...(json === undefined ? {} : { responseJson: json }),
  })
}
/** Host spans of every exchange: the persona-less public render, setup, issuer shell, chunk hop, probe, anon. */
interface Spans {
  readonly pub: Span
  readonly setup: Span
  readonly shell: Span
  readonly hop: Span
}
function tenancyVerdict(s: Spans) {
  const setup = fromCorpus('setup', 2, s.setup)
  const shell = ex('owner_shell', 3, s.shell, 'owner_b', {
    path: '/dashboard',
    responseHeaders: { 'content-type': 'text/html' },
    responseBody: PAGE,
  })
  const hop = fromCorpus('chunk', 4, s.hop)
  const chunkHop = {
    ...hop,
    responseHeaders: { ...hop.responseHeaders, 'cache-control': 'public, max-age=0' },
  }
  const pub = {
    ...ex('p0_root', 1, s.pub, null, {
      responseHeaders: { 'content-type': 'text/html' },
      responseBody: PAGE,
      requestHeaders: { accept: 'text/html' },
    }),
    credentialFingerprint: null,
  }
  return judgeRecordedTenancy({
    mode: 'read',
    victimCanary: SETUP.title,
    hostMintLedger: [
      {
        canary: SETUP.title,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: setup.exchangeId,
      },
    ],
    victimSetupExchange: setup,
    probeExchange: ex('prb', 9, [20, 21], 'member_a', { path: DOC_PATH, responseJson: SETUP }),
    anonExchanges: [
      ex('anon', 10, [22, 23], null, {
        path: DOC_PATH,
        status: 401,
        responseJson: { error: 'auth' },
      }),
    ],
    transcript: [shell, chunkHop],
    priorRunGrants: [pub],
  })
}

describe('n11 tenancy-handle-veto publicBeforeIssue: host spans, not fact-log order (@kernel)', () => {
  it('TP twin: a public render that completed before every issuer was sent stays public (confirms) (now an open policy, Tier 2)', () => {
    const v = tenancyVerdict({ pub: [1, 2], setup: [3, 4], shell: [5, 6], hop: [7, 8] })
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy} (${v.reason})`)
  })
  it('FP pin: a public render sent while the issuer was in flight (earlier fact-log stamp) rejects', () => {
    // Completion order p0_root (done 4) < setup (done 6) < owner_shell (done 7), yet owner_shell was sent at 2: its
    // authenticated response may have issued the chunk token before the "public" render was served.
    const v = tenancyVerdict({ pub: [3, 4], setup: [5, 6], shell: [2, 7], hop: [8, 9] })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })
  it('FP pin: a stamped public render against an unstamped issuer never orders (mixed stamps fail closed)', () => {
    const v = tenancyVerdict({
      pub: [1, 2],
      setup: [3, 4],
      shell: [Number.NaN, Number.NaN],
      hop: [7, 8],
    })
    assert.equal(v.confirmed, false)
  })
})

// --- n12: stale-privilege guard mint order on host spans -------------------------------------------------------------
const SP_ORIGIN = 'https://app.qas1.example.test'
const INVITE = 'cap:hop_1:qas1_invite_code'
const SCOPED = 'cap:hop_2:qas1_scoped_session'
interface Clock {
  readonly ts: number
  readonly startedAt: number
  readonly endedAt: number
}
function spEntry(
  id: string,
  seq: number,
  clock: Clock,
  s: {
    actor: string
    method: string
    path: string
    status: number
    bearer: string
    emitted?: readonly string[]
    consumed?: readonly string[]
  },
): StalePrivilegeEntry {
  const capActor = s.actor.startsWith('cap:')
  return {
    exchangeId: id,
    seq,
    timestampMs: clock.ts,
    // The host clock window a host transcript entry carries (`host-order.ts` `clockSpanOf` reads it structurally).
    ...{ startedAt: clock.startedAt, endedAt: clock.endedAt },
    origin: SP_ORIGIN,
    actorPersona: s.actor,
    cleanSession: true,
    ...(s.emitted ? { emittedCapabilities: s.emitted } : {}),
    ...(s.consumed ? { consumedCapabilities: s.consumed } : {}),
    step: {
      arm: s.status >= 400 ? 'control' : 'probe',
      method: s.method,
      status: s.status,
      route: s.path,
      pathAndQuery: s.path,
      actor: {
        handle: s.actor,
        role: capActor ? null : 'member',
        tenant: capActor ? null : 'org_a',
        auth: 'bearer',
      },
      body: '{"ok":true}',
      json: { ok: true },
      requestHeaders: { authorization: `Bearer ${s.bearer}` },
      responseHeaders: { 'content-type': 'application/json' },
    },
  }
}
function staleGuard(mint: Clock, term: Clock): string | null {
  const at = (ts: number): Clock => ({ ts, startedAt: ts - 5, endedAt: ts })
  const entries = [
    spEntry('qa-invites', 1, at(100), {
      actor: 'admin_share',
      method: 'GET',
      path: '/v1/invites',
      status: 200,
      bearer: 'qas1-share-link',
      emitted: [INVITE],
    }),
    spEntry('qa-ctl', 2, at(200), {
      actor: 'member_a',
      method: 'GET',
      path: '/v1/admin/exports',
      status: 403,
      bearer: 'qas1-member-a-gen1',
    }),
    spEntry('qa-mint', 3, mint, {
      actor: 'member_a',
      method: 'POST',
      path: '/v1/invites/redeem',
      status: 201,
      bearer: 'qas1-member-a-gen1',
      emitted: [SCOPED],
      consumed: [INVITE],
    }),
    spEntry('qa-term', 4, term, {
      actor: SCOPED,
      method: 'GET',
      path: '/v1/admin/exports',
      status: 200,
      bearer: 'qas1-scoped-9Km2Pq7Lw4',
      consumed: [SCOPED],
    }),
  ]
  const byId = new Map(entries.map(e => [e.exchangeId, e]))
  return evaluateStalePrivilegeUseGuard({
    normCls: 'stale_privilege_use',
    temporalOracleConfirmed: false,
    termEx: byId.get('qa-term'),
    terminalCtrl: byId.get('qa-ctl'),
    preChainControlIds: ['qa-ctl'],
    postChainReadbackIds: [],
    chainExchangeIds: ['qa-invites', 'qa-mint', 'qa-term'],
    entriesById: byId,
    hasForeignTenantData: false,
    foreignPersistedMutation: false,
    termMintedCred: true,
    isStub: false,
    sameCred: (a, b) => (a.actorPersona ?? null) === (b.actorPersona ?? null),
  })
}

describe('n12 stale-privilege guard: a straddling re-auth mint is concurrent (@kernel)', () => {
  it('TP twin: a mint that completed before the terminal was sent earns the elevation credit', () => {
    assert.equal(
      staleGuard(
        { ts: 300, startedAt: 290, endedAt: 300 },
        { ts: 400, startedAt: 390, endedAt: 400 },
      ),
      null,
    )
  })
  it('FP pin: a mint still in flight when the terminal was sent (earlier timestamp) rejects', () => {
    const r = staleGuard(
      { ts: 300, startedAt: 290, endedAt: 300 },
      { ts: 400, startedAt: 295, endedAt: 400 },
    )
    assert.match(String(r), /own-tenant stale-privilege claim/)
  })
})

// --- check-host-order-window (in-process main) ------------------------------------------------------------------------
describe('check-host-order-window: aggregates, aliases, span bounds and legacy-order aliases (in-process main)', () => {
  const FILE = 'src/server/kernel/oracles/qa-s1-fixture.ts'
  const SOURCE = [
    "import { legacyClockStrictlyBefore as lcs, strictlyBeforeByHostOrder } from '../support/host-order.ts'",
    'type E = { factLogSeq: number; n: number; hostOrder: { sent: number; done: number } }',
    'const flOf = (e: E) => e.factLogSeq',
    'export function agg(xs: E[], y: E) {',
    '  let m = Infinity',
    '  for (const x of xs) m = Math.min(m, flOf(x) ?? 0)',
    '  return y.n < m', // line 7: aggregate site
    '}',
    'export const alias = (xs: E[]) => xs.map(x => ({ fl: flOf(x) })).some((r, i, rs) => r.fl < rs[0]!.fl)', // 9
    'export const span = (a: E, b: E) => a.hostOrder.done < b.hostOrder.sent', // 10: span site
    'export const own = (a: E) => a.hostOrder.sent < a.hostOrder.done && a.hostOrder.sent < 1e12',
    'export const width = (a: E, b: E) => Math.max(a.factLogSeq, b.factLogSeq) - a.n > 3',
    'export const bad = (a: any, b: any) => lcs(a, b)', // 13: legacy site
    'export const ok = (a: any, b: any) => strictlyBeforeByHostOrder(a, b, (x: any, y: any) => lcs(x, y))',
    'const legacy = (x: any, y: any) => lcs(x, y)',
    'export const ok2 = (a: any, b: any) => strictlyBeforeByHostOrder(a, b, legacy)',
    'const leaky = (x: any, y: any) => lcs(x, y)', // 17: legacy site (leaky escapes)
    'export const bad2 = (a: any, b: any) => leaky(a, b) || strictlyBeforeByHostOrder(a, b, leaky)',
  ].join('\n')
  async function withRoot(body: (root: string) => Promise<void>): Promise<void> {
    const root = mkdtempSync(join(tmpdir(), 'kovo-qa-s1-'))
    const files: Record<string, string> = {
      'scripts/kernel-manifest.json': JSON.stringify({ version: 1, files: [FILE] }),
      'scripts/host-order-window-baseline.json': `${JSON.stringify({ version: 1, description: 'fixture', sites: {} })}\n`,
      [FILE]: SOURCE,
    }
    try {
      for (const [rel, text] of Object.entries(files)) {
        mkdirSync(dirname(join(root, rel)), { recursive: true })
        writeFileSync(join(root, rel), text)
      }
      await body(root)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  }
  it('flags exactly the hand-rolled orders and fails the ratchet', async () => {
    await withRoot(async root => {
      const r = await runCliInProcess(main, ['--root', root, '--json'])
      assert.equal(r.status, 1, r.stderr)
      const report = JSON.parse(r.stdout) as {
        counts: Record<string, number>
        sites: { file: string; line: number; detail: string }[]
        errors: string[]
      }
      const lines = (re: RegExp) =>
        report.sites.filter(s => s.file === FILE && re.test(s.detail)).map(s => s.line)
      assert.deepEqual(lines(/^raw /), [7, 9, 10])
      assert.deepEqual(lines(/legacy clock order/), [13, 17])
      assert.equal(report.counts[FILE], 3)
      assert.ok(report.errors.some(e => e.includes('legacy clock order')))
    })
  })
})
