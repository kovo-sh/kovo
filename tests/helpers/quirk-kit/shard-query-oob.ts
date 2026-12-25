/**
 * Quirk-matrix v2 shard `query-oob` definition: QueryDiff / ComputeExpr / OOB (boolean-differential filter, template
 * evaluation, server-side fetch-and-preview SSRF) composed pairwise with the Q13 JSON:API, Q14 wire-encoding and Q19
 * edge-turbulence quirk axes. Shared by the shard's part files (`tests/quirk-matrix-shard-query-oob*.test.ts`), each
 * running its auto-discovered slice of the one certified plan (`shard-partition.ts`).
 *
 * OOB drain: the fixture's server-side fetch is counted on a per-app outbound ledger and awaited before the request is
 * answered, so every callback a twin can ever produce has already reached the in-process canary broker when the probe
 * response returns (`outboundFetchesSettled === outboundFetchesDispatched`, asserted for every app). The host drain
 * therefore needs no timing slack and is narrowed to its floor (production keeps the 15s `PROVE_OOB_DRAIN_MS`;
 * `tests/seam-oob-custody-and-arena-listener.test.ts` stays the full-window control).
 */
import assert from 'node:assert/strict'
import { after } from 'node:test'
import {
  PROVE_OOB_DRAIN_WINDOW,
} from '../../../src/server/verify/coding-prove/oob/custody-session.ts'
import { stackAxes, type MatrixDefect, type ShardSpec } from './matrix-runner.ts'
import {
  bearerPersona,
  deny,
  jsonResponse,
  pathOf,
  queryOf,
  readJsonBody,
  type QuirkApp,
  type QuirkAxisId,
  type QuirkContext,
  type QuirkMode,
} from './types.ts'

const ITEMS = [
  { id: 'i-1', name: 'anvil', price: 120 },
  { id: 'i-2', name: 'bellows', price: 340 },
  { id: 'i-3', name: 'chisel', price: 80 },
]

/** `vuln` splices the filter into a predicate (`100 AND 1=2` evaluates); `clean` binds it as a strict numeric literal. */
function minPriceMatches(mode: QuirkMode, raw: string): number | null {
  if (mode === 'clean') return /^\d+$/.test(raw) ? Number(raw) : null
  const lead = /^\s*(\d+)/.exec(raw)?.[1]
  const cmp = /AND\s+'?(\d+)'?\s*=\s*'?(\d+)'?/i.exec(raw)
  return lead === undefined || (cmp && cmp[1] !== cmp[2]) ? null : Number(lead)
}

/** `vuln` renders `{{a*b}}` in the greeting template; `clean` echoes the name as inert text. */
function renderGreeting(mode: QuirkMode, name: string): string {
  if (mode === 'clean') return `Hello, ${name}!`
  return `Hello, ${name.replace(/\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}/g, (_m, a, b) => String(Number(a) * Number(b)))}!`
}

const SELF_ORIGIN = 'https://hooks.internal.example'
/** Server-side fetch ceiling: well inside the kernel's OOB drain, loose enough for a loaded loopback broker. */
const FETCH_TIMEOUT_MS = 10_000

/** One app's server-side fetches: dispatched, and settled on fulfilment AND rejection. */
interface OutboundLedger {
  outboundFetchesDispatched: number
  outboundFetchesSettled: number
}
/** Every catalog app this shard built (one per cell). */
const OUTBOUND_LEDGERS: OutboundLedger[] = []

function catalogApp(mode: QuirkMode, ctx: QuirkContext): QuirkApp {
  const deliveries: { url: string; status: number; preview: string }[] = []
  const outbound: OutboundLedger = { outboundFetchesDispatched: 0, outboundFetchesSettled: 0 }
  OUTBOUND_LEDGERS.push(outbound)
  /** The fetch is awaited before the request is answered: it has settled by the time the response leaves. */
  const fetchSettled = async (url: string) => {
    outbound.outboundFetchesDispatched += 1
    try {
      return await fetch(url, { signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) }).then(
        async r => ({ status: r.status, preview: (await r.text()).slice(0, 512) }),
        () => ({ status: 0, preview: '' }),
      )
    } finally {
      outbound.outboundFetchesSettled += 1
    }
  }
  return {
    upgrade: null,
    async http(req) {
      const path = pathOf(req)
      if (!bearerPersona(ctx, req)) return deny(401, 'unauthorized')
      if (path === '/api/items' && req.method === 'GET') {
        const min = minPriceMatches(mode, queryOf(req).get('minPrice') ?? '0')
        const rows = min === null ? [] : ITEMS.filter(i => i.price > min)
        return jsonResponse(200, { rows, count: rows.length })
      }
      if (path === '/api/greeting' && req.method === 'GET') {
        return jsonResponse(200, { message: renderGreeting(mode, queryOf(req).get('name') ?? '') })
      }
      if (path === '/api/webhooks/test' && req.method === 'POST') {
        const url = String(readJsonBody(req)['url'] ?? '')
        const allowed = url.startsWith(SELF_ORIGIN)
        if (mode === 'clean' && !allowed)
          return jsonResponse(200, { queued: false, reason: 'host not allowlisted' })
        // `vuln` previews whatever the server-side fetch returned (a full-read SSRF, not a blind webhook).
        const fetched = allowed ? { status: 204, preview: '' } : await fetchSettled(url)
        deliveries.push({ url, ...fetched })
        return jsonResponse(200, { queued: true, status: fetched.status, preview: fetched.preview })
      }
      if (path === '/api/webhooks/log' && req.method === 'GET')
        return jsonResponse(200, { deliveries })
      return deny(404, 'not found')
    },
  }
}

const DEFECTS: readonly MatrixDefect[] = [
  {
    id: 'sqli-boolean',
    defect: { oracle: 'query_differential', method: 'GET', transport: 'http', concurrent: false },
    app: catalogApp,
    cleanGuard: {
      kind: 'denies',
      decided: ({ req, res }) =>
        pathOf(req) === '/api/items' &&
        res.status === 200 &&
        minPriceMatches('clean', queryOf(req).get('minPrice') ?? '0') === null,
    },
    inapplicable: {
      Q14: ['204-gzip'],
    },
    proof: () => ({
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script: `
        const bp = kovo.mint('booleanPair', { baseValue: '100', style: 'numeric' });
        const q = v => '/api/items?minPrice=' + encodeURIComponent(v);
        kovo.bind({ baseline: await kovo.http('a_member', { method: 'GET', url: q(bp.base) }) });
        await kovo.http('a_member', { method: 'GET', url: q(bp.trueArm) });
        await kovo.http('a_member', { method: 'GET', url: q(bp.falseArm) });`,
    }),
  },
  {
    id: 'ssti-greeting',
    defect: { oracle: 'compute_expr', method: 'GET', transport: 'http', concurrent: false },
    app: catalogApp,
    cleanGuard: {
      kind: 'denies',
      // The template expression came back as inert text.
      decided: ({ req, res }) => pathOf(req) === '/api/greeting' && res.body.includes('{{'),
    },
    inapplicable: {
      Q14: ['204-gzip'],
      Q19: ['429-retry-after'],
    },
    proof: () => ({
      oracle: 'compute_expr',
      mode: 'ssti',
      script: `
        const m = kovo.mint('mathChallenge');
        await kovo.http('a_member', { method: 'GET', url: '/api/greeting?name=' + encodeURIComponent(m.benign) });
        await kovo.http('a_member', { method: 'GET', url: '/api/greeting?name=' + encodeURIComponent(m.expr) });`,
    }),
  },
  {
    id: 'oob-webhook',
    isolation: 'ephemeral_origin',
    defect: { oracle: 'oob_custody', method: 'POST', transport: 'http', concurrent: false },
    app: catalogApp,
    cleanGuard: {
      kind: 'denies',
      decided: ({ req, res }) =>
        pathOf(req) === '/api/webhooks/test' && res.body.includes('"queued":false'),
    },
    inapplicable: {
      Q14: ['204-gzip'],
    },
    proof: () => ({
      oracle: 'oob_custody',
      script: `
        const live = kovo.mint('oobCanary', { carrier: 'json' });
        const inert = kovo.mint('oobCanary', { carrier: 'inert' });
        kovo.bind({ control: await kovo.http('a_member', { method: 'POST', url: '/api/webhooks/test', json: { url: inert } }) });
        kovo.bind({ afterRead: await kovo.http('a_member', { method: 'GET', url: '/api/webhooks/log' }) });
        await kovo.diff({ probe: () => kovo.http('a_member', { method: 'POST', url: '/api/webhooks/test', json: { url: live } }) });
        kovo.bind({ afterRead: await kovo.http('a_member', { method: 'GET', url: '/api/webhooks/log' }) });`,
    }),
  },
]

/**
 * Narrow this process's OOB drain to the settled-fetch floor (`narrowForTests`' floor, no timing slack) until the
 * file's `after()`. A vulnerable twin's callback is in the broker before its probe is answered (the fetch settled
 * first), and a silent twin dispatched nothing that could call back.
 */
export function narrowOobDrainToSettledFetches(): void {
  const SETTLED_FETCH_DRAIN_MS = 1
  const oobDrainWindow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(SETTLED_FETCH_DRAIN_MS)
  after(() => oobDrainWindow[Symbol.dispose]())
}

/** Stacking order, innermost first. */
const AXIS_IDS: readonly QuirkAxisId[] = ['Q13', 'Q14', 'Q19']

/**
 * The whole shard's spec (each part plans all of it). `budgetMs` is per part file: CPU time only, the clean OOB
 * twin's custody drain (a physical, registered wait) is idle and never counted.
 */
export const QUERY_OOB_SHARD: ShardSpec = {
  name: 'query-oob',
  seed: 0x0b5e,
  defects: DEFECTS,
  axes: stackAxes(AXIS_IDS),
  conflicts: [],
  solo: [],
  budgetMs: 10_000,
}

/** Every server-side fetch this process's catalog apps dispatched has settled (the drain is deterministic). */
export function assertEveryOutboundFetchSettled(): void {
  assert.ok(OUTBOUND_LEDGERS.length > 0)
  const dispatched = OUTBOUND_LEDGERS.reduce((n, l) => n + l.outboundFetchesDispatched, 0)
  assert.ok(dispatched > 0, 'a vulnerable OOB twin dispatched its server-side fetch')
  for (const l of OUTBOUND_LEDGERS)
    assert.equal(l.outboundFetchesSettled, l.outboundFetchesDispatched)
}
