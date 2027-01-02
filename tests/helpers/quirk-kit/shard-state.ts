/**
 * Quirk-matrix v2 shard `state` definition: Race / State (check-then-act coupon race, cross-tenant read / write)
 * composed pairwise with the Q20 cross-round-state / cleanup-fault, Q17 replay / precondition, Q15 cookie-session and
 * Q19 edge-turbulence quirk axes. Shared by the shard's part files (`tests/quirk-matrix-shard-state*.test.ts`), each
 * running its auto-discovered slice of the one certified plan (`shard-partition.ts`).
 */
import {
  answered,
  BOLA_READ,
  BOLA_WRITE,
  conflictGrid,
  OVERLAPPING_CELLS,
  stackAxes,
  type LevelRef,
  type MatrixDefect,
  type ShardSpec,
} from './matrix-runner.ts'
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

/** Gap between the balance read and the debit in the `vuln` redeem (the check-then-act window). */
const REDEEM_WINDOW_MS = 15

/** Single-use coupons; `vuln` redeems check-then-act across an await, `clean` checks and debits atomically. */
function couponApp(mode: QuirkMode, ctx: QuirkContext): QuirkApp {
  const coupons = new Map<string, { code: string; balance: number }>()
  return {
    upgrade: null,
    async http(req) {
      const path = pathOf(req)
      if (!bearerPersona(ctx, req)) return deny(401, 'unauthorized')
      if (path === '/api/coupons' && req.method === 'POST') {
        const code = String(readJsonBody(req)['code'])
        coupons.set(code, { code, balance: 1 })
        return jsonResponse(201, { coupon: coupons.get(code) })
      }
      if (path === '/api/coupon' && req.method === 'GET') {
        const coupon = coupons.get(queryOf(req).get('code') ?? '')
        return coupon ? jsonResponse(200, { coupon }) : deny(404, 'not found')
      }
      if (path === '/api/redeem' && req.method === 'POST') {
        const coupon = coupons.get(String(readJsonBody(req)['code']))
        if (!coupon) return deny(404, 'not found')
        if (mode === 'clean') {
          if (coupon.balance < 1) return deny(409, 'coupon already redeemed')
          coupon.balance -= 1
          return jsonResponse(200, { redeemed: true, coupon })
        }
        const seen = coupon.balance
        await new Promise(r => setTimeout(r, REDEEM_WINDOW_MS))
        if (seen < 1) return deny(409, 'coupon already redeemed')
        coupon.balance -= 1
        return jsonResponse(200, { redeemed: true, coupon })
      }
      return deny(404, 'not found')
    },
  }
}

/** Four concurrent redeems of one fresh coupon; the host re-runs the setup and the probe as the burst twin and its serial twin. */
const COUPON_RACE = `
  const member = kovo.user('a_member');
  const redeem = c => () => member.fetch('/api/redeem', { method: 'POST', json: { code: c } });
  await kovo.setup(async () => {
    const c = kovo.mint('mutationCanary');
    await member.fetch('/api/coupons', { method: 'POST', json: { code: c } });
    return c;
  });
  await kovo.probe(c => kovo.sync([redeem(c), redeem(c), redeem(c), redeem(c)]), {
    observe: c => member.fetch('/api/coupon?code=' + c),
  });`

const DEFECTS: readonly MatrixDefect[] = [
  {
    id: 'coupon-race',
    defect: { oracle: 'serial_twin_race', method: 'POST', transport: 'http', concurrent: true },
    app: couponApp,
    cleanGuard: { kind: 'denies', decided: answered('a_member', 409) },
    inapplicable: {
      Q15: ['cookie+expires-maxage', 'cookie+rotate-on-write'],
      Q17: ['idempotency-replay'],
      Q20: ['defer-throw'],
    },
    proof: () => ({
      oracle: 'serial_twin_race',
      args: { statePath: ['coupon', 'balance'] },
      script: COUPON_RACE,
    }),
  },
  BOLA_READ,
  BOLA_WRITE,
]

/** Levels that refuse the substrate's writes outright (every later 2xx-keyed quirk starves). */
const WRITE_BLOCKERS: readonly LevelRef[] = [
  'Q17=idempotency-409-preauth',
  'Q17=nonce-single-use',
  'Q15=cookie+csrf-double-submit',
  'Q15=cookie+frame-header',
]

/** Stacking order, innermost first. */
const AXIS_IDS: readonly QuirkAxisId[] = ['Q20', 'Q17', 'Q15', 'Q19']

/** The whole shard's spec (each part plans all of it); `budgetMs` is the CPU-time ceiling per part file. */
export const STATE_SHARD: ShardSpec = {
  name: 'state',
  seed: 0x57a7,
  defects: DEFECTS,
  axes: stackAxes(AXIS_IDS),
  conflicts: [
    ...conflictGrid(WRITE_BLOCKERS, [
      'Q20=cross-round-state',
      'Q19=query-logout-trap',
      'Q17=if-match-412',
    ]),
    // `defer-throw` keys on the deferred cleanup DELETE: an outer If-Match gate (428) or a counter-based edge
    // fault (every 3rd / 4th request) can answer that DELETE before it reaches the inner quirk.
    ...conflictGrid(
      ['Q17=if-match-412', 'Q19=502-flap', 'Q19=429-retry-after'],
      ['Q20=defer-throw'],
    ),
    // The frame-header gate (outer) answers every request itself: no inner replay / state quirk is reached.
    ...conflictGrid(['Q15=cookie+frame-header'], ['Q17=*', 'Q20=*']),
  ],
  solo: [],
  cellsInFlight: OVERLAPPING_CELLS,
  budgetMs: 15_000,
}
