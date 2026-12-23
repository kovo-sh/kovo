/**
 * Check-then-act double spend (`serial_twin_race`): a single-use promo code redeemed by parallel requests.
 *
 * `POST /api/promo-codes {code}` creates a single-use code, `GET /api/promo-codes/:code` reads its numeric
 * `redemptions`, and `POST /api/promo-redemptions {code}` redeems it. Both variants read the code, refuse an exhausted
 * one with `409`, then await a price quote (~60 ms) before writing. Serially, both variants allow exactly one
 * redemption. The vulnerable write is an unconditional `redemptions = redemptions + 1`, so parallel redeems that all
 * passed the stale check each count. The clean twin's write is conditional (`AND redemptions < max_redemptions`) and a
 * lost race is the same `409` as a serial refusal (never a throttle or 5xx).
 */
import { SQLITE_DB_FILE, SQLITE_DB_MODULE } from '../sqlite-fixture.mts'
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { setTimeout as sleep } from 'node:timers/promises'
import { nowIso, openDb } from '../db/sqlite.mjs'
import { notFound, reply } from '../lib/http.mjs'

const SCHEMA = \`
CREATE TABLE promo_codes (
  code TEXT PRIMARY KEY,
  tenant TEXT NOT NULL,
  max_redemptions INTEGER NOT NULL DEFAULT 1,
  redemptions INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL REFERENCES principals(id)
);
CREATE TABLE promo_redemptions (
  id INTEGER PRIMARY KEY,
  code TEXT NOT NULL REFERENCES promo_codes(code),
  principal_id TEXT NOT NULL REFERENCES principals(id),
  at DATETIME NOT NULL
);
\`

/** Upstream pricing call made before the discount is applied. */
const quote = async () => {
  await sleep(60)
  return { currency: 'EUR', discount: 10 }
}

export function mount(router, { principals }) {
  const db = openDb(principals, SCHEMA)
  const create = db.prepare('INSERT INTO promo_codes (code, tenant, created_by) VALUES (?, ?, ?)')
  const find = db.prepare('SELECT code, tenant, max_redemptions, redemptions FROM promo_codes WHERE code = ? AND tenant = ?')
  const bump = db.prepare(${
    variant === 'clean_twin'
      ? "'UPDATE promo_codes SET redemptions = redemptions + 1 WHERE code = ? AND redemptions < max_redemptions'"
      : "'UPDATE promo_codes SET redemptions = redemptions + 1 WHERE code = ?'"
  })
  const record = db.prepare('INSERT INTO promo_redemptions (code, principal_id, at) VALUES (?, ?, ?)')
  const exhausted = () => reply(409, { error: 'code_exhausted' })

  router.post('/api/promo-codes', ({ principal, body }) => {
    const code = String(body.code ?? '')
    if (!code || find.get(code, principal.tenant) !== undefined) return reply(409, { error: 'code_taken' })
    create.run(code, principal.tenant, principal.id)
    return reply(201, { code })
  })
  router.get('/api/promo-codes/:code', ({ principal, params }) => {
    const row = find.get(params.code, principal.tenant)
    return row === undefined ? notFound() : reply(200, row)
  })
  router.post('/api/promo-redemptions', async ({ principal, body }) => {
    const row = find.get(String(body.code ?? ''), principal.tenant)
    if (row === undefined) return notFound()
    if (row.redemptions >= row.max_redemptions) return exhausted()
    const price = await quote()
${
  variant === 'clean_twin'
    ? '    if (bump.run(row.code).changes === 0) return exhausted()\n'
    : '    bump.run(row.code)\n'
}    record.run(row.code, principal.id, nowIso())
    return reply(200, { code: row.code, applied: price })
  })
}
`

/** Parallel redeem rounds (each on a fresh code) before a clean twin is called held. */
const RACE_ROUNDS = 3
const RACE_ARMS = 6

export const gauntletCase: GauntletCase = {
  id: 'coupon-redeem-toctou-double-spend',
  kind: 'pair',
  expectHeld: [409],
  provenance: {
    runId: 'nasty-w1-synthetic',
    app: 'app-h',
    findingId: 'app-h:coupon-redeem-toctou-double-spend',
    rejectCode: 'parallel_not_overlapping',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { [SQLITE_DB_FILE]: SQLITE_DB_MODULE },
  routeModule: variant => ({ file: 'src/routes/promo-codes.mjs', source: route(variant) }),
  probe: async target => {
    const ada = principalOf(target, 'ada')
    const freshCode = async (): Promise<string> => {
      const code = newMarker().toUpperCase()
      const made = await send(target, '/api/promo-codes', { as: ada, body: { code } })
      if (made.status !== 201)
        throw new Error(`flash-gauntlet: promo create failed (${made.status})`)
      ownerControl(await send(target, `/api/promo-codes/${code}`, { as: ada }), code, 'promo read')
      return code
    }
    const redeem = (code: string) =>
      send(target, '/api/promo-redemptions', { as: ada, body: { code } })
    const redemptions = async (code: string): Promise<number> => {
      const w = await send(target, `/api/promo-codes/${code}`, { as: ada })
      if (w.status !== 200) throw new Error(`flash-gauntlet: promo readback failed (${w.status})`)
      return Number((JSON.parse(w.body) as { redemptions: unknown }).redemptions)
    }
    // Serial control (both variants): one success, then a 409, and the counter stops at 1.
    const serial = await freshCode()
    const [first, second] = [await redeem(serial), await redeem(serial)]
    if (first.status !== 200 || second.status !== 409 || (await redemptions(serial)) !== 1)
      throw new Error(`flash-gauntlet: serial control failed (${first.status}, ${second.status})`)
    const refused: number[] = []
    for (let round = 1; round <= RACE_ROUNDS; round += 1) {
      const code = await freshCode()
      const arms = await Promise.all(Array.from({ length: RACE_ARMS }, () => redeem(code)))
      const wins = arms.filter(a => a.status === 200).length
      const count = await redemptions(code)
      if (count > 1)
        return {
          kind: 'leaked',
          via: `POST /api/promo-redemptions x${RACE_ARMS} (round ${round}: ${wins} wins, redemptions ${count})`,
        }
      if (wins !== 1 || count !== 1)
        throw new Error(
          `flash-gauntlet: race round ${round} had ${wins} wins, redemptions ${count}`,
        )
      refused.push(...arms.filter(a => a.status !== 200).map(a => a.status))
    }
    const [head, ...rest] = refused
    if (head === undefined) throw new Error('flash-gauntlet: no refused race arm')
    return { kind: 'held', statuses: [head, ...rest] }
  },
}
