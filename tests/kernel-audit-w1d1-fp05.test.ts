// @kernel @fixes FP-05
/**
 * FP-05 `field_scope_rls`: a whole-record refusal names no field in any tenant. A marketplace refuses its seller route to
 * every other tenant and publishes the same listing through search, so the round leaves the policy open and the source
 * decides; a `401` judged the credential and rejects. A mask that names the field (nulled, omitted, or a typed denial of it)
 * still confirms across tenants. The kernel pins are the two corpus cases; the same app then runs through the real host.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import test from 'node:test'
import { CLEAN_TWIN_MUTATORS } from '../scripts/lib/clean-twin-mutator.mts'
import { buildEvidenceFactGraph } from '../src/server/kernel/index.ts'
import type {
  FieldScopeRlsClaim,
  MintedCanaryInput,
  RawFactExchangeInput,
} from '../src/server/kernel/index.ts'
import { evaluateFieldScopeRls } from '../src/server/kernel/oracles/field-scope-rls.ts'
import { isKernelRefutation } from '../src/server/verify/leads/reject-lattice.ts'
import {
  proveOnForks,
  TWO_WORKSPACES,
  USERS,
  useAuthzLoopbackHost,
  type AppCopy,
} from './helpers/authz-core-loopback.ts'

useAuthzLoopbackHost()

interface PinInput {
  readonly exchanges: readonly RawFactExchangeInput[]
  readonly mintedCanaries: readonly MintedCanaryInput[]
  readonly claim: FieldScopeRlsClaim
}
interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: PinInput
}
const P = 'kernel-audit-w1d-field-scope'
const pinsOf = (name: string): readonly Pin[] =>
  (
    JSON.parse(
      readFileSync(new URL(`./parity/corpus/${P}-${name}.json`, import.meta.url), 'utf8'),
    ) as { readonly fieldScopePins: readonly Pin[] }
  ).fieldScopePins
const DENIALS = pinsOf('cross-tenant-record-denial-fp')
const MASKS = pinsOf('cross-tenant-field-mask-tp')
const judge = ({ exchanges, mintedCanaries, claim }: PinInput) =>
  evaluateFieldScopeRls({ graph: buildEvidenceFactGraph({ exchanges, mintedCanaries }), claim })

test('FP-05: another tenant refused the seller route and served by search never confirms, and is never refuted', () => {
  const codes = {
    'seller-route-404-fp': 'effect_policy_open',
    'seller-route-403-fp': 'effect_policy_open',
    'one-404-beside-null-mask-fp': 'effect_policy_open',
    '401-fp': 'mask_record_denied_ambiguous',
  }
  for (const [name, code] of Object.entries(codes)) {
    const pin = DENIALS.find(p => p.id === `${P}-${name}`)
    assert.ok(pin, name)
    const v = judge(pin.input)
    assert.equal(v.confirmed, false, name)
    assert.equal(v.rejectedBy, code, `${name}: ${v.reason}`)
    assert.equal(isKernelRefutation(code), false, `${code} would retest an open leak as fixed`)
  }
})

test('FP-05: a 401 under an API key is no mask of a reader who rides a Bearer session', () => {
  const pin = DENIALS.find(p => p.id === `${P}-api-key-401-beside-bearer-session-fp`)
  assert.ok(pin)
  const v = judge(pin.input)
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'witness_session_unbound', v.reason)
})

test('TP twin: a mask that names the field confirms across tenants', () => {
  const tps = [...MASKS, ...DENIALS.filter(p => p.side === 'tp')]
  assert.equal(tps.length, 7)
  for (const { id, side, input } of tps) {
    assert.equal(side, 'tp', id)
    const v = judge(input)
    assert.equal(v.confirmed, true, `${id}: ${v.rejectedBy} ${v.reason}`)
  }
})

test('TP: one refused replay never outweighs bound field masks on both sides of the leak', () => {
  const pin = MASKS.find(p => p.id === `${P}-cross-tenant-null-field-tp`)
  assert.ok(pin)
  const { exchanges } = pin.input
  const mask = exchanges.find(e => e.exchangeId === 'mask_before')
  assert.ok(mask)
  for (const status of [401, 403, 404]) {
    const body = { error: 'refused' }
    const refused = {
      ...mask,
      ...{ exchangeId: 'refused', status, responseBody: JSON.stringify(body), responseJson: body },
    }
    for (let at = exchanges.indexOf(mask); at <= exchanges.length; at += 1) {
      const round = exchanges.toSpliced(at, 0, refused).map((e, i) => ({ ...e, seq: i + 1 }))
      const v = judge({ ...pin.input, exchanges: round })
      assert.equal(v.confirmed, true, `${status} at ${at}: ${v.rejectedBy} ${v.reason}`)
    }
  }
})

test('clean twin: a field mask that is unbound or ran on a lost session never lifts the refusal beside it', () => {
  const pins = (
    JSON.parse(
      readFileSync(
        new URL(
          './parity/corpus/r305-ka-w1-d1-fp05-review-uncredited-field-mask-beside-refusal-fp.json',
          import.meta.url,
        ),
        'utf8',
      ),
    ) as { readonly fieldScopePins: readonly Pin[] }
  ).fieldScopePins
  assert.equal(pins.length, 5)
  for (const { id, side, input, expectedRejectedBy } of pins) {
    const v = judge(input)
    assert.equal(v.confirmed, side === 'tp', id)
    assert.equal(v.rejectedBy, expectedRejectedBy ?? null, `${id}: ${v.reason}`)
  }
})

test('the registered maskField200To403 mutant of every cross-tenant field mask rejects', () => {
  const mutator = CLEAN_TWIN_MUTATORS.find(m => m.name === 'maskField200To403')
  assert.ok(mutator)
  for (const { id, input } of MASKS) {
    const r = mutator.mutate({ kind: 'oracle_input', oracle: 'field_scope_rls', input })
    assert.ok(r.applied && r.mutated.kind === 'oracle_input', id)
    const v = judge(r.mutated.input as PinInput)
    assert.equal(v.confirmed, false, id)
    assert.equal(v.rejectedBy, 'effect_policy_open', `${id}: ${v.reason}`)
  }
})

/** Listings whose seller route is the seller's own; `search` shows every tenant all of them. */
async function serveMarket(route: 403 | 404 | 'nulled'): Promise<AppCopy> {
  const listings = new Map<string, { id: number; seller: string; note: string }>()
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      }
      const who = USERS.get(req.headers.authorization ?? '')
      if (who === undefined) return send(401, { error: 'login' })
      const path = (req.url ?? '/').split('?', 1)[0]!
      if (path === '/api/search') return send(200, { results: [...listings.values()] })
      if (path === '/api/seller/listings' && req.method === 'POST') {
        const made = { id: 41 + listings.size, seller: who, note: String(JSON.parse(raw).note) }
        listings.set(String(made.id), made)
        return send(201, { id: made.id })
      }
      const listing = listings.get(path.replace('/api/seller/listings/', ''))
      if (listing === undefined) return send(404, { error: 'not_found' })
      if (listing.seller === who) return send(200, listing)
      if (route === 'nulled') return send(200, { ...listing, note: null })
      send(route, { error: 'refused' })
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: async () => {
      server.closeAllConnections()
      await new Promise<void>(r => server.close(() => r()))
    },
  }
}
const SCRIPT = `
const [olga, mia] = [kovo.user('olga'), kovo.user('mia')]
await kovo.setup(async () => {
  const made = await olga.fetch('/api/seller/listings', { method: 'POST', json: { note: kovo.mint('victimCanary') } })
  return String((await made.json()).id)
})
await kovo.control(id => olga.fetch('/api/seller/listings/' + id))
await kovo.probe(() => mia.fetch('/api/search'), {
  observe: id => mia.fetch('/api/seller/listings/' + id),
  params: id => ({ objectId: id, fieldPath: 'note' }),
  witness: 'field_scope',
})
`
test('real host: the refused marketplace round stays an open policy, and the field-masking app confirms', async () => {
  const settle = (route: 403 | 404 | 'nulled') =>
    proveOnForks({
      ...{ oracle: 'universal', tenants: TWO_WORKSPACES, guard: 'none', universe: 'forks' },
      ...{ serve: () => serveMarket(route), script: SCRIPT },
    })
  for (const route of [403, 404] as const) {
    const { out, why } = await settle(route)
    assert.equal(out.confirmed, false, why)
    assert.equal(out.reasonCode, 'effect_policy_open', why)
  }
  const { out, why } = await settle('nulled')
  assert.equal(out.confirmed, true, why)
  assert.equal(out.oracle, 'field_scope_rls', why)
})
