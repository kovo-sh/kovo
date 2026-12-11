/**
 * RunEntityFactory collection-readback attestation tests (vulnerable + clean twins, strictly 0 FP, <5s): a learned
 * `idSlot=null` collection readback for a non-echoing create attests the minted id, and fails closed on a clean
 * (id-omitting) or failing listing.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { CapturedWireVault } from '../src/server/engine/captured-wire-vault.ts'
import type { WorldSetupRequest, WorldSetupResponse } from '../src/server/engine/engine-types.ts'
import { getRunCanaryRegistry } from '../src/server/engine/entity-factory.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'

const PARENT_A = 'cm9parenta101'

test('RunEntityFactory learns idSlot=null collection readback for non-echoing create and fails closed on clean/failing listing', async () => {
  const origin = 'http://factory-collection.test'
  const envId = 'cm9enva100001'
  const makeCase = (listingMode: 'ok' | 'omit_id' | 'http_500') => {
    const store: Array<{ readonly id: string; readonly q1: string }> = []
    let seq = 0
    const transport = async (req: WorldSetupRequest): Promise<WorldSetupResponse> => {
      seq += 1
      if (req.method === 'POST' && req.path === `/client/${envId}/items`) {
        const b = JSON.parse(req.body ?? '{}') as { data?: { q1?: string } }
        const id = `cm9fac10000${seq}`
        store.push({ id, q1: String(b.data?.q1 ?? '') })
        return {
          status: 200,
          exchangeId: `fx_${seq}`,
          headers: { 'content-type': 'application/json' },
          bodyText: JSON.stringify({ data: { id } }),
        }
      }
      if (req.method === 'GET' && req.path === '/management/items') {
        if (listingMode === 'http_500') {
          return {
            status: 500,
            exchangeId: `fx_${seq}`,
            headers: { 'content-type': 'application/json' },
            bodyText: JSON.stringify({ error: 'failed' }),
          }
        }
        const rows = store.map(r =>
          listingMode === 'omit_id'
            ? { id: 'unrelated_id_99', data: { q1: r.q1 } }
            : { id: r.id, data: { q1: r.q1 } },
        )
        return {
          status: 200,
          exchangeId: `fx_${seq}`,
          headers: { 'content-type': 'application/json' },
          bodyText: JSON.stringify({ data: rows }),
        }
      }
      return { status: 404, exchangeId: `fx_${seq}`, headers: {}, bodyText: '{}' }
    }
    const vault = new CapturedWireVault()
    vault.record({
      origin,
      method: 'POST',
      path: `/client/${envId}/items`,
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: JSON.stringify({ parentId: PARENT_A, data: { q1: 'initial answer' } }),
      responseStatus: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ data: { id: 'cm9obs100001' } }),
      personaLabel: 'org_a_owner',
    })
    vault.record({
      origin,
      method: 'GET',
      path: '/management/items',
      requestHeaders: {},
      responseStatus: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({
        data: [{ id: 'cm9obs100001', data: { q1: 'initial answer' } }],
      }),
      personaLabel: 'org_a_owner',
    })
    const ledger = new PersonaObjectLedger()
    const factory = getRunCanaryRegistry(`run-coll-${listingMode}-${Date.now()}`).createFactory({
      ledger,
      transport,
      allowedOrigins: [origin],
    })
    const learned = factory.learnFromVault(vault)
    return { factory, learned }
  }

  const okCase = makeCase('ok')
  assert.equal(okCase.learned, 1)
  const recipe = okCase.factory.recipeFor('client') as
    | { readonly readbackWire?: { readonly idSlot: string | null; readonly path: string } }
    | undefined
  assert.ok(recipe?.readbackWire, 'expected learned collection readbackWire')
  assert.equal(recipe.readbackWire.idSlot, null)
  assert.equal(recipe.readbackWire.path, '/management/items')

  const minted = await okCase.factory.mintAndBind('org_a_owner', 'client', 'victim_seed', 'plan-1')
  assert.equal(minted.ok, true, `mintAndBind failed: ${JSON.stringify(minted)}`)
  assert.ok(minted.handle.readbackExchangeId)

  for (const mode of ['omit_id', 'http_500'] as const) {
    const bad = makeCase(mode)
    const failed = await bad.factory.mintAndBind(
      'org_a_owner',
      'client',
      'victim_seed',
      `p-${mode}`,
    )
    assert.equal(failed.ok, false)
    assert.equal(failed.reasonCode, 'canary_unattested')
  }
})
