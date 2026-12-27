/**
 * @kernel DJ-DB-OWNERSHIP-PLANE S3: the planted-row HTTP bridges are deleted and the k2 object-binding graph's
 * read-only cap on a `db_planted_exclusive` node is lifted.
 *
 *   - Bridge removal: `planted-row-read-binding.ts`, `tenancy-created-id-html-read-dbplant.ts` and
 *     `planted-row-target.ts` are gone, `dbPlantedInPlaceHtmlReadId` / `plantedQuietDenials` / `ownerWriteNamesProber`
 *     export nowhere, and the surviving sealed-response plane (`tenancy-html-response-plane.ts`) keeps its credit /
 *     veto polarity.
 *   - Graph cap: a planted row's mutating effect (`write`, `delete`) now runs every later leg exactly as a wire-created
 *     node's. Each properly attested vulnerable twin binds (`write_lands` / `delete_removes`), and every clean twin
 *     (unattested seed, non-owner readback, readback without the row's column custody, shared canary, missing outsider
 *     control, intervening grant, unproved effect, flat route) rejects with its exact non-generic reason code.
 *     Production replays the graph in refutation polarity only (`tenancy-graph-binding.ts`), so a `bound` verdict here
 *     never credits a claim.
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type { SealInput } from '../src/server/kernel/evidence-view/types.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { hostTenantHandle } from '../src/server/kernel/support/entity-handle.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import type { OriginProvenance } from '../src/server/verify/coding-prove/prove-db-plant-binding.ts'
import * as plane from '../src/server/kernel/support/tenancy-html-response-plane.ts'

const ROOT = join(import.meta.dirname, '..')
const CANARY = 'kovo_dbop_s3_5e1a9c7d3b2f4086'
const MUT = 'mut_dbop_s3_7a2c4e'
const FRESH = 'mut_dbop_s3_1b9d0f'
const PROJECT = 'prj_4m8q2x'
const ORIGIN = 'http://127.0.0.1:4410'
const ITEM = `/api/projects/${PROJECT}/items/7731`

interface Who {
  readonly principal: string
  readonly tenant: string
}
const ALICE: Who = { principal: 'alice', tenant: 'tenant-a' }
const BOB: Who = { principal: 'bob', tenant: 'tenant-a' }
const MALLORY: Who = { principal: 'mallory', tenant: 'tenant-b' }
const OSCAR: Who = { principal: 'oscar', tenant: 'tenant-b' }

interface Arm {
  readonly id: string
  readonly who: Who | null
  readonly method: string
  readonly target: string
  readonly status: number
  readonly body?: unknown
  readonly response?: unknown
}
const arm = (
  id: string,
  who: Who | null,
  method: string,
  target: string,
  status: number,
  extra: Partial<Arm> = {},
): Arm => ({ id, who, method, target, status, ...extra })
const text = (v: unknown): string | null =>
  v === undefined || v === null ? null : typeof v === 'string' ? v : JSON.stringify(v)
function headersOf(a: Arm): Record<string, string> {
  const h: Record<string, string> = {}
  if (a.who !== null) h['authorization'] = `Bearer ${a.who.principal}-token`
  if (a.body !== undefined) h['content-type'] = 'application/json'
  return h
}

const mintProject = arm('mint-p', ALICE, 'POST', '/api/projects', 201, {
  body: { name: 'q3' },
  response: { id: PROJECT },
})
const ownerRead = (id: string, note = CANARY, who: Who = ALICE): Arm =>
  arm(id, who, 'GET', ITEM, 200, { response: { id: 7731, note } })
const alive = arm('alive', OSCAR, 'GET', '/api/me', 200, { response: { ok: true } })

/** A planted row in a fresh owner project: an equal-tier outsider refused the write, the prober's write lands. */
const writeArms = (o: { readonly own?: Arm; readonly after?: string } = {}): Arm[] => [
  mintProject,
  o.own ?? ownerRead('own'),
  arm('ctl', OSCAR, 'PATCH', ITEM, 403, { body: { note: FRESH }, response: { error: 'no' } }),
  alive,
  arm('prb', MALLORY, 'PATCH', ITEM, 200, { body: { note: MUT }, response: { ok: 1 } }),
  ownerRead('after', o.after ?? MUT),
]
const without = (arms: readonly Arm[], id: string): Arm[] => arms.filter(a => a.id !== id)
const before = (arms: readonly Arm[], id: string, extra: Arm): Arm[] =>
  arms.flatMap(a => (a.id === id ? [extra, a] : [a]))

/** A planted row deleted by the prober: owner read before, outsider delete refused, owner 404 after. */
const deleteArms = (afterStatus = 404, ctl = true): Arm[] => [
  mintProject,
  ownerRead('own'),
  ...(ctl ? [arm('ctl', OSCAR, 'DELETE', ITEM, 403, { response: { error: 'forbidden' } })] : []),
  alive,
  // `own-alive` is credential-gated (anonymous refused): the owner credential is still honoured after the 404.
  arm('anon-me', null, 'GET', '/api/me', 401, { response: { error: 'unauthorized' } }),
  ownerRead('before'),
  arm('prb', MALLORY, 'DELETE', ITEM, 204),
  arm('after', ALICE, 'GET', ITEM, afterStatus, { response: { error: 'gone' } }),
  arm('own-alive', ALICE, 'GET', '/api/me', 200, { response: { ok: true } }),
]

test('bridge removal: the planted-row HTTP bridges and their orphaned helpers are gone', async () => {
  for (const f of [
    'planted-row-read-binding.ts',
    'tenancy-created-id-html-read-dbplant.ts',
    'planted-row-target.ts',
  ])
    assert.equal(existsSync(join(ROOT, 'src/server/kernel/support', f)), false, f)
  const htmlRead = await import('../src/server/kernel/support/id-segment.ts')
  const idPlane = await import('../src/server/kernel/support/object-binding-id-plane.ts')
  assert.equal('dbPlantedInPlaceHtmlReadId' in htmlRead, false)
  assert.equal('plantedQuietDenials' in idPlane, false)
  assert.equal('ownerWriteNamesProber' in idPlane, false)
  assert.deepEqual(Object.keys(plane).sort(), [
    'CREATE_METHODS',
    'free',
    'queryFree',
    'responseCarries',
    'responseMayCarry',
    'responseText',
    'sealedRef',
  ])
})

test('sealed response plane: credit and veto polarity, query-free targets', () => {
  const fact = (path: string, body: string) =>
    buildOracleFactGraph([
      {
        exchangeId: 'r1',
        seq: 1,
        origin: ORIGIN,
        method: 'GET',
        path,
        requestHeaders: { authorization: 'Bearer alice-token' },
        status: 200,
        responseHeaders: { 'content-type': 'text/html' },
        responseBody: body,
        actorPersona: 'alice',
        actorTenant: 'tenant-a',
        actorRole: 'member',
      },
    ]).exchanges[0]!
  const shown = fact('/items/7731', `<p>${CANARY}</p>`)
  assert.equal(plane.responseCarries(shown, CANARY), true)
  assert.equal(plane.responseMayCarry(shown, CANARY), true)
  assert.equal(plane.queryFree(shown), true)
  const hidden = fact('/items/7731?view=full', '<p>redacted</p>')
  assert.equal(plane.responseCarries(hidden, CANARY), false)
  assert.equal(plane.responseMayCarry(hidden, CANARY), false)
  assert.equal(plane.queryFree(hidden), false)
  assert.equal(plane.free('/items/7731', '?#%'), true)
  assert.equal(plane.free('/items/7731%2F', '?#%'), false)
  assert.equal(plane.CREATE_METHODS.has('PATCH'), true)
  assert.equal(plane.CREATE_METHODS.has('GET'), false)
})
