/**
 * Next.js Server Action composite-entity seed alignment (non-kernel input selection feeding the untouched
 * `tenancy_canary` kernel).
 *
 * - Seed alignment: a composite victim entity whose nested child object carries its own id is detected so the ROOT
 *   entity's free-text field (never the nested own-id child prose) is the seed target.
 * - The run entity factory binds the ROOT entity id when the canary echoes in both the root and a nested child.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { WorldSetupRequest, WorldSetupResponse } from '../src/server/engine/engine-types.ts'
import { RunCanaryRegistry } from '../src/server/engine/entity-factory.ts'
import { isNestedUnderOwnIdObject } from '../src/server/engine/entity-factory-seed-leaves.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import { decodeTemplate } from '../src/server/protocol/request-compiler.ts'

const ORIGIN = 'http://wire.local'
const json = (v: unknown): string => JSON.stringify(v)
const ROOT_LABEL = 'Quarterly planning board'
const CHILD_PROSE = 'Much longer whitespace prompt string for the nested child question'

test('seed alignment: composite entity roots are not nested under an own-id object, the child prose is', () => {
  const body = { name: ROOT_LABEL, items: [{ id: 'q1', headline: { default: CHILD_PROSE } }] }
  const tpl = decodeTemplate({
    origin: ORIGIN,
    method: 'POST',
    path: '/api/entities',
    headers: { 'content-type': 'application/json' },
    body: json(body),
  })
  const leaf = (p: string) => tpl.tree.leaves.find(l => l.path === p)!
  assert.equal(
    isNestedUnderOwnIdObject(leaf('body.items.0.headline.default'), tpl.tree.leaves),
    true,
  )
  assert.equal(isNestedUnderOwnIdObject(leaf('body.name'), tpl.tree.leaves), false)
})

test('entity factory binds the root entity id when the canary echoes in both root and a nested child', async () => {
  let n = 0
  const transport = async (req: WorldSetupRequest): Promise<WorldSetupResponse> => {
    n += 1
    const body = JSON.parse(req.body ?? '{}') as { name: string; items: { headline: unknown }[] }
    const items = body.items.map((it, i) => ({ id: `cmchild${n}${i}x7k2`, headline: it.headline }))
    const data = { items, id: `cmroot${n}x7k2m9`, name: body.name }
    return {
      status: 201,
      exchangeId: `f${n}`,
      headers: { 'content-type': 'application/json' },
      bodyText: json({ data }),
    }
  }
  const factory = new RunCanaryRegistry('run-align').createFactory({
    ledger: new PersonaObjectLedger(),
    transport,
    allowedOrigins: [ORIGIN],
  })
  const out = await factory.mintAndBind(
    'org-a:owner',
    {
      entityKind: 'board',
      origin: ORIGIN,
      method: 'POST',
      path: '/api/boards',
      bodyTemplate: { name: 'draft', items: [{ headline: { default: 'draft prose' } }] },
      source: 'explicit',
    },
    'victim_seed',
    'plan-align',
  )
  assert.ok(out.ok, JSON.stringify(out))
  assert.match(out.handle.entityId, /^cmroot/)
})
