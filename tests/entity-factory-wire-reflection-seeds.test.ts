import assert from 'node:assert/strict'
import test from 'node:test'
import type { CapturedWireFrame } from '../src/server/core/ports/run-graph.ts'
import { recipeFromFrame } from '../src/server/engine/entity-factory-recipes.ts'

/** A recorded JSON create: request body in, JSON response out (minted id `n_77` absent from the request). */
function createFrame(req: unknown, res: unknown, entityIds: readonly string[]): CapturedWireFrame {
  return {
    captureId: 'cap-1',
    persona: 'org-a:owner',
    origin: 'http://app.test',
    method: 'POST',
    pathAndQuery: '/api/notes',
    pathTemplate: '/api/notes',
    pathTruncated: false,
    requestHeaders: { 'content-type': 'application/json' },
    csrfHeaderName: null,
    rawRequestBody: JSON.stringify(req),
    requestBodyTruncated: false,
    status: 201,
    responseHeaders: { 'content-type': 'application/json' },
    responseMediaType: 'application/json',
    rawResponseBody: JSON.stringify(res),
    responseBodyTruncated: false,
    hostExchangeId: null,
    transport: 'rest',
    operationKey: 'POST /api/notes',
    isMutation: true,
    entityIds,
    capturedAtMs: 0,
  }
}

const slotOf = (f: CapturedWireFrame): string | undefined => recipeFromFrame(f, [f])?.canarySlot

test('echoed prose outranks an echoed closed-set leaf', () => {
  const f = createFrame(
    { kind: 'alpha', title: 'Spare gadget' },
    { id: 'n_77', kind: 'alpha', title: 'Spare gadget' },
    ['n_77'],
  )
  assert.equal(slotOf(f), 'body.title')
})

test('a lone echoed closed-set title is demoted, not filtered: it still yields a slot', () => {
  const f = createFrame({ title: 'notes' }, { id: 'n_77', title: 'notes' }, ['n_77'])
  assert.equal(slotOf(f), 'body.title')
})

test('a closed-set leaf the server did not echo is never a slot', () => {
  const f = createFrame({ title: 'notes' }, { id: 'n_77', title: 'Untitled' }, ['n_77'])
  assert.equal(slotOf(f), undefined)
})

test('echoed nested child ids and request-carried entity ids stay excluded', () => {
  const f = createFrame(
    { parent: 'p_12', items: [{ id: 'c9', label: 'notes' }] },
    { id: 'n_77', parent: 'p_12', items: [{ id: 'c9', label: 'notes' }] },
    ['n_77', 'p_12', 'c9'],
  )
  const recipe = recipeFromFrame(f, [f])
  assert.ok(recipe)
  assert.deepEqual(recipe.idLiterals, ['p_12', 'c9'])
  assert.equal(recipe.canarySlot, 'body.items.0.label')
})
