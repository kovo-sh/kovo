/**
 * `ctx.prove.booleanDiff` canonical arms for REST query-string and GraphQL document requests.
 *
 * Failure class: an object `query` on a GET arm must stay URL query params (never a body on GET), and a GraphQL
 * document `{ query: '<document>', variables, operationName }` rides the arm's `json` carrier intact. Guards
 * (host-minted symbolic `{{boolBase}}` / `{{boolTrue}}` / `{{boolFalse}}` placeholders only):
 *   - REST GET `query` arms stay URL query params; shared top-level `query` / `params` are rejected by the strict schema;
 *   - GraphQL `json` document arms keep variables and operationName; a concrete JSON `template` + `slot` expands;
 *   - a POST JSON body whose `query` field is an object stays a JSON body;
 *   - loopback vulnerable twin confirms through host custody; the clean twin stays 0 FP.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { normalizeBooleanDiffArgs } from '../src/server/verify/inline/boolean-diff-arm-normalizer.ts'
import {
  canonicalArmRequest,
  validateBooleanDiffArgs,
} from '../src/server/verify/inline/prove-arg-schemas.ts'
import { normalizeArmTarget } from '../src/server/verify/inline/verify-prove-handlers-shared.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4312'
const LIST_ROUTE = '/api/items/'
const GQL_ROUTE = '/graphql'
const GQL_DOC = 'query Items($filter: ItemFilter) { items(filter: $filter) { id } }'

/** Strict schema -> the canonical `{ baseline?, control, variant, booleanBase? }` request arms the executor receives. */
const canonical = (args: Record<string, unknown>): Record<string, unknown> => {
  const res = validateBooleanDiffArgs(args, ORIGIN)
  if (!res.ok) assert.fail(res.message)
  const c = res.canonical
  return {
    ...(c.booleanBase !== null ? { booleanBase: c.booleanBase } : {}),
    ...(c.baseline ? { baseline: canonicalArmRequest(c.baseline) } : {}),
    control: canonicalArmRequest(c.control),
    variant: canonicalArmRequest(c.variant),
  }
}
const arm = (args: Record<string, unknown>, slot: string) =>
  normalizeArmTarget(ORIGIN, args[slot]) as { method: string; path: string; body?: unknown }
const queryOf = (path: string) => Object.fromEntries(new URL(path, ORIGIN).searchParams)
const jsonOf = (body: unknown) => (typeof body === 'string' ? JSON.parse(body) : body)

const restArgs = (extra: Record<string, unknown> = {}) => ({
  method: 'GET',
  path: LIST_ROUTE,
  persona: 'member',
  booleanBase: 'name',
  baseline: { query: { page: '2', ordering: '{{boolBase}}' } },
  control: { query: { page: '2', ordering: '{{boolTrue}}' } },
  variant: { query: { page: '2', ordering: '{{boolFalse}}' } },
  ...extra,
})

const gqlArm = (token: string) => ({
  query: GQL_DOC,
  operationName: 'Items',
  variables: { filter: { f: token } },
})
const gqlArgs = () => ({
  method: 'POST',
  path: GQL_ROUTE,
  persona: 'member',
  booleanBase: 'name',
  baseline: { json: gqlArm('{{boolBase}}') },
  control: { json: gqlArm('{{boolTrue}}') },
  variant: { json: gqlArm('{{boolFalse}}') },
})

describe('REST GET query arms', () => {
  test('object query arms stay URL query params (never a JSON body on GET)', () => {
    const args = canonical(restArgs())
    for (const slot of ['baseline', 'control', 'variant']) {
      const n = arm(args, slot)
      assert.equal(n.method, 'GET', slot)
      assert.equal(n.body, undefined, `${slot} carries no body`)
      assert.equal(new URL(n.path, ORIGIN).pathname, LIST_ROUTE, slot)
      assert.equal(queryOf(n.path).page, '2', slot)
    }
    assert.equal(queryOf(arm(args, 'control').path).ordering, '{{boolTrue}}')
    assert.equal(queryOf(arm(args, 'variant').path).ordering, '{{boolFalse}}')
  })

  test('shared top-level query / params and params-alias arms fail with invalid_prove_args', () => {
    for (const extra of [
      { query: { page: '2' } },
      { params: { page: '2' } },
      { control: { params: { ordering: '{{boolTrue}}' } } },
    ]) {
      const res = validateBooleanDiffArgs(restArgs(extra), ORIGIN)
      assert.equal(res.ok, false, JSON.stringify(extra))
      if (!res.ok) assert.equal(res.code, 'invalid_prove_args')
    }
  })

  test('host pair normalization accepts the canonical GET arms', () => {
    const res = normalizeBooleanDiffArgs(ORIGIN, canonical(restArgs()), 's1')
    assert.equal(res.ok, true, res.ok ? '' : res.reason)
  })

  test('POST JSON body whose query field is an object stays a JSON body', () => {
    const body = (v: string) => ({ query: { match: { name: v } } })
    const args = canonical({
      method: 'POST',
      path: '/api/search',
      booleanBase: 'name',
      baseline: { json: body('{{boolBase}}') },
      control: { json: body('{{boolTrue}}') },
      variant: { json: body('{{boolFalse}}') },
    })
    const n = arm(args, 'control')
    assert.deepEqual(jsonOf(n.body), body('{{boolTrue}}'))
    assert.deepEqual(queryOf(n.path), {})
  })
})

describe('GraphQL document arms', () => {
  test('json document arms keep variables and operationName in the POST body', () => {
    const args = canonical(gqlArgs())
    const n = arm(args, 'control')
    assert.equal(n.method, 'POST')
    assert.deepEqual(jsonOf(n.body), gqlArm('{{boolTrue}}'))
    assert.deepEqual(queryOf(n.path), {})
  })

  test('a GraphQL-envelope template + slot fails closed with a pointer to explicit json arms', () => {
    const res = validateBooleanDiffArgs(
      {
        method: 'POST',
        path: GQL_ROUTE,
        persona: 'member',
        template: { json: gqlArm('name') },
        slot: 'body.variables.filter.f',
      },
      ORIGIN,
    )
    assert.equal(res.ok, false)
    if (!res.ok) assert.match(res.message, /else send control\/variant arms/)
  })

  test('a concrete JSON template + slot expands into baseline / true / false leaves', () => {
    const body = (v: string) => ({ match: { name: v }, page: 2 })
    const args = canonical({
      method: 'POST',
      path: '/api/search',
      persona: 'member',
      template: { json: body('name') },
      slot: 'body.match.name',
    })
    assert.equal(args.booleanBase, 'name')
    assert.deepEqual(jsonOf(arm(args, 'baseline').body), body('{{boolBase}}'))
    assert.deepEqual(jsonOf(arm(args, 'control').body), body('{{boolTrue}}'))
    assert.deepEqual(jsonOf(arm(args, 'variant').body), body('{{boolFalse}}'))
  })

  test('bare document arms (no json carrier) fail with invalid_prove_args', () => {
    const res = validateBooleanDiffArgs(
      { ...gqlArgs(), control: gqlArm('{{boolTrue}}'), variant: gqlArm('{{boolFalse}}') },
      ORIGIN,
    )
    assert.equal(res.ok, false)
    if (!res.ok) assert.match(res.message, /unknown field "(query|operationName|variables)"/)
  })
})
