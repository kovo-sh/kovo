/**
 * @kernel QA-799f24772 n10: `mutationMayHaveCommitted` reads a `2xx` typed-denied GraphQL mutation as cleanly refused
 * only when no root resolver can have run past its own refusal. Before the fix the rule was "no substantive surviving
 * data", so a committed mutation whose root came back meta-only, `null` without its own error, or nulled by a nested
 * error path (null propagation below the root) left the intervening-mutation window. Clean twins: a root-pathed typed
 * error on a `null` root, and an absent/`null` `data` beside a typed error, still leave the window.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  buildEvidenceFactGraph,
  mutationMayHaveCommitted,
} from '../src/server/kernel/fact-graph/builder.ts'

const DENIED = { message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }
const INTERNAL = { message: 'boom', extensions: { code: 'INTERNAL_SERVER_ERROR' } }
const MUTATION = 'mutation Upd { updateProject(id: "p_1", name: "renamed") { id owner { email } } }'

const windowOf = (responseJson: unknown) => {
  const graph = buildEvidenceFactGraph({
    exchanges: [
      {
        exchangeId: 'mut',
        seq: 1,
        origin: 'http://127.0.0.1:4412',
        method: 'POST',
        status: 200,
        pathAndQuery: '/graphql',
        responseHeaders: { 'content-type': 'application/json' },
        actorPersona: 'member_b',
        requestHeaders: { authorization: 'Bearer member_b' },
        requestJson: { query: MUTATION },
        responseJson,
      },
    ],
  })
  const mut = graph.exchangesById.get('mut')
  assert.ok(mut && !mut.isReadOperation && mut.hasTypedDenialError)
  const inWindow = graph.interveningMutations.some(m => m.exchangeId === 'mut')
  assert.equal(mutationMayHaveCommitted(mut), inWindow)
  return inWindow
}

test('@kernel FP bypass: committed typed-denied GraphQL mutations stay in the commit window', () => {
  const ambiguous: Record<string, unknown> = {
    metaOnlyRoot: {
      data: { updateProject: { __typename: 'Project' } },
      errors: [{ ...DENIED, path: ['updateProject', 'owner'] }],
    },
    nestedPathNullRoot: {
      data: { updateProject: null },
      errors: [{ ...DENIED, path: ['updateProject', 'owner', 'email'] }],
    },
    nestedPathNullData: { data: null, errors: [{ ...DENIED, path: ['updateProject', 'owner'] }] },
    unnamedNullRoot: {
      data: { updateProject: null, audit: null },
      errors: [{ ...DENIED, path: ['audit'] }],
    },
    nullFieldsRoot: {
      data: { updateProject: { id: null } },
      errors: [{ ...DENIED, path: ['updateProject'] }],
    },
    untypedSiblingError: {
      data: { updateProject: null, audit: null },
      errors: [
        { ...DENIED, path: ['updateProject'] },
        { ...INTERNAL, path: ['audit'] },
      ],
    },
    batchItemWithoutErrors: [
      { data: { updateProject: null }, errors: [{ ...DENIED, path: ['updateProject'] }] },
      { data: { updateProject: null } },
    ],
  }
  for (const [name, body] of Object.entries(ambiguous))
    assert.equal(windowOf(body), true, `${name} must stay in the window`)
})

test('@kernel clean twins: root-refused typed denials leave the commit window', () => {
  const refused: Record<string, unknown> = {
    rootPathedNull: {
      data: { updateProject: null },
      errors: [{ ...DENIED, path: ['updateProject'] }],
    },
    nullData: { data: null, errors: [{ ...DENIED, path: ['updateProject'] }] },
    absentData: { errors: [DENIED] },
    typenameBeside: {
      data: { __typename: 'Mutation', updateProject: null },
      errors: [{ ...DENIED, path: ['updateProject'] }],
    },
    batchAllRefused: [
      { data: null, errors: [DENIED] },
      { data: { updateProject: null }, errors: [{ ...DENIED, path: ['updateProject'] }] },
    ],
  }
  for (const [name, body] of Object.entries(refused))
    assert.equal(windowOf(body), false, `${name} must leave the window`)
})
