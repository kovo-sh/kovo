import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  extractApiNamespace,
  extractRouteFamily,
} from '../src/server/core/coverage/obligation-priority.ts'

const V1 = '/api/v1/management'

describe('route family and namespace', () => {
  test('object-id segments collapse into the resource family; namespaces stratify API versions', () => {
    assert.equal(extractRouteFamily(`${V1}/surveys/[surveyId]`, undefined), `${V1}/surveys`)
    assert.equal(extractRouteFamily(`${V1}/surveys`, undefined), `${V1}/surveys`)
    assert.equal(extractRouteFamily('/items/:id/notes/{noteId}', undefined), '/items/notes')
    assert.equal(extractRouteFamily('/items/42', undefined), '/items')
    assert.equal(
      extractRouteFamily('/items/3f2b8c1e-0d4a-4c6b-9e2f-1a2b3c4d5e6f/', undefined),
      '/items',
    )
    assert.equal(extractApiNamespace(`${V1}/surveys/[surveyId]`, undefined), '/api/v1')
    assert.equal(extractApiNamespace('/api/v2/management/responses', undefined), '/api/v2')
    assert.equal(extractApiNamespace('/rest/wikis/xwapp', undefined), '/rest')
    assert.equal(extractApiNamespace('/graphql', undefined), '/graphql')
    assert.equal(extractApiNamespace('/', undefined), '/')
  })
})
