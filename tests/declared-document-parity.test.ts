import assert from 'node:assert/strict'
import { after, test } from 'node:test'
import { parseJsonOrYaml } from '../src/server/discovery/providers/phase0/surface-parsers.ts'
import { parseJsonOrYamlInWorker } from '../src/server/discovery/providers/phase0/untrusted-tasks.ts'
import { closeSharedUntrustedComputePool } from '../src/server/runtime/sandbox/untrusted-compute-pool.ts'

after(closeSharedUntrustedComputePool)

const simpleDocument = {
  openapi: '3.0.3',
  info: { title: 'Inventory', version: '1.0.0' },
  paths: {},
}

const nestedDocument = {
  ...simpleDocument,
  servers: [{ url: 'https://inventory.example.test/v1' }],
  paths: {
    '/items/{itemId}': {
      get: {
        summary: 'Item # details',
        parameters: [{ $ref: '#/components/parameters/ItemId' }],
        responses: { '200': { description: 'Found' } },
      },
    },
  },
  components: {
    parameters: {
      ItemId: {
        name: 'itemId',
        in: 'path',
        required: true,
        schema: { type: 'integer', minimum: 1 },
      },
    },
  },
}

const nestedYaml = `---
openapi: 3.0.3
info:
  title: Inventory
  version: 1.0.0
servers:
  - url: https://inventory.example.test/v1
paths:
  /items/{itemId}:
    get:
      summary: "Item # details" # keep the quoted hash
      parameters:
        - $ref: '#/components/parameters/ItemId'
      responses:
        '200':
          description: Found
components:
  parameters:
    ItemId:
      name: itemId
      in: path
      required: true
      schema:
        type: integer
        minimum: 1
...`

const fixtures = [
  ['valid JSON with a BOM', '\uFEFF' + JSON.stringify(simpleDocument), simpleDocument],
  [
    'valid YAML',
    'openapi: 3.0.3\ninfo: {"title":"Inventory","version":"1.0.0"}\npaths: {}',
    simpleDocument,
  ],
  ['nested JSON', JSON.stringify(nestedDocument), nestedDocument],
  ['nested YAML', nestedYaml, nestedDocument],
  ['blank document', ' \n', null],
  // The bounded YAML fallback tolerates malformed documents without inventing a paths mapping.
  ['truncated JSON', '{"openapi":"3.0.3","paths":{', {}],
  [
    'malformed YAML paths',
    'openapi: 3.0.3\npaths: [broken',
    { openapi: '3.0.3', paths: '[broken' },
  ],
] as const

for (const [name, raw, expected] of fixtures) {
  test(`declared document parity for ${name}`, async () => {
    assert.deepEqual(parseJsonOrYaml(raw), expected)
    assert.deepEqual(await parseJsonOrYamlInWorker(raw), expected)
  })
}
