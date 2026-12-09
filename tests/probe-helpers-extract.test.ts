import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { xmlCanaryPayloadViolation } from '../src/server/core/xml/xml-input-validate.ts'
import { parseGraphqlSdlOperations } from '../src/server/discovery/audit/data-access-obligations.ts'
import { countDetectorHypotheses, DETECTORS } from '../src/server/discovery/detectors/index.ts'
import type { ProgramGraph } from '../src/server/discovery/graph/program-graph.ts'
import { createGraphView } from '../src/server/discovery/graph/view.ts'
import type {
  Detector,
  DiscoveredParamCandidate,
  EndpointObservation,
  GraphView,
  Phase0TruncationRecord,
  SurfaceView,
} from '../src/server/discovery/spi.ts'
import {
  parseGraphqlIntrospection,
  parseGraphqlSdl,
} from '../src/server/discovery/surface/graphql-schema-parser.ts'

const ORIGIN = 'https://app.fixture.test'

function endpoint(
  method: string,
  routeTemplate: string,
  extra: Partial<EndpointObservation> = {},
): EndpointObservation {
  return { origin: ORIGIN, method, path: routeTemplate, routeTemplate, source: 'fixture', ...extra }
}

function param(
  method: string,
  routeTemplate: string,
  name: string,
  location: DiscoveredParamCandidate['location'],
): DiscoveredParamCandidate {
  return {
    origin: ORIGIN,
    method,
    routeTemplate,
    name,
    location,
    source: 'fixture',
    confidence: 0.8,
  }
}

function emptyGraph(): ProgramGraph {
  return {
    filesScanned: 0,
    frameworks: [],
    routes: [],
    globalMiddleware: [],
    warnings: [],
    nodes: [],
    edges: [],
  }
}

/** Reference: the former rank-and-slice planner, reduced to the summary tuple Phase-0 reports. */
function referenceSummary(
  view: GraphView,
  surface: SurfaceView,
  detectors: readonly Detector[],
  max: number,
) {
  let total = 0
  const byProbeClass: Record<string, number> = {}
  const truncations: Phase0TruncationRecord[] = []
  const limit = Math.max(0, Math.floor(max))
  for (const detector of detectors) {
    const ranked = [...detector.hypotheses(view, surface)].sort(
      (a, b) => b.confidence - a.confidence || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0),
    )
    const kept = ranked.slice(0, limit)
    total += kept.length
    if (kept.length > 0)
      byProbeClass[detector.probeClass] = (byProbeClass[detector.probeClass] ?? 0) + kept.length
    if (ranked.length > limit)
      truncations.push({
        providerId: detector.id,
        budget: 'maxHypothesesPerDetector',
        limit,
        dropped: ranked.length - limit,
      })
  }
  return { total, byProbeClass, truncations }
}

function populatedSurface(paramCount: number): SurfaceView {
  return {
    origins: [ORIGIN],
    endpoints: [
      endpoint('GET', '/api/search'),
      endpoint('GET', '/api/orders/:id'),
      endpoint('PATCH', '/api/orders/:id'),
      endpoint('POST', '/webhooks/billing'),
      endpoint('POST', '/graphql'),
      endpoint('GET', '/missing', { soft404: true }),
    ],
    params: Array.from({ length: paramCount }, (_, i) =>
      param(i % 2 ? 'POST' : 'GET', '/api/search', `q${i}`, i % 2 ? 'json' : 'query'),
    ),
    schemas: [],
  }
}

describe('probe helper extraction', () => {
  test('detector ids keep the family:class shape for every probe class', () => {
    assert.deepEqual(
      DETECTORS.map(d => d.id),
      [
        'jwt:auth_protocol_audit',
        'authz:authz_matrix',
        'cache:cache_poison_deception',
        'injection:command_injection',
        'csrf:csrf_state_change',
        'graphql:graphql_audit',
        'mass_assignment:mass_assignment',
        'injection:nosqli_type',
        'open_redirect:open_redirect_differential',
        'traversal:path_traversal_benign',
        'injection:sqli_boolean',
        'injection:sqli_time_diff',
        'ssrf:ssrf_canary',
        'injection:ssti_math',
        'webhook:webhook_signature_bypass',
        'workflow:workflow_invariant',
        'xss:xss_context',
        'xxe:xxe_canary',
      ],
    )
  })

  test('counts-only detector summary matches the rank-and-slice reference on empty, populated, and overflowing surfaces', () => {
    const view = createGraphView(emptyGraph())
    const empty: SurfaceView = { origins: [], endpoints: [], params: [], schemas: [] }
    assert.deepEqual(countDetectorHypotheses(view, empty), {
      total: 0,
      byProbeClass: {},
      truncations: [],
    })
    assert.deepEqual(
      countDetectorHypotheses(view, empty),
      referenceSummary(view, empty, DETECTORS, 64),
    )

    const populated = populatedSurface(4)
    const counts = countDetectorHypotheses(view, populated)
    assert.ok(counts.total > 0)
    assert.equal(counts.truncations.length, 0)
    assert.deepEqual(counts, referenceSummary(view, populated, DETECTORS, 64))

    const overflowing = populatedSurface(9)
    const capped = countDetectorHypotheses(view, overflowing, DETECTORS, 3)
    assert.deepEqual(capped, referenceSummary(view, overflowing, DETECTORS, 3))
    assert.equal(capped.byProbeClass.sqli_boolean, 3)
    const sqli = capped.truncations.find(t => t.providerId === 'injection:sqli_boolean')
    assert.deepEqual(sqli, {
      providerId: 'injection:sqli_boolean',
      budget: 'maxHypothesesPerDetector',
      limit: 3,
      dropped: 6,
    })
    assert.deepEqual(
      countDetectorHypotheses(view, overflowing, DETECTORS, 0),
      referenceSummary(view, overflowing, DETECTORS, 0),
    )
  })

  test('parseGraphqlIntrospection unwraps NON_NULL/LIST wrappers and skips meta and non-object types', () => {
    const named = (name: string) => ({ kind: 'SCALAR', name })
    const schema = parseGraphqlIntrospection({
      queryType: { name: 'Root' },
      mutationType: null,
      types: [
        {
          kind: 'OBJECT',
          name: '__Schema',
          fields: [{ name: 'types', args: [], type: named('String') }],
        },
        { kind: 'ENUM', name: 'Color', fields: [{ name: 'red', args: [], type: named('String') }] },
        {
          kind: 'OBJECT',
          name: 'Root',
          fields: [
            {
              name: 'item',
              args: [
                { name: 'id', type: { kind: 'NON_NULL', ofType: named('ID') } },
                { name: 'tags', type: { kind: 'LIST', ofType: named('String') } },
              ],
              type: {
                kind: 'LIST',
                ofType: { kind: 'NON_NULL', ofType: { kind: 'OBJECT', name: 'Item' } },
              },
            },
            { args: [], type: named('String') },
          ],
        },
        'garbage',
      ],
    })
    assert.deepEqual(schema, {
      queryType: 'Root',
      mutationType: null,
      types: {
        Root: [
          {
            name: 'item',
            args: [
              { name: 'id', typeName: 'ID', isNonNull: true, isList: false, rawType: 'ID!' },
              {
                name: 'tags',
                typeName: 'String',
                isNonNull: false,
                isList: true,
                rawType: '[String]',
              },
            ],
            returnTypeName: 'Item',
            isList: true,
          },
        ],
      },
    })
    assert.deepEqual(parseGraphqlIntrospection({}), {
      queryType: 'Query',
      mutationType: null,
      types: {},
    })
  })

  test('parseGraphqlSdl yields the same field shape as introspection', () => {
    const schema = parseGraphqlSdl(
      '# c\ntype Query { item(id: ID!, tags: [String]): [Item!] }\ntype Mutation { save(note: String): Item }',
    )
    assert.equal(schema.queryType, 'Query')
    assert.equal(schema.mutationType, 'Mutation')
    assert.deepEqual(
      schema.types.Query![0]!.args.map(a => a.rawType),
      ['ID!', '[String]'],
    )
    assert.equal(schema.types.Query![0]!.returnTypeName, 'Item')
    assert.equal(schema.types.Query![0]!.isList, true)
  })

  test('parseGraphqlSdl merges extend type Query/Mutation blocks in parity with parseGraphqlSdlOperations', () => {
    const sdl = [
      'type Query {\n  me: User\n}',
      'type Mutation {\n  login(email: String!): Session\n}',
      'extend type Query {\n  projects(first: Int): [Project!]!\n  project(id: ID!): Project\n}',
      'extend type Mutation {\n  archiveProject(id: ID!): Project\n}',
      'extend type Query {\n  invoices: [Invoice]\n}',
    ].join('\n\n')
    const schema = parseGraphqlSdl(sdl)
    const ops = parseGraphqlSdlOperations(sdl, 'schema.graphql')
    for (const root of ['Query', 'Mutation'] as const) {
      const fromOps = ops.filter(o => o.type === root).map(o => o.field)
      assert.deepEqual(
        (schema.types[root] ?? []).map(f => f.name),
        fromOps,
        root,
      )
    }
    assert.deepEqual(
      schema.types.Query!.map(f => f.name),
      ['me', 'projects', 'project', 'invoices'],
    )
    assert.equal(schema.types.Query![1]!.args[0]!.rawType, 'Int')
  })

  test('xmlCanaryPayloadViolation admits canary placeholders and names forbidden targets', () => {
    assert.equal(
      xmlCanaryPayloadViolation('<!DOCTYPE a [<!ENTITY e SYSTEM "{{canary_url}}">]><a>&e;</a>'),
      null,
    )
    assert.equal(xmlCanaryPayloadViolation('<a host="{{canary_dns_host}}"/>'), null)
    assert.match(
      xmlCanaryPayloadViolation('<!ENTITY e SYSTEM "file:///etc/hostname"> {{canary_url}}') ?? '',
      /forbidden local-file/,
    )
    assert.match(
      xmlCanaryPayloadViolation('<a>no placeholder</a>') ?? '',
      /must use \{\{canary_url\}\}/,
    )
  })
})
