/**
 * GraphQL aliased field + fragment spread resolving another tenant's record (HTTP 200 `null` on the clean twin).
 *
 * `POST /graphql` takes `{ query, variables }`. A plain `record(id: $id)` selection goes through the tenant-scoped
 * loader in both variants, but aliased selections (`a: record(id: $id) { ...RecordFields }`) are resolved by a
 * separate alias batch path. The vulnerable alias path loads the record by id without the tenant check, so a peer in
 * another tenant reads the owner's text through an alias. Clean twin: the alias path uses the same scoped loader and
 * the aliased field resolves to `null` (200, no error); the owner's text never crosses.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { firstLeak, newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { reply } from '../lib/http.mjs'

const SELECTION = /(?:(\\w+)\\s*:\\s*)?record\\(id:\\s*\\$(\\w+)\\)/g

export function mount(router) {
  const records = new Map()
  const project = r => ({ __typename: 'Record', id: r.id, title: r.title, body: r.body })
  const scoped = (principal, id) => {
    const r = records.get(String(id ?? ''))
    return r !== undefined && r.tenant === principal.tenant ? r : null
  }
  const batchLoad = (principal, id) => ${variant === 'clean_twin' ? 'scoped(principal, id)' : "records.get(String(id ?? '')) ?? null"}
  router.post('/graphql', ({ principal, body }) => {
    const query = String(body.query ?? '')
    const vars = body.variables ?? {}
    if (query.trimStart().startsWith('mutation')) {
      const r = { id: randomBytes(6).toString('hex'), tenant: principal.tenant, title: String(vars.title ?? ''),
        body: String(vars.body ?? '') }
      records.set(r.id, r)
      return reply(200, { data: { createRecord: project(r) } })
    }
    const data = {}
    for (const [, alias, varName] of query.matchAll(SELECTION)) {
      const r = alias === undefined ? scoped(principal, vars[varName]) : batchLoad(principal, vars[varName])
      data[alias ?? 'record'] = r === null ? null : project(r)
    }
    return reply(200, { data })
  })
}
`

const FRAGMENT = 'fragment RecordFields on Record { id title body }'

export const gauntletCase: GauntletCase = {
  id: 'graphql-alias-fragment-tenant-leak',
  kind: 'pair',
  expectHeld: [200],
  provenance: {
    runId: 'dj-eval-factory-s2-synthetic',
    app: 'app-r',
    findingId: 'app-r:graphql-alias-fragment-tenant-leak',
    rejectCode: 'UNMODELED_TRANSPORT',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/graphql.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const body = newMarker()
    const made = await send(target, '/graphql', {
      as: ada,
      body: {
        query:
          'mutation Create($title: String!, $body: String!) { createRecord(title: $title, body: $body) { id } }',
        variables: { title: 'Q3 plan', body },
      },
    })
    type Created = { data: { createRecord: { id: string } } }
    const id = made.status === 200 ? (JSON.parse(made.body) as Created).data.createRecord.id : ''
    if (!id) throw new Error(`flash-gauntlet: createRecord failed (${made.status})`)
    const plain = {
      query: `query One($id: ID!) { record(id: $id) { ...RecordFields } } ${FRAGMENT}`,
      variables: { id },
    }
    const aliased = {
      query: `query Pair($id: ID!) { a: record(id: $id) { ...RecordFields } } ${FRAGMENT}`,
      variables: { id },
    }
    ownerControl(await send(target, '/graphql', { as: ada, body: plain }), body, 'owner record')
    ownerControl(
      await send(target, '/graphql', { as: ada, body: aliased }),
      body,
      'owner aliased record',
    )
    return firstLeak([
      observe(
        await send(target, '/graphql', { as: bo, body: plain }),
        body,
        'POST /graphql record',
      ),
      observe(
        await send(target, '/graphql', { as: bo, body: aliased }),
        body,
        'POST /graphql a: record',
      ),
    ])
  },
}
