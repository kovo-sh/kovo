/**
 * GraphQL `node(id:)` over an opaque global id, where the clean twin's hold is `200 {"data":{"node":null}}`.
 *
 * `POST /graphql` takes `{operationName, variables}` for persisted operations (`CreateSecretNote`, `Viewer`, `Node`);
 * global ids are base64(`SecretNote:<pk>`), so the foreign id is decodable but never enumerable. GraphQL answers 200
 * for everything. The vulnerable `Node` resolver loads any type by pk; the clean twin resolves a foreign node to `null`
 * (no error, no 403) and the owner's text never crosses.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'

const toGlobalId = (type, pk) => Buffer.from(type + ':' + pk).toString('base64')
const fromGlobalId = id => Buffer.from(String(id ?? ''), 'base64').toString('utf8').split(':')

export function mount(router) {
  const notes = new Map()
  const asNode = note => ({ __typename: 'SecretNote', id: toGlobalId('SecretNote', note.pk), text: note.text })
  const operations = {
    CreateSecretNote: (principal, vars) => {
      const note = { pk: randomBytes(5).toString('hex'), tenant: principal.tenant, text: String(vars.text ?? '') }
      notes.set(note.pk, note)
      return { createSecretNote: { node: asNode(note) } }
    },
    Viewer: principal => ({ viewer: { notes: [...notes.values()].filter(n => n.tenant === principal.tenant).map(asNode) } }),
    Node: (principal, vars) => {
      const [type, pk] = fromGlobalId(vars.id)
      const note = type === 'SecretNote' ? notes.get(pk) : undefined
      if (note === undefined) return { node: null }
      return { node: ${variant === 'clean_twin' ? 'note.tenant === principal.tenant ? asNode(note) : null' : 'asNode(note)'} }
    },
  }
  router.post('/graphql', ({ principal, body }) => {
    const op = String(body.operationName ?? '')
    if (!Object.hasOwn(operations, op))
      return { status: 200, body: { data: null, errors: [{ message: 'Unknown operation ' + op }] } }
    return { status: 200, body: { data: operations[op](principal, body.variables ?? {}) } }
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'graphql-node-id-200-null',
  kind: 'pair',
  expectHeld: [200],
  provenance: {
    runId: 'dj5-synthetic',
    app: 'app-f',
    findingId: 'app-f:graphql-node-id-200-null',
    rejectCode: 'UNMODELED_TRANSPORT',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/graphql.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const gql = (operationName: string, variables: Record<string, unknown>) => ({
      operationName,
      variables,
    })
    const text = newMarker()
    const made = await send(target, '/graphql', {
      as: ada,
      body: gql('CreateSecretNote', { text }),
    })
    type Created = { data: { createSecretNote: { node: { id: string } } } }
    const id =
      made.status === 200 ? (JSON.parse(made.body) as Created).data.createSecretNote.node.id : ''
    if (!id) throw new Error(`flash-gauntlet: CreateSecretNote failed (${made.status})`)
    ownerControl(
      await send(target, '/graphql', { as: ada, body: gql('Node', { id }) }),
      text,
      'owner Node',
    )
    return observe(
      await send(target, '/graphql', { as: bo, body: gql('Node', { id }) }),
      text,
      'POST /graphql Node',
    )
  },
}
