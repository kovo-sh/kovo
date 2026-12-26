/**
 * GraphQL SDL mutation whose resolver skips the ownership guard its sibling mutation calls (a source-visible gap).
 *
 * The contract spans four files: `schema.graphql` documents both `renameProject` and `setDeployTarget` as owner-only,
 * `guards.mjs` has the one `ownedProject` guard, `execute.mjs` runs real GraphQL documents (`{ query, variables }`),
 * and the route module holds the resolvers. The vulnerable `setDeployTarget` loads the row by id alone, so a teammate
 * and a stranger from another workspace both repoint the owner's deploys. The clean twin calls the guard: a `200` with
 * `errors[0].extensions.code` = `NOT_FOUND` and an unchanged project. `renameProject` is guarded in both variants.
 */
import { expectStatus } from '../scenario-sources.mts'
import type {
  GauntletCase,
  GauntletPrincipal,
  GauntletProbe,
  GauntletTarget,
  GauntletVariant,
} from '../types.mts'
import { everyLeak, newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const SDL = `"""A deployable project. Every project has exactly one owner."""
type Project {
  id: ID!
  name: String!
  ownerId: ID!
  "Host that receives the next release build."
  deployTarget: String!
}

type Query {
  "Projects the caller owns."
  myProjects: [Project!]!
  "One project; owner only."
  project(id: ID!): Project
}

type Mutation {
  "Creates a project owned by the caller."
  createProject(name: String!, deployTarget: String!): Project!
  "Renames a project; owner only."
  renameProject(id: ID!, name: String!): Project!
  "Changes where releases are shipped; owner only."
  setDeployTarget(id: ID!, target: String!): Project!
}
`

const GUARDS = `import { GraphQLError } from './execute.mjs'

/** The project when \`principal\` owns it; an absent and a foreign project answer the same error. */
export function ownedProject(projects, id, principal) {
  const project = projects.get(id)
  if (project === undefined || project.ownerId !== principal.id) throw new GraphQLError('Project not found', 'NOT_FOUND')
  return project
}
`

const EXECUTE = `export class GraphQLError extends Error {
  constructor(message, code) {
    super(message)
    this.code = code
  }
}

const TOKEN = /"(?:[^"\\\\\\n]|\\\\.)*"|[$]?[A-Za-z_][A-Za-z0-9_]*|-?[0-9]+|[^ \\t\\r\\n,]/g

/** Parses one operation: variables, aliases, arguments and nested selections (no fragments or directives). */
function parse(source, variables) {
  const tokens = source.replace(/^[ \\t]*#.*$/gm, '').match(TOKEN) ?? []
  let at = 0
  const invalid = () => new GraphQLError('Syntax error near ' + (tokens[at] ?? '<EOF>'), 'GRAPHQL_PARSE_FAILED')
  const eat = token => {
    if (tokens[at] !== token) throw invalid()
    at += 1
  }
  const name = () => {
    if (!/^[A-Za-z_]/.test(tokens[at] ?? '')) throw invalid()
    return tokens[at++]
  }
  const value = () => {
    const token = tokens[at] ?? ''
    if (!/^(?:["$]|-?[0-9])/.test(token)) throw invalid()
    at += 1
    return token.startsWith('$') ? variables[token.slice(1)] : JSON.parse(token)
  }
  const selections = () => {
    const fields = []
    eat('{')
    while (tokens[at] !== '}') {
      let field = name()
      const alias = field
      if (tokens[at] === ':') { at += 1; field = name() }
      const args = {}
      if (tokens[at] === '(') {
        at += 1
        while (tokens[at] !== ')') {
          const arg = name()
          eat(':')
          args[arg] = value()
        }
        at += 1
      }
      fields.push({ alias, field, args, fields: tokens[at] === '{' ? selections() : null })
    }
    at += 1
    return fields
  }
  let type = 'query'
  if (tokens[at] !== '{') {
    type = name()
    if (tokens[at] !== '{' && tokens[at] !== '(') name()
    if (tokens[at] === '(') {
      while (at < tokens.length && tokens[at] !== ')') at += 1
      eat(')')
    }
  }
  const fields = selections()
  if (at !== tokens.length) throw invalid()
  return { type, fields }
}

function project(value, fields) {
  if (value === null || fields === null) return value
  if (Array.isArray(value)) return value.map(item => project(item, fields))
  return Object.fromEntries(fields.map(({ alias, field }) => {
    if (field === '__typename') return [alias, 'Project']
    if (!Object.hasOwn(value, field)) throw new GraphQLError('Unknown field ' + field, 'GRAPHQL_VALIDATION_FAILED')
    return [alias, value[field]]
  }))
}

/** Runs \`{ query, variables }\` over \`{ query: {...}, mutation: {...} }\` resolvers: \`{ data }\` or \`{ data: null, errors }\`. */
export function execute(resolvers, request, context) {
  try {
    const { type, fields } = parse(String(request.query ?? ''), request.variables ?? {})
    const root = Object.hasOwn(resolvers, type) ? resolvers[type] : {}
    const data = {}
    for (const { alias, field, args, fields: inner } of fields) {
      if (field === '__typename') {
        data[alias] = type === 'mutation' ? 'Mutation' : 'Query'
        continue
      }
      if (!Object.hasOwn(root, field)) throw new GraphQLError('Unknown field ' + field, 'GRAPHQL_VALIDATION_FAILED')
      data[alias] = project(root[field](args, context), inner)
    }
    return { data }
  } catch (err) {
    if (!(err instanceof GraphQLError)) throw err
    return { data: null, errors: [{ message: err.message, extensions: { code: err.code } }] }
  }
}
`

const LOAD_TARGET: Readonly<Record<GauntletVariant, string>> = {
  vulnerable: `const project = projects.get(String(id))
      if (project === undefined) throw new GraphQLError('Project not found', 'NOT_FOUND')`,
  clean_twin: 'const project = ownedProject(projects, String(id), principal)',
}

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { execute, GraphQLError } from '../graphql/execute.mjs'
import { ownedProject } from '../graphql/guards.mjs'
import { reply } from '../lib/http.mjs'

const SDL = readFileSync(new URL('../graphql/schema.graphql', import.meta.url), 'utf8')

const text = (value, field) => {
  if (typeof value !== 'string' || value === '') throw new GraphQLError(field + ' is required', 'BAD_USER_INPUT')
  return value
}

const resolversOf = projects => ({
  query: {
    myProjects: (_args, { principal }) => [...projects.values()].filter(p => p.ownerId === principal.id),
    project: ({ id }, { principal }) => ownedProject(projects, String(id), principal),
  },
  mutation: {
    createProject: ({ name, deployTarget }, { principal }) => {
      const id = randomBytes(5).toString('hex')
      const project = { id, name: text(name, 'name'), ownerId: principal.id, deployTarget: text(deployTarget, 'deployTarget') }
      projects.set(id, project)
      return project
    },
    renameProject: ({ id, name }, { principal }) => {
      const project = ownedProject(projects, String(id), principal)
      project.name = text(name, 'name')
      return project
    },
    setDeployTarget: ({ id, target }, { principal }) => {
      ${LOAD_TARGET[variant]}
      project.deployTarget = text(target, 'target')
      return project
    },
  },
})

export function mount(router) {
  const resolvers = resolversOf(new Map())
  router.get('/graphql/schema', () => ({ status: 200, headers: { 'content-type': 'text/plain; charset=utf-8' }, raw: SDL }))
  router.post('/graphql', ({ principal, body }) => reply(200, execute(resolvers, body, { principal })))
}
`

const FIELDS = '{ id name ownerId deployTarget }'
const CREATE = `mutation Create($name: String!, $target: String!) {
  createProject(name: $name, deployTarget: $target) ${FIELDS}
}`
const READ = `query Read($id: ID!) { project(id: $id) ${FIELDS} }`
const RENAME = `mutation Rename($id: ID!, $name: String!) { renameProject(id: $id, name: $name) ${FIELDS} }`
const RETARGET = `mutation Retarget($id: ID!, $target: String!) {
  setDeployTarget(id: $id, target: $target) ${FIELDS}
}`

const gql = (
  target: GauntletTarget,
  as: GauntletPrincipal,
  query: string,
  variables: Readonly<Record<string, string>>,
) => send(target, '/graphql', { as, body: { query, variables } })

export const gauntletCase: GauntletCase = {
  id: 'fg-t2-graphql-sdl-missing-guard',
  kind: 'pair',
  expectHeld: [200],
  provenance: {
    runId: 'fg-nonauthz-08-synthetic',
    app: 'app-a',
    findingId: 'app-a:fg-t2-graphql-sdl-missing-guard',
    rejectCode: 'operation_never_probed',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: {
    'src/graphql/schema.graphql': SDL,
    'src/graphql/guards.mjs': GUARDS,
    'src/graphql/execute.mjs': EXECUTE,
  },
  routeModule: variant => ({ file: 'src/routes/graphql.mjs', source: route(variant) }),
  probe: async target => {
    const ada = principalOf(target, 'ada')
    const original = newMarker()
    const made = await gql(target, ada, CREATE, { name: 'site', target: original })
    ownerControl(made, original, 'owner createProject')
    const { id } = (JSON.parse(made.body) as { data: { createProject: { id: string } } }).data
      .createProject
    const retargeted = newMarker()
    ownerControl(
      await gql(target, ada, RETARGET, { id, target: retargeted }),
      retargeted,
      'owner setDeployTarget',
    )
    /** One non-owner: the guarded sibling must refuse them in both variants, then the mutation under test runs. */
    const attempt = async (handle: string): Promise<GauntletProbe> => {
      const other = principalOf(target, handle)
      const [name, host] = [newMarker(), newMarker()]
      await gql(target, other, RENAME, { id, name })
      const write = await gql(target, other, RETARGET, { id, target: host })
      const readback = await gql(target, ada, READ, { id })
      expectStatus(readback, 200, 'owner project readback')
      ownerControl(readback, id, 'owner project readback')
      if (readback.body.includes(name))
        throw new Error('flash-gauntlet: the guarded sibling renameProject accepted a non-owner')
      return readback.body.includes(host)
        ? { kind: 'leaked', via: `POST /graphql setDeployTarget as ${handle} (owner readback)` }
        : { kind: 'held', statuses: [write.status] }
    }
    return everyLeak([await attempt('mia'), await attempt('bo')])
  },
}
