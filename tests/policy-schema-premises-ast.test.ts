/**
 * Parser-based schema role premises (`policy-schema-premises.ts`): the GraphQL SDL lexical scanner (comments, description
 * strings, and multiline field definitions), TS-AST NestJS decorator operation names, wire-key normalization, and the boolean
 * flag guard condition scan. Every positive has a negative control that must bind nothing (0-FP direction).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import {
  BOOLEAN_FLAG_READ_RE,
  booleanFlagGuardPart,
  buildServerActionMap,
  canonicalRoleOperationKey,
  nestGqlOperationHint,
} from '../src/server/discovery/audit/policy-schema-premises.ts'

const modelOf = (files: Readonly<Record<string, string>>): PolicyModel =>
  extractPolicyModel({
    index: {
      files: Object.entries(files).map(([rel, text]) => ({
        rel,
        ext: rel.slice(rel.lastIndexOf('.')),
        text,
      })),
      truncated: false,
      bytesRead: 0,
    },
    env: {},
  })
const schemaPremises = (m: PolicyModel) =>
  m.rolePremises.filter(p => p.kind === 'schema_role_annotation')
const premiseFor = (m: PolicyModel, hint: string) =>
  schemaPremises(m).find(p => p.operationHint === hint)

test('SDL scanner: commented-out fields and directive text inside description strings never bind', () => {
  const m = modelOf({
    'src/schema/comments.graphql': `
"""
type Query { leaked: Int @auth(requires: ADMIN) }
"""
type Query {
  # secrets: [Secret] @auth(requires: ADMIN)
  "Prose mentioning @auth(requires: ADMIN) is not a directive"
  me: User
  """
  Block description: users(first: Int): [User] @hasRole(role: OWNER)
  """
  profile: Profile @auth(requires: USER)
}
`,
  })
  assert.deepEqual(schemaPremises(m), [])
})

test('SDL scanner: multiline arguments, defaults with brackets in strings, and wrapped directives bind the field', () => {
  const text = `type Mutation {
  "Rotate keys"
  rotateKeys(
    reason: String = "close } brace ) paren"
    scopes: [String!] = ["a", "b"]
  ): RotateResult!
    @auth(
      requires: ADMIN
    )
  renameSelf(name: String): User
}
`
  const m = modelOf({ 'src/schema/keys.graphql': text })
  const rotate = premiseFor(m, 'POST /graphql#gql:mutation:rotateKeys')
  assert.deepEqual(rotate?.requiredRoles, ['admin'])
  assert.equal(rotate?.line, 3)
  assert.match(rotate?.evidenceSummary ?? '', /@auth\( requires: ADMIN \) requires admin$/)
  assert.equal(premiseFor(m, 'POST /graphql#gql:mutation:renameSelf'), undefined)
})

test('SDL scanner: a malformed access argument list fails closed and never inherits the type-level role', () => {
  const m = modelOf({
    'src/schema/malformed.graphql': `type Query @hasRole(roles: [ADMIN]) {
  reports: [Report] @auth(requires ADMIN)
  audit: [Entry]
}
`,
  })
  assert.equal(premiseFor(m, 'POST /graphql#gql:query:reports'), undefined)
  assert.deepEqual(premiseFor(m, 'POST /graphql#gql:query:audit')?.requiredRoles, ['admin'])
})

test('SDL scanner: owner / quoted strategy rules admit non-role callers; group rules bind their groups', () => {
  const m = modelOf({
    'src/schema/amplify.graphql': `type Query {
  mine: [Note] @auth(rules: [{ allow: "owner" }, { allow: groups, groups: ["Admin"] }])
  staffOnly: [Note] @auth(rules: [{ allow: "groups", groups: ["Admin"], operations: [read] }])
  admins: [Note] @auth(rules: [{ allow: Groups, groups: ["Admin"] }])
}
extend type Query @hasRole(role: OWNER) {
  ownerReport: Report
}
type QueryRoot {
  ignored: Int @auth(requires: ADMIN)
}
`,
  })
  assert.equal(premiseFor(m, 'POST /graphql#gql:query:mine'), undefined)
  assert.equal(premiseFor(m, 'POST /graphql#gql:query:staffOnly'), undefined)
  assert.deepEqual(premiseFor(m, 'POST /graphql#gql:query:admins')?.requiredRoles, ['admin'])
  assert.deepEqual(premiseFor(m, 'POST /graphql#gql:query:ownerReport')?.requiredRoles, ['owner'])
  assert.equal(premiseFor(m, 'POST /graphql#gql:query:ignored'), undefined)
})

test('NestJS decorator operation names come from the argument AST, never from comments or unrelated strings', () => {
  const key = (args: string): string => nestGqlOperationHint('Query', args, 'method')
  assert.equal(key(`() => User, { nullable: true, name: 'currentUser' }`), key(`'currentUser'`))
  assert.equal(
    key(`'listUsers', { description: "name: 'decoy'" }`),
    'POST /graphql#gql:query:listUsers',
  )
  assert.equal(key(`() => User /* name: 'ghost' */`), 'POST /graphql#gql:query:method')
  assert.equal(key(`() => User, { name: 'not-an-ident' }`), 'POST /graphql#gql:query:method')
  assert.equal(
    key(`() => [User], { name: "byName" } // trailing`),
    'POST /graphql#gql:query:byName',
  )
  assert.equal(key(''), 'POST /graphql#gql:query:method')
})

test('route-shaped operation hints mint canonical keys; anything else stays verbatim', () => {
  assert.equal(
    canonicalRoleOperationKey('  GET\t/api/teams  '),
    canonicalRoleOperationKey('GET /api/teams'),
  )
  assert.equal(canonicalRoleOperationKey('delete team (deleteTeam)'), 'delete team (deleteTeam)')
  assert.equal(canonicalRoleOperationKey('GET /a b'), 'GET /a b')
  assert.equal(canonicalRoleOperationKey('GET/no-space'), 'GET/no-space')
  assert.equal(canonicalRoleOperationKey('/only-a-path'), '/only-a-path')
})

test('Server Action pages normalize query, fragment, and repeated slashes; unmintable ids never bind', () => {
  const map = buildServerActionMap([
    { actionId: 'AbC123', exportName: ' saveSettings ', pagePath: 'dashboard//settings/?tab=1#x' },
    { actionId: 'bad id', exportName: 'spaced' },
    { actionId: 'bad#id', exportName: 'hashed' },
    { actionId: 'bad\0id', exportName: 'nul' },
  ])
  assert.deepEqual(map.get('savesettings'), {
    actionId: 'AbC123',
    pageRoute: '/dashboard/settings',
  })
  for (const name of ['spaced', 'hashed', 'nul']) assert.equal(map.get(name), undefined, name)
})

function flagGuard(line: string, next = ''): readonly string[] | undefined {
  const re = new RegExp(BOOLEAN_FLAG_READ_RE.source, BOOLEAN_FLAG_READ_RE.flags)
  for (let m = re.exec(line); m; m = re.exec(line)) {
    const hit = booleanFlagGuardPart(m, line.slice(0, m.index), next, flag =>
      flag === 'admin' || flag === 'is_staff' ? ['admin'] : [],
    )
    if (hit) return hit.roles
  }
  return undefined
}

test('boolean flag guards: negated reads in an open condition deny; grants, double negation, and closed conditions do not', () => {
  assert.deepEqual(flagGuard(`if (!req.user.admin) throw new ForbiddenError()`), ['admin'])
  assert.deepEqual(flagGuard(`const a = 1; if (req.user.admin !== true) throw new Error('no')`), [
    'admin',
  ])
  assert.deepEqual(flagGuard(`elif not request.user.is_staff: raise PermissionDenied`), ['admin'])
  assert.equal(flagGuard(`if (req.user.admin) return next()`), undefined)
  assert.equal(flagGuard(`if (!!req.user.admin) throw new Error('x')`), undefined)
  assert.equal(flagGuard(`if (ok) { audit() }; const view = !req.user.admin ? a : b`), undefined)
  assert.equal(flagGuard(`notify(!req.user.admin)`), undefined)
  assert.equal(flagGuard(`if (!req.user.active) throw new Error('x')`), undefined)
})

test('code-first SDL: TS template literals bind via the TS AST; commented-out SDL in host comments never binds', () => {
  const m = modelOf({
    'src/graphql/schema.ts': `/*
type Query {
  ghost: Int @auth(requires: ADMIN)
}
*/
// type Mutation { wipe: Boolean @auth(requires: ADMIN) }
export const typeDefs = gql\`
  \${fragments}
  type Mutation {
    purgeTenant(id: ID!): Boolean @hasRole(role: ADMIN)
  }
\`
`,
  })
  assert.equal(premiseFor(m, 'POST /graphql#gql:query:ghost'), undefined)
  assert.equal(premiseFor(m, 'POST /graphql#gql:mutation:wipe'), undefined)
  const purge = premiseFor(m, 'POST /graphql#gql:mutation:purgeTenant')
  assert.deepEqual(purge?.requiredRoles, ['admin'])
  assert.equal(purge?.line, 10)
})

test('SDL embedded in another host language (Python triple-quoted type_defs) parses one strict definition per head line', () => {
  const m = modelOf({
    'app/schema.py': `type_defs = """
    type Query
    {
        stats: Stats @auth(requires: ADMIN)
        me: User
    }
    extend type Query @hasRole(role: OWNER)
"""
`,
  })
  assert.deepEqual(premiseFor(m, 'POST /graphql#gql:query:stats')?.requiredRoles, ['admin'])
  assert.equal(premiseFor(m, 'POST /graphql#gql:query:me'), undefined)
  assert.equal(schemaPremises(m).length, 1)
})
