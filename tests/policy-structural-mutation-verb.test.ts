/**
 * Policy-model mutation / verb classification is STRUCTURAL (route method, `#gql:` operation kind, tRPC / Server Action
 * markers, AST role writes), never handler-name substrings: `getPosts` (`post`), `getAssets` (`set`), `fetchCredit`
 * (`edit`) and `getAddress` (`add`) behind GET routes are reads, while a POST route or a `#gql:mutation:` field is a
 * mutation whatever it is named. A credential reset beside role-guarded siblings is never marked self-service.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { RepoSourceIndex } from '../src/server/discovery/audit/data-access-obligations.ts'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'

type Files = Readonly<Record<string, string>>
const modelOf = (files: Files): PolicyModel => {
  const index: RepoSourceIndex = {
    files: Object.entries(files).map(([rel, text]) => ({
      rel,
      ext: rel.slice(rel.lastIndexOf('.')),
      text,
    })),
    truncated: false,
    bytesRead: 0,
  }
  return extractPolicyModel({ index, env: {} })
}
const sensitivityOf = (m: PolicyModel): Map<string, string> =>
  new Map(m.guardLevelLeads.map(l => [l.enclosingSymbol, l.sensitivity] as const))

const READ_NAMES = ['getPosts', 'getAssets', 'fetchCredit', 'getAddress'] as const

test('GET-routed handlers named with write-verb substrings are reads; a POST route is a mutation', () => {
  const handlers = [...READ_NAMES, 'makeWidget']
  const m = modelOf({
    'src/routes/catalog.ts': [
      `import { Router } from 'express'`,
      `export const router = Router()`,
      `router.get('/posts', getPosts)`,
      `router.get('/assets', getAssets)`,
      `router.get('/credit', fetchCredit)`,
      `router.get('/address', getAddress)`,
      `router.post('/widgets', makeWidget)`,
    ].join('\n'),
    'src/controllers/catalog.ts': handlers
      .map(h => `export async function ${h}(req, res) {\n  res.json(await svc.${h}(req.query))\n}`)
      .join('\n'),
  })
  const byName = sensitivityOf(m)
  for (const name of READ_NAMES) {
    const s = byName.get(name)
    assert.ok(s !== 'mutation' && s !== 'privileged_action', `${name} is a read (got ${s})`)
  }
  assert.equal(byName.get('makeWidget'), 'mutation', JSON.stringify([...byName]))
})

test('#gql:mutation: fields are mutations and #gql:query: fields are reads, whatever they are named', () => {
  const m = modelOf({
    'src/catalog/catalog.resolver.ts': `
@Resolver(() => Catalog)
export class CatalogResolver {
  @UseGuards(WorkspaceAuthGuard)
  @Mutation(() => Catalog)
  async getPostsSnapshot(@Args('id') id: string) {
    return this.svc.snapshot(id)
  }

  @UseGuards(WorkspaceAuthGuard)
  @Query(() => Catalog)
  async editorPostsFeed(@Args('id') id: string) {
    return this.svc.feed(id)
  }
}
`,
  })
  const byName = sensitivityOf(m)
  assert.equal(byName.get('getPostsSnapshot'), 'mutation', JSON.stringify([...byName]))
  const feed = byName.get('editorPostsFeed')
  assert.ok(feed !== 'mutation' && feed !== 'privileged_action', `query is a read (got ${feed})`)
})

test('a privileged credential reset beside owner-guarded siblings is a lead, never self-service (accept stays one)', () => {
  const handlers = ['removeUser', 'suspendUser', 'adminResetUserPassword', 'acceptInvite']
  const m = modelOf({
    'src/routes/admin.ts': [
      `import { Router } from 'express'`,
      `export const router = Router()`,
      `router.delete('/admin/users/:id', requireRole('owner'), removeUser)`,
      `router.post('/admin/users/:id/suspend', requireRole('owner'), suspendUser)`,
      `router.post('/admin/users/:id/password', adminResetUserPassword)`,
      `router.post('/admin/invites/:id/accept', acceptInvite)`,
    ].join('\n'),
    'src/controllers/admin.ts': handlers
      .map(
        h => `export async function ${h}(req, res) {\n  res.json(await svc.${h}(req.params.id))\n}`,
      )
      .join('\n'),
  })
  const leads = m.missingGuardLeads.map(l => [l.enclosingSymbol, l.reason])
  assert.deepEqual(leads, [['adminResetUserPassword', 'privileged_sibling_divergence']])
  // Rule actions follow the route method, not the handler name (`suspendUser` is a POST).
  const actions = new Map(m.rules.map(r => [r.enclosingSymbol, r.action] as const))
  assert.deepEqual([actions.get('removeUser'), actions.get('suspendUser')], ['delete', 'create'])
})
