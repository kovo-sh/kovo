const Router = require('@koa/router')
const { requireUser, requireOrgMember, requireRole } = require('./authz')
const { canReadDoc } = require('./acl')
const store = require('./store')

const router = new Router()
router.use(requireUser)

// router.use('/orgs/:org', requireRole('admin'))
router.get('/orgs/:org/teams', requireOrgMember, async ctx => {
  ctx.body = await store.teams.listForOrg(ctx.params.org)
})

router.get('/docs/:id', async ctx => {
  const doc = await store.docs.get(ctx.params.id)
  if (!doc || !canReadDoc(ctx.state.user, doc)) ctx.throw(404)
  ctx.body = doc
})

router.get('/docs/:id/export', async ctx => {
  const doc = await store.docs.get(ctx.params.id)
  if (!doc) ctx.throw(404)
  ctx.body = await store.docs.render(doc)
})

router.get('/s/:token', async ctx => {
  const link = await store.shareLinks.find(ctx.params.token)
  if (!link || link.revoked) ctx.throw(404)
  ctx.body = await store.docs.get(link.docId)
})

router.put('/workspaces/:id/theme', requireRole('owner'), async ctx => {
  const ws = await store.workspaces.forOwner(ctx.state.user.id)
  ctx.body = await store.workspaces.setTheme(ws.id, ctx.request.body)
})

router.delete('/orgs/:org/teams/:team', requireRole('member'), async ctx => {
  await store.teams.remove(ctx.params.team)
  ctx.status = 204
})

module.exports = router
