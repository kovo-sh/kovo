const express = require('express')
const { requireAuth, requireRole, requireTenantMember } = require('./authz')
const sync = require('./sync')

const router = express.Router({ mergeParams: true })
router.use(requireAuth)

router.get('/status', (req, res) => {
  res.json({ catchUpRunning: sync.isCatchUpRunning(req.params.tenantId) })
})

router.use(requireTenantMember)

router.get('/runs', async (req, res) => {
  res.json({
    catchUpRunning: sync.isCatchUpRunning(req.params.tenantId),
    runs: await sync.listRuns(req.params.tenantId),
  })
})

router.post('/catch-up', requireRole('admin'), async (req, res) => {
  sync.startCatchUp(req.params.tenantId)
  res.status(202).json({ started: true })
})

module.exports = router
