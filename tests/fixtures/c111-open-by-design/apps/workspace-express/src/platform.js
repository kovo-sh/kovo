const express = require('express')
const { requireAuth, requirePlatformSuperuser } = require('./authz')
const db = require('./db')

const router = express.Router()
router.use(requireAuth, requirePlatformSuperuser)

router.get('/tenants/:tenantId/docs/:id', async (req, res) => {
  const [doc] = await db.query(
    'SELECT id, title, body FROM docs WHERE id = $1 AND tenant_id = $2',
    [req.params.id, req.params.tenantId],
  )
  if (!doc) return res.status(404).json({ error: 'not found' })
  res.json(doc)
})

module.exports = router
