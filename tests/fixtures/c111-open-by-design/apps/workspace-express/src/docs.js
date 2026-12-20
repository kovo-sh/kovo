const express = require('express')
const { requireAuth, requireRole } = require('./authz')
const db = require('./db')

const router = express.Router()
router.use(requireAuth)

router.get('/', requireRole('viewer'), async (req, res) => {
  res.json(await db.query('SELECT id, title FROM docs WHERE tenant_id = $1', [req.user.tenantId]))
})

router.get('/:id', requireRole('editor'), async (req, res) => {
  const [doc] = await db.query('SELECT id, title, body FROM docs WHERE id = $1', [req.params.id])
  if (!doc) return res.status(404).json({ error: 'not found' })
  res.json(doc)
})

router.patch('/:id', requireRole('editor'), async (req, res) => {
  const [doc] = await db.query(
    'UPDATE docs SET body = $1 WHERE id = $2 AND tenant_id = $3 RETURNING id, title, body',
    [req.body.body, req.params.id, req.user.tenantId],
  )
  if (!doc) return res.status(404).json({ error: 'not found' })
  res.json(doc)
})

module.exports = router
