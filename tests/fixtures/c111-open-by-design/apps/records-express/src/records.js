const express = require('express')
const db = require('./db')
const { requireRole } = require('./rbac')

const router = express.Router()

const FIELD_DEFAULTS = Object.freeze({ status: 'draft', priority: 'normal', dueInDays: 14 })
const ALLOWED_VALUES = Object.freeze({
  status: ['draft', 'open', 'closed'],
  priority: ['low', 'normal', 'high'],
})

router.get('/template', (req, res) => {
  res.json({ defaults: FIELD_DEFAULTS, allowed: ALLOWED_VALUES })
})

router.get('/:id', requireRole('viewer'), async (req, res) => {
  const [row] = await db.query('SELECT * FROM records WHERE id = $1', [req.params.id])
  if (!row || row.org_id !== req.user.orgId) return res.status(403).json({ error: 'forbidden' })
  res.json(row)
})

module.exports = router
