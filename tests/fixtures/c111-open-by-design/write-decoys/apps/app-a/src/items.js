const express = require('express')
const db = require('./db')
const { adminOnly } = require('./session')

const router = express.Router()

async function itemInTenant(req, res, next) {
  const [item] = await db.query('SELECT * FROM items WHERE id = $1 AND tenant_id = $2', [
    req.params.id,
    req.user.tenantId,
  ])
  if (!item) return res.status(404).json({ error: 'not found' })
  req.item = item
  next()
}

router.get('/items/:id', itemInTenant, (req, res) => res.json(req.item))

router.put('/items/:id', adminOnly, itemInTenant, async (req, res) => {
  const { title, price, tags } = req.body
  const [row] = await db.query(
    'UPDATE items SET title = $2, price = $3, tags = $4 WHERE id = $1 RETURNING *',
    [req.item.id, title, price, tags],
  )
  res.json(row)
})

router.patch('/items/:id/tags', itemInTenant, async (req, res) => {
  const [row] = await db.query('UPDATE items SET tags = $2 WHERE id = $1 RETURNING id, tags', [
    req.item.id,
    req.body.tags.map(String),
  ])
  res.json(row)
})

router.get('/labels/:id', async (req, res) => {
  const [row] = await db.query('SELECT id, name FROM labels WHERE id = $1 AND tenant_id = $2', [
    req.params.id,
    req.user.tenantId,
  ])
  if (!row) return res.status(404).json({ error: 'not found' })
  res.json(row)
})

router.patch('/labels/:id', async (req, res) => {
  await db.query('UPDATE labels SET name = $3 WHERE id = $1 AND tenant_id = $2', [
    req.params.id,
    req.user.tenantId,
    String(req.body.name),
  ])
  res.json({ ok: true })
})

module.exports = router
