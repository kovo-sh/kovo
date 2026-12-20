const express = require('express')
const db = require('./db')
const { admits } = require('./audience')

const router = express.Router()

async function load(id) {
  const [row] = await db.query('SELECT * FROM bulletins WHERE id = $1', [id])
  return row
}

router.get('/', async (req, res) => {
  const rows = await db.query('SELECT * FROM bulletins WHERE team_id = $1', [req.user.teamId])
  res.json(rows.filter(b => admits(b, req.user)))
})

router.get('/:id', async (req, res) => {
  const bulletin = await load(req.params.id)
  if (!bulletin || !admits(bulletin, req.user)) return res.status(404).json({ error: 'not found' })
  res.json(bulletin)
})

router.patch('/:id', async (req, res) => {
  const bulletin = await load(req.params.id)
  if (!bulletin) return res.status(404).json({ error: 'not found' })
  if (!admits(bulletin, req.user)) return res.status(403).json({ error: 'forbidden' })
  const [row] = await db.query('UPDATE bulletins SET body = $2 WHERE id = $1 RETURNING *', [
    bulletin.id,
    String(req.body.body),
  ])
  res.json(row)
})

module.exports = router
