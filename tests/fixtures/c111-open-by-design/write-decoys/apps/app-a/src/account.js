const express = require('express')
const db = require('./db')

const router = express.Router()

router.get('/me/preferences', async (req, res) => {
  const [row] = await db.query('SELECT * FROM preferences WHERE user_id = $1', [req.user.id])
  res.json(row)
})

router.put('/me/preferences', async (req, res) => {
  const [row] = await db.query(
    'UPDATE preferences SET theme = $2, locale = $3 WHERE user_id = $1 RETURNING *',
    [req.user.id, String(req.body.theme), String(req.body.locale)],
  )
  res.json(row)
})

module.exports = router
