const db = require('./db')
const { currentUser } = require('./session')

async function readRoster(req, res) {
  const user = await currentUser(req)
  if (user === null) return res.status(401).json({ error: 'sign in' })
  if (user.teamId !== req.params.teamId) return res.status(403).json({ error: 'forbidden' })
  return res.json(
    await db.query('SELECT id, display_name FROM users WHERE team_id = $1', [user.teamId]),
  )
}

module.exports = { readRoster }
