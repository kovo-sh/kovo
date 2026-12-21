const db = require('./db')
const { currentUser } = require('./session')

async function listNotes(req, res) {
  const user = await currentUser(req)
  if (user === null) return res.status(401).json({ error: 'sign in' })
  return res.json(
    await db.query('SELECT id, title FROM notes WHERE tenant_id = $1', [user.tenantId]),
  )
}

module.exports = { listNotes }
