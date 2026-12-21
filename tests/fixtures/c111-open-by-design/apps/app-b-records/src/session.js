const db = require('./db')

async function currentUser(req) {
  const token = req.headers['authorization']
  if (!token) return null
  const [user] = await db.query(
    'SELECT id, tenant_id, team_id, role FROM users WHERE session_token = $1',
    [token],
  )
  return user
    ? { id: user.id, tenantId: user.tenant_id, teamId: user.team_id, role: user.role }
    : null
}

module.exports = { currentUser }
