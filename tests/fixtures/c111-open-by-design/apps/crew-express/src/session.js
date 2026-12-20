const db = require('./db')

async function session(req, res, next) {
  const [row] = await db.query(
    `SELECT u.id, m.org_id, m.team_id, m.team_role
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       JOIN memberships m ON m.user_id = u.id AND m.org_id = s.org_id
      WHERE s.token = $1`,
    [req.get('authorization')],
  )
  if (!row) return res.status(401).json({ error: 'unauthenticated' })
  req.user = { id: row.id, orgId: row.org_id, teamId: row.team_id, teamRole: row.team_role }
  next()
}

module.exports = { session }
