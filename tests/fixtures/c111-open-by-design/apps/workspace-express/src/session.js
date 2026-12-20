const db = require('./db')

async function session(req, res, next) {
  const [row] = await db.query(
    `SELECT u.id, u.is_superuser, m.tenant_id, m.role
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       JOIN memberships m ON m.user_id = u.id AND m.tenant_id = s.tenant_id
      WHERE s.token = $1`,
    [req.get('authorization')],
  )
  if (row) {
    req.user = {
      id: row.id,
      tenantId: row.tenant_id,
      role: row.role,
      isSuperuser: row.is_superuser === true,
    }
  }
  next()
}

module.exports = { session }
