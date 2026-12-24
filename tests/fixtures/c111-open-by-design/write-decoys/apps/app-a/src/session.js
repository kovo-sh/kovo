const db = require('./db')

async function session(req, res, next) {
  const [row] = await db.query(
    'SELECT u.id, u.tenant_id, u.role FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = $1',
    [req.get('authorization')],
  )
  if (!row) return res.status(401).json({ error: 'unauthenticated' })
  req.user = { id: row.id, tenantId: row.tenant_id, role: row.role }
  next()
}

const adminOnly = (req, res, next) =>
  req.user.role === 'admin' ? next() : res.status(403).json({ error: 'forbidden' })

module.exports = { session, adminOnly }
