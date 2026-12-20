const RANK = { member: 1, admin: 2 }

function requireAuth(req, res, next) {
  if (!req.user) return res.status(401).json({ error: 'unauthenticated' })
  next()
}

function requireTenantMember(req, res, next) {
  if (req.user.tenantId !== req.params.tenantId) return res.status(404).json({ error: 'not found' })
  next()
}

function requireRole(role) {
  return (req, res, next) => {
    if ((RANK[req.user.role] ?? 0) < RANK[role]) return res.status(403).json({ error: 'forbidden' })
    next()
  }
}

module.exports = { requireAuth, requireRole, requireTenantMember }
