const RANK = { viewer: 1, editor: 2, manager: 3 }

function requireAuth(req, res, next) {
  if (!req.user) return res.status(401).json({ error: 'unauthenticated' })
  next()
}

function requireRole(role) {
  return (req, res, next) => {
    if ((RANK[req.user.role] ?? 0) < RANK[role]) return res.status(403).json({ error: 'forbidden' })
    next()
  }
}

function requirePlatformSuperuser(req, res, next) {
  if (req.user.isSuperuser !== true) return res.status(403).json({ error: 'forbidden' })
  next()
}

module.exports = { requireAuth, requireRole, requirePlatformSuperuser }
