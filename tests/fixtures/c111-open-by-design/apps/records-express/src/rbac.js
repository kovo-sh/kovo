const RANK = { guest: 0, viewer: 1, analyst: 2, admin: 3 }

function requireRole(min) {
  return (req, res, next) => {
    if (RANK[req.user.role] < RANK[min]) return res.status(403).json({ error: 'forbidden' })
    next()
  }
}

module.exports = { RANK, requireRole }
