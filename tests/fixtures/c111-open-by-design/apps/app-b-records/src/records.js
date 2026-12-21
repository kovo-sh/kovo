const db = require('./db')
const { can, readableFields } = require('./grants')
const { currentUser } = require('./session')

async function readRecord(req, res) {
  const user = await currentUser(req)
  if (user === null) return res.status(401).json({ error: 'sign in' })
  if (!can(user, 'records.read')) return res.status(403).json({ error: 'forbidden' })
  const [record] = await db.query('SELECT * FROM records WHERE id = $1 AND tenant_id = $2', [
    req.params.id,
    user.tenantId,
  ])
  if (!record) return res.status(404).json({ error: 'not found' })
  const out = {}
  for (const field of readableFields(user)) out[field] = record[field]
  return res.json(out)
}

async function updateRecord(req, res) {
  const user = await currentUser(req)
  if (user === null) return res.status(401).json({ error: 'sign in' })
  if (!can(user, 'records.edit')) return res.status(403).json({ error: 'forbidden' })
  const [record] = await db.query(
    'UPDATE records SET title = $1 WHERE id = $2 AND tenant_id = $3 RETURNING id, title, status',
    [req.body.title, req.params.id, user.tenantId],
  )
  if (!record) return res.status(404).json({ error: 'not found' })
  return res.json(record)
}

module.exports = { readRecord, updateRecord }
