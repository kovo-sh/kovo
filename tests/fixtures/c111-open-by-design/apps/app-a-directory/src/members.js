const db = require('./db')
const { allowed } = require('./policy')
const { currentUser } = require('./session')

const DIRECTORY_CARD_COLUMNS = 'id, tenant_id, display_name, job_title'

async function readMember(req, res) {
  const user = await currentUser(req)
  const [card] = await db.query(`SELECT ${DIRECTORY_CARD_COLUMNS} FROM members WHERE id = $1`, [
    req.params.id,
  ])
  if (!card) return res.status(404).json({ error: 'not found' })
  if (!allowed(user, 'members', 'read', card)) return res.status(401).json({ error: 'sign in' })
  return res.json({ id: card.id, display_name: card.display_name, job_title: card.job_title })
}

async function updateMember(req, res) {
  const user = await currentUser(req)
  const [member] = await db.query('SELECT id, tenant_id FROM members WHERE id = $1', [
    req.params.id,
  ])
  if (!member) return res.status(404).json({ error: 'not found' })
  if (!allowed(user, 'members', 'write', member))
    return res.status(403).json({ error: 'forbidden' })
  const [updated] = await db.query(
    'UPDATE members SET job_title = $1 WHERE id = $2 RETURNING id, display_name, job_title',
    [req.body.job_title, member.id],
  )
  return res.json(updated)
}

module.exports = { readMember, updateMember }
