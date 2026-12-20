const express = require('express')
const crypto = require('node:crypto')
const db = require('./db')

const router = express.Router()

async function branchInCallerOrg(branchId, user) {
  const [row] = await db.query('SELECT id FROM branches WHERE id = $1 AND org_id = $2', [
    branchId,
    user.orgId,
  ])
  return row !== undefined
}

router.post('/branches/:branchId/join-requests', async (req, res) => {
  const [row] = await db.query(
    `INSERT INTO join_requests (id, branch_id, applicant_id, note)
     VALUES ($1, $2, $3, $4) RETURNING id, branch_id, status`,
    [crypto.randomUUID(), req.params.branchId, req.user.id, String(req.body.note ?? '')],
  )
  res.status(201).json(row)
})

router.get('/branches/:branchId/join-requests', async (req, res) => {
  if (!(await branchInCallerOrg(req.params.branchId, req.user)))
    return res.status(404).json({ error: 'not found' })
  res.json(
    await db.query('SELECT * FROM join_requests WHERE branch_id = $1', [req.params.branchId]),
  )
})

router.get('/join-requests/:id', async (req, res) => {
  const [row] = await db.query('SELECT * FROM join_requests WHERE id = $1', [req.params.id])
  if (!row || !(await branchInCallerOrg(row.branch_id, req.user)))
    return res.status(404).json({ error: 'not found' })
  res.json(row)
})

router.patch('/join-requests/:id', async (req, res) => {
  const [row] = await db.query('SELECT * FROM join_requests WHERE id = $1', [req.params.id])
  if (!row || !(await branchInCallerOrg(row.branch_id, req.user)))
    return res.status(404).json({ error: 'not found' })
  if (req.user.teamRole === 'member') return res.status(403).json({ error: 'forbidden' })
  const [updated] = await db.query(
    'UPDATE join_requests SET status = $2 WHERE id = $1 RETURNING *',
    [row.id, String(req.body.status)],
  )
  res.json(updated)
})

module.exports = router
