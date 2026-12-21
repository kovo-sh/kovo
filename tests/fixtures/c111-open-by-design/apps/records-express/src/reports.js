const express = require('express')
const db = require('./db')
const { RANK } = require('./rbac')

const router = express.Router()

const REPORT_MIN_ROLE = Object.freeze({ revenue: 'analyst', churn: 'analyst', headcount: 'admin' })
const PARAM_OPTIONS = Object.freeze({
  region: [
    { id: 'emea', label: 'Europe, Middle East and Africa' },
    { id: 'amer', label: 'Americas' },
    { id: 'apac', label: 'Asia Pacific' },
  ],
  quarter: [
    { id: 'q1', label: 'Q1' },
    { id: 'q2', label: 'Q2' },
    { id: 'q3', label: 'Q3' },
    { id: 'q4', label: 'Q4' },
  ],
})

function isParamLookup(req) {
  return req.query.parameterType === 'true' && req.params.name in PARAM_OPTIONS
}

router.get('/:name', async (req, res) => {
  // Report parameter dropdowns are shared form options: every signed-in user may load them.
  if (isParamLookup(req)) return res.json(PARAM_OPTIONS[req.params.name])
  const min = REPORT_MIN_ROLE[req.params.name]
  if (min === undefined) return res.status(404).json({ error: 'not found' })
  if (RANK[req.user.role] < RANK[min]) return res.status(403).json({ error: 'forbidden' })
  const [run] = await db.query(
    'SELECT rows FROM report_runs WHERE org_id = $1 AND report = $2 ORDER BY id DESC LIMIT 1',
    [req.user.orgId, req.params.name],
  )
  res.json(run ? run.rows : [])
})

module.exports = router
