const db = require('./db')

const running = new Set()

function isCatchUpRunning(tenantId) {
  return running.has(tenantId)
}

async function startCatchUp(tenantId) {
  if (running.has(tenantId)) return
  running.add(tenantId)
  try {
    await db.replayMissedEvents(tenantId)
  } finally {
    running.delete(tenantId)
  }
}

async function listRuns(tenantId) {
  return db.query(
    'SELECT id, started_at, finished_at, row_count, error_log FROM sync_runs WHERE tenant_id = $1',
    [tenantId],
  )
}

module.exports = { isCatchUpRunning, startCatchUp, listRuns }
