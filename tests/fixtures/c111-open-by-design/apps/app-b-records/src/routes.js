const { readRecord, updateRecord } = require('./records')
const { readRoster } = require('./teams')

module.exports = [
  ['GET', '/api/records/:id', readRecord],
  ['PUT', '/api/records/:id', updateRecord],
  ['GET', '/api/teams/:teamId/roster', readRoster],
]
