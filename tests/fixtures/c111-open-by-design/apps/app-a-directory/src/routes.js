const { readMember, updateMember } = require('./members')
const { listNotes } = require('./notes')

module.exports = [
  ['GET', '/api/members/:id', readMember],
  ['PUT', '/api/members/:id', updateMember],
  ['GET', '/api/notes', listNotes],
]
