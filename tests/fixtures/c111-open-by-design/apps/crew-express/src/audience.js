const AUDIENCE = {
  EVERYONE: ['member', 'manager', 'admin'],
  MANAGER: ['manager', 'admin'],
  ADMIN: ['admin'],
}

function admits(bulletin, user) {
  return bulletin.team_id === user.teamId && AUDIENCE[bulletin.visibility].includes(user.teamRole)
}

module.exports = { admits }
