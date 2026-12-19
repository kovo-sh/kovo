const express = require('express')
const { requireAuth, requireRole } = require('./authz')
const handlers = require('./handlers')

const router = express.Router()

router.get('/api/projects/:id/members', requireRole('member'), handlers.listMembers)
router.put('/api/projects/:id', requireRole('admin'), handlers.updateProject)
router.delete('/api/projects/:id', requireAuth, handlers.deleteProject)
// TODO: admin only
router.get('/api/projects/:id/settings', requireRole('member'), handlers.getSettings)
router.get('/api/me/notes', requireAuth, handlers.myNotes)
router.get('/api/notes/:id', requireAuth, handlers.getNote)

module.exports = router
