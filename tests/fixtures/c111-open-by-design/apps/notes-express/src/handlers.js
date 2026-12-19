const db = require('./db')

exports.listMembers = async (req, res) => res.json(await db.members.forProject(req.params.id))
exports.updateProject = async (req, res) =>
  res.json(await db.projects.update(req.params.id, req.body))
exports.deleteProject = async (req, res) =>
  res.status(204).end(await db.projects.remove(req.params.id))
exports.getSettings = async (req, res) => res.json(await db.settings.forProject(req.params.id))
exports.myNotes = async (req, res) => res.json(await db.notes.forUser(req.user.id))
exports.getNote = async (req, res) => res.json(await db.notes.get(req.params.id))
