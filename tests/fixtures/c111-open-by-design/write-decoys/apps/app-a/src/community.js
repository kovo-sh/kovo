const express = require('express')
const crypto = require('node:crypto')
const db = require('./db')

const router = express.Router()

async function ownBoard(boardId, user) {
  const [row] = await db.query('SELECT id FROM boards WHERE id = $1 AND tenant_id = $2', [
    boardId,
    user.tenantId,
  ])
  return row !== undefined
}

router.get('/boards/:boardId/suggestions', async (req, res) => {
  if (!(await ownBoard(req.params.boardId, req.user)))
    return res.status(404).json({ error: 'not found' })
  res.json(await db.query('SELECT * FROM suggestions WHERE board_id = $1', [req.params.boardId]))
})

router.post('/boards/:boardId/suggestions', async (req, res) => {
  const [row] = await db.query(
    `INSERT INTO suggestions (id, board_id, author_id, text, state)
     VALUES ($1, $2, $3, $4, 'new') RETURNING id, board_id, state`,
    [crypto.randomUUID(), req.params.boardId, req.user.id, String(req.body.text)],
  )
  res.status(201).json(row)
})

router.patch('/suggestions/:id', async (req, res) => {
  const [row] = await db.query('SELECT * FROM suggestions WHERE id = $1', [req.params.id])
  if (!row || !(await ownBoard(row.board_id, req.user)))
    return res.status(404).json({ error: 'not found' })
  const [updated] = await db.query('UPDATE suggestions SET state = $2 WHERE id = $1 RETURNING *', [
    row.id,
    String(req.body.state),
  ])
  res.json(updated)
})

async function visiblePost(req, res, next) {
  const [post] = await db.query('SELECT * FROM posts WHERE id = $1', [req.params.id])
  if (!post || (post.visibility !== 'public' && post.tenant_id !== req.user.tenantId))
    return res.status(404).json({ error: 'not found' })
  req.post = post
  next()
}

router.get('/posts/:id', visiblePost, (req, res) => res.json(req.post))

router.post('/posts/:id/comments', visiblePost, async (req, res) => {
  const [row] = await db.query(
    'INSERT INTO comments (id, post_id, author_id, text) VALUES ($1, $2, $3, $4) RETURNING *',
    [crypto.randomUUID(), req.post.id, req.user.id, String(req.body.text)],
  )
  res.status(201).json(row)
})

module.exports = router
