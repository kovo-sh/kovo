import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify'
import { sql } from './db.ts'

type ById = { Params: { id: string } }
type ByAccount = { Params: { accountId: string } }
type ByStore = { Params: { storeId: string } }

async function selfOnly(req: FastifyRequest<ByAccount>, reply: FastifyReply) {
  if (req.params.accountId !== req.user.id) return reply.code(403).send({ error: 'forbidden' })
}

async function selfOrStoreAdmin(req: FastifyRequest<ByAccount>, reply: FastifyReply) {
  const [account] = await sql`SELECT store_id FROM users WHERE id = ${req.params.accountId}`
  const admin = req.user.role === 'admin' && account?.store_id === req.user.storeId
  if (!admin && req.params.accountId !== req.user.id)
    return reply.code(403).send({ error: 'forbidden' })
}

export async function buyerRoutes(app: FastifyInstance) {
  app.get<ByAccount>(
    '/accounts/:accountId/preferences',
    { preHandler: selfOrStoreAdmin },
    async req => {
      const [row] = await sql`SELECT * FROM preferences WHERE account_id = ${req.params.accountId}`
      return row
    },
  )

  app.patch<ByAccount & { Body: { newsletter: boolean } }>(
    '/accounts/:accountId/preferences',
    { preHandler: selfOnly },
    async req => {
      const [row] = await sql`
        UPDATE preferences SET newsletter = ${req.body.newsletter}
         WHERE account_id = ${req.params.accountId} RETURNING *`
      return row
    },
  )

  app.get<ByStore>('/stores/:storeId/reviews', async req => {
    return sql`SELECT id, store_id, stars FROM reviews WHERE store_id = ${req.params.storeId}`
  })

  app.post<ByStore & { Body: { stars: number } }>(
    '/stores/:storeId/reviews',
    async (req, reply) => {
      const [row] = await sql`
        INSERT INTO reviews (store_id, author_id, stars)
        VALUES (${req.params.storeId}, ${req.user.id}, ${req.body.stars})
        RETURNING id, store_id, stars`
      return reply.code(201).send(row)
    },
  )

  app.patch<ById & { Body: { stars: number } }>('/reviews/:id', async (req, reply) => {
    const [review] = await sql`SELECT * FROM reviews WHERE id = ${req.params.id}`
    if (review?.author_id !== req.user.id) return reply.code(403).send({ error: 'forbidden' })
    const [row] = await sql`
      UPDATE reviews SET stars = ${req.body.stars} WHERE id = ${review.id} RETURNING id, stars`
    return row
  })

  const visibleWishlist = async (req: FastifyRequest<ById>) => {
    const [list] = await sql`
      SELECT * FROM wishlists
       WHERE id = ${req.params.id} AND (shared OR owner_id = ${req.user.id})`
    return list
  }

  app.get<ById>('/wishlists/:id', async (req, reply) => {
    return (await visibleWishlist(req)) ?? reply.code(404).send({ error: 'not found' })
  })

  app.post<ById & { Body: { item: string } }>('/wishlists/:id/claims', async (req, reply) => {
    const list = await visibleWishlist(req)
    if (!list) return reply.code(404).send({ error: 'not found' })
    const [row] = await sql`
      INSERT INTO claims (wishlist_id, claimer_id, item)
      VALUES (${list.id}, ${req.user.id}, ${req.body.item}) RETURNING id, wishlist_id, item`
    return reply.code(201).send(row)
  })
}
