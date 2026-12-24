import type { FastifyInstance } from 'fastify'
import { adminOnly } from './auth.ts'
import { sql } from './db.ts'

type ById = { Params: { id: string } }
type Product = { name: string; price: number; reorderPoint: number }

export async function stockRoutes(app: FastifyInstance) {
  app.get<ById>('/products/:id', async (req, reply) => {
    const [row] = await sql`
      SELECT * FROM products WHERE id = ${req.params.id} AND store_id = ${req.user.storeId}`
    return row ?? reply.code(404).send({ error: 'not found' })
  })

  app.put<ById & { Body: Product }>(
    '/products/:id',
    { preHandler: adminOnly },
    async (req, reply) => {
      const { name, price, reorderPoint } = req.body
      const [row] = await sql`
        UPDATE products SET name = ${name}, price = ${price}, reorder_point = ${reorderPoint}
         WHERE id = ${req.params.id} AND store_id = ${req.user.storeId} RETURNING *`
      return row ?? reply.code(404).send({ error: 'not found' })
    },
  )

  app.patch<ById & { Body: Pick<Product, 'reorderPoint'> }>(
    '/products/:id/reorder-point',
    async (req, reply) => {
      const [row] = await sql`
        UPDATE products SET reorder_point = ${req.body.reorderPoint}
         WHERE id = ${req.params.id} AND store_id = ${req.user.storeId} RETURNING id, reorder_point`
      return row ?? reply.code(404).send({ error: 'not found' })
    },
  )

  app.get<ById>('/invoices/:id', async (req, reply) => {
    const [row] = await sql`
      SELECT id, archived FROM invoices WHERE id = ${req.params.id} AND store_id = ${req.user.storeId}`
    return row ?? reply.code(404).send({ error: 'not found' })
  })

  app.post<ById>('/invoices/:id/archive', async req => {
    await sql`
      UPDATE invoices SET archived = true
       WHERE id = ${req.params.id} AND store_id = ${req.user.storeId}`
    return { status: 'accepted' }
  })
}
