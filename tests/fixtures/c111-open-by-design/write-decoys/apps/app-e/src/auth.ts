import type { FastifyReply, FastifyRequest } from 'fastify'
import { sql } from './db.ts'

export interface User {
  id: string
  storeId: string
  role: 'member' | 'admin'
}

declare module 'fastify' {
  interface FastifyRequest {
    user: User
  }
}

export async function authenticate(req: FastifyRequest, reply: FastifyReply) {
  const [user] = await sql<User[]>`
    SELECT u.id, u.store_id AS "storeId", u.role
      FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token = ${req.headers.authorization ?? ''}`
  if (!user) return reply.code(401).send({ error: 'unauthenticated' })
  req.user = user
}

export async function adminOnly(req: FastifyRequest, reply: FastifyReply) {
  if (req.user.role !== 'admin') return reply.code(403).send({ error: 'forbidden' })
}
