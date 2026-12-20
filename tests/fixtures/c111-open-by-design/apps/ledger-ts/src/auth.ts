import type { FastifyReply, FastifyRequest } from 'fastify'
import { sessions, type User } from './db'

export async function requireUser(req: FastifyRequest, reply: FastifyReply) {
  const user = await sessions.userOf(req.headers.authorization)
  if (!user) return reply.code(401).send({ error: 'unauthenticated' })
  req.user = user
}

export function assertRole(user: User, ...roles: string[]) {
  if (!roles.includes(user.role)) throw Object.assign(new Error('forbidden'), { statusCode: 403 })
}

export const requireRole =
  (...roles: string[]) =>
  async (req: FastifyRequest) =>
    assertRole(req.user, ...roles)
