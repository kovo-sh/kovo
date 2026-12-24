import Fastify from 'fastify'
import { authenticate } from './auth.ts'
import { buyerRoutes } from './buyers.ts'
import { stockRoutes } from './stock.ts'

const app = Fastify()
app.decorateRequest('user')
app.addHook('preHandler', authenticate)
app.register(stockRoutes)
app.register(buyerRoutes)

await app.listen({ port: 3000 })
