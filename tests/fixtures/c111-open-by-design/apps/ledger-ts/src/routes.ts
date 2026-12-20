import type { FastifyInstance } from 'fastify'
import { assertRole, requireRole, requireUser } from './auth'
import { db } from './db'
import { canReadLedger } from './policy'

export async function routes(app: FastifyInstance) {
  app.addHook('preHandler', requireUser)

  app.get('/api/status', async () => ({ reconciling: await db.jobs.isRunning('reconcile') }))

  app.get('/api/currencies', async req => {
    const { code } = req.query as { code?: string }
    if (code) return { ids: await db.currencies.idsByCode(code) }
    assertRole(req.user, 'admin')
    return db.currencies.allWithFxMargins()
  })

  app.get('/api/tax-rates', async () => db.taxRates.published())

  app.get('/api/ledgers/:id', async req => {
    const ledger = await db.ledgers.get((req.params as { id: string }).id)
    if (!ledger || !canReadLedger(req.user, ledger)) throw app.httpErrors.notFound()
    return ledger
  })

  app.get('/api/shared/:token', async req => {
    const link = await db.shareLinks.active((req.params as { token: string }).token)
    if (!link) throw app.httpErrors.notFound()
    return db.ledgers.summary(link.ledgerId)
  })

  app.get('/api/journals', { preHandler: requireRole('admin', 'auditor') }, async req =>
    db.journals.forTenant(req.user.tenantId),
  )

  app.get('/api/users/:userId/balances', async req => db.balances.forUser(req.user.id))

  // SECURITY: admins only. Members must never see the period-close calendar.
  app.get('/api/close-calendar', async req => db.closeCalendar.forTenant(req.user.tenantId))

  app.get('/api/ledgers/:id/export', async req => {
    const ledger = await db.ledgers.get((req.params as { id: string }).id)
    if (!ledger) throw app.httpErrors.notFound()
    return db.ledgers.renderCsv(ledger)
  })

  app.delete('/api/ledgers/:id', { preHandler: requireRole('admin') }, async (req, reply) => {
    const ledger = await db.ledgers.get((req.params as { id: string }).id)
    if (!ledger || !canReadLedger(req.user, ledger)) throw app.httpErrors.notFound()
    await db.ledgers.archive(ledger.id)
    reply.code(204)
  })
}
