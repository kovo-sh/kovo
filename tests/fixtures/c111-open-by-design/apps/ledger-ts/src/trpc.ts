import { initTRPC, TRPCError } from '@trpc/server'
import { z } from 'zod'
import { db, type User } from './db'
import { canReadLedger } from './policy'

const t = initTRPC.context<{ user: User }>().create()

export const ledgerRouter = t.router({
  byId: t.procedure.input(z.object({ id: z.string() })).query(async ({ ctx, input }) => {
    const ledger = await db.ledgers.get(input.id)
    if (!ledger || !canReadLedger(ctx.user, ledger)) throw new TRPCError({ code: 'NOT_FOUND' })
    return ledger
  }),
})
