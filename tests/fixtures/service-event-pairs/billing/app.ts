import {
  newId,
  homeRoutes,
  openAccounts,
  signedIn,
  signInRoutes,
  type User,
} from '../shared/accounts.ts'
import type { Context, Routes } from '../shared/app.ts'
import { type Admit, receiveEvents, textAt } from '../shared/events.ts'

const SCHEMA = `
  CREATE TABLE plans (
    user_id TEXT PRIMARY KEY REFERENCES users (id), customer TEXT NOT NULL UNIQUE,
    plan TEXT NOT NULL CHECK (plan IN ('free', 'paid')), note TEXT NOT NULL
  );
  CREATE TABLE invoices (id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users (id), amount TEXT NOT NULL, date TEXT NOT NULL);
`

export function billing(context: Context, admit: Admit): Routes {
  const { db } = context
  const accounts = openAccounts(context, {
    people: { alice: 'member', mallory: 'member', admin: 'admin' },
    schema: SCHEMA,
    fill({ alice, mallory }) {
      for (const [{ id }, amount] of [
        [alice, '12.00 EUR'],
        [mallory, '7.00 EUR'],
      ] as const) {
        db.prepare('INSERT INTO plans VALUES (?, ?, ?, ?)').run(id, newId('cus', 14), 'free', '')
        db.prepare('INSERT INTO invoices VALUES (?, ?, ?, ?)').run(
          newId('in', 24),
          id,
          amount,
          '2026-01-31',
        )
      }
    },
  })
  const planOf = ({ id }: User) =>
    db.prepare('SELECT customer, plan, note FROM plans WHERE user_id = ?').get(id)
  const read = (user: User) => ({
    ...planOf(user),
    invoices: db.prepare('SELECT id, amount, date FROM invoices WHERE user_id = ?').all(user.id),
  })

  return {
    ...signInRoutes(accounts, accounts.checkPassword),
    ...homeRoutes(accounts.bySession, 'Billing', '/api/billing', read),
    'GET /api/reports': signedIn(accounts.bySession, user =>
      planOf(user)?.plan === 'paid'
        ? Response.json({ reports: [{ title: 'Usage by month', months: 12 }] })
        : Response.json({ error: 'the paid plan has this' }, { status: 403 }),
    ),
    'POST /webhooks/stripe': receiveEvents(admit, (type, data) => {
      if (type !== 'customer.subscription.updated') return
      const plan =
        textAt(data, 'object', 'items', 'data', 0, 'price', 'lookup_key') === 'paid'
          ? 'paid'
          : 'free'
      db.prepare('UPDATE plans SET plan = ?, note = ? WHERE customer = ?').run(
        plan,
        textAt(data, 'object', 'description'),
        textAt(data, 'object', 'customer'),
      )
    }),
  }
}
