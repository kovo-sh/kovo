/**
 * Every Stripe route the Kovo compatibility layer serves itself maps to a `vendor.features` id the fake declares as
 * working, so an app using it lists that id in `.kovo/lab.json` `vendors.stripe.uses` (never `other`, which asks the
 * user a vendor question).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { vendor } from '../packages/cli/assets/emulate-compat/services/stripe.mjs'
import { billingRoutes } from '../packages/cli/assets/emulate-compat/stripe/routes.mjs'

const unused = /** @type {never} */ ({})
const { routes } = billingRoutes({
  ledger: unused,
  subs: unused,
  webhooks: unused,
  portalOrigin: 'https://billing.stripe.com',
  now: () => 0,
})
const working = new Set(vendor.features.filter(f => f.fake === 'works').map(f => f.id))

test('every route the Stripe layer serves maps to a feature id the fake declares as working', () => {
  assert.ok(routes.length > 0)
  for (const r of routes) {
    const route = `${r.method} ${r.pattern.join('/')}`
    assert.equal(typeof r.feature, 'string', route)
    assert.ok(
      working.has(r.feature),
      `${route} -> ${r.feature} is not a working vendor.features id`,
    )
  }
})

test('the account and invoice payment routes have their own feature ids', () => {
  const featureOf = (method, path) =>
    routes.find(r => r.method === method && r.pattern.join('/') === path)?.feature
  assert.equal(featureOf('GET', '/v1/account'), 'account')
  assert.equal(featureOf('GET', '/v1/accounts/:id'), 'account')
  assert.equal(featureOf('GET', '/v1/invoice_payments'), 'invoice_payments')
  assert.equal(featureOf('GET', '/v1/invoice_payments/:id'), 'invoice_payments')
  assert.equal(featureOf('POST', '/v1/invoices/:id/pay'), 'invoices')
})
