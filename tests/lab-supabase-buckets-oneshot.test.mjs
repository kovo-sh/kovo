// The model `withLabSupabase` returns carries the waits it adds, so a boot classes the buckets as a one-shot: a buckets
// run that exited 0 recovers the boot, one that exited 1 still fails it.
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  labelledOneShots,
  oneShotOutcome,
  oneShotServices,
} from '../packages/cli/src/lab-oneshot.mjs'
import { withLabSupabase } from '../packages/cli/src/lab-supabase.mjs'
import { block, lab, ORIGIN } from './helpers/lab-supabase-repo.mjs'

const model = () => ({
  services: { web: { image: 'app-a', networks: { default: null } } },
  networks: { default: { name: 'kovo-lab-app-a_default' } },
})

function boot(t, bucketsExit) {
  const world = lab(t, block())
  const supabase = world.read()
  assert.equal(supabase.kind, 'on', supabase.reason)
  const full = withLabSupabase('{"services":{}}', model(), supabase, {
    origin: ORIGIN,
    inRepo: path => `/repo/${path}`,
  })
  const oneShots = oneShotServices(full.model)
  const services = Object.keys(full.model.services)
  const states = services.map(service =>
    oneShots.has(service)
      ? {
          service,
          state: 'exited',
          exitCode: service === 'supabase-buckets' ? bucketsExit : 0,
          health: '',
        }
      : { service, state: 'running', exitCode: 0, health: 'healthy' },
  )
  return { oneShots, full, outcome: oneShotOutcome(states, oneShots, labelledOneShots(model())) }
}

test('the returned model waits on the buckets and Kong, and classes the buckets as a one-shot', t => {
  const { oneShots, full } = boot(t, 0)
  assert.ok(oneShots.has('supabase-buckets'))
  assert.equal(
    full.model.services.web.depends_on['supabase-buckets'].condition,
    'service_completed_successfully',
  )
  assert.equal(full.model.services.web.image, 'app-a')
})

test('buckets exited 0: the boot recovers to seeded; exited 1: it still fails', t => {
  const ok = boot(t, 0).outcome
  assert.equal(ok.kind, 'seeded')
  assert.ok(ok.waitFor.includes('web'))
  assert.equal(boot(t, 1).outcome.kind, 'failed')
})
