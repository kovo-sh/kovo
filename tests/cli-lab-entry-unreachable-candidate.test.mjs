// `entryTargets` fails closed when any entry candidate sits on no lab network: dropping it would let the remaining
// candidate become the entry by elimination, never probed against the one Kovo cannot reach (a guess).
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { entryTargets } from '../packages/cli/src/lab-entry.mjs'

const model = {
  services: { app: { networks: { default: null } }, db: { network_mode: 'none' } },
  networks: { default: { name: 'lab_default' } },
}
const alias = s => `kovo-${s}`

describe('entryTargets never drops an unreachable candidate', () => {
  it('unreachable: one of two candidates is on no lab network', () => {
    const got = entryTargets(
      model,
      [
        { service: 'app', port: 3000 },
        { service: 'db', port: 3306 },
      ],
      alias,
    )
    assert.deepEqual(got, { kind: 'unreachable', service: 'db' })
  })

  it('targets: every candidate is on a lab network', () => {
    const got = entryTargets(model, [{ service: 'app', port: 3000 }], alias)
    assert.deepEqual(got, {
      kind: 'targets',
      targets: [
        {
          service: 'app',
          port: 3000,
          network: { key: 'default', name: 'lab_default' },
          alias: 'kovo-app',
          origin: 'http://kovo-app:3000',
        },
      ],
    })
  })
})
