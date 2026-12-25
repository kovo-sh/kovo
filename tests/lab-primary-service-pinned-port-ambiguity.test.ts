/**
 * A tied multi-service lab stack is refused with a remedy the operator can follow. The pin alone selects nothing when
 * no service (or more than one) declares its port, so the refusal names the port declaration as well as the pin.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { resolveLabStackServices } from '../src/server/lab-proxy.ts'
import { LabBootError, type LabConfig } from '../src/server/runtime/lab/lab-proxy-spec.ts'

const compose = (webExpose: string[], workerExpose: string[]) =>
  [
    'services:',
    '  web:',
    '    image: example/web:1',
    ...webExpose.map(port => `    expose: [${port}]`),
    '  worker:',
    '    image: example/worker:1',
    ...workerExpose.map(port => `    expose: [${port}]`),
    '',
  ].join('\n')

const primary = (composeYaml: string, config: Partial<LabConfig>) =>
  resolveLabStackServices({ labConfig: { enabled: true, ...config }, composeYaml }).primaryService
    .name

function refusal(composeYaml: string, config: Partial<LabConfig>): string {
  try {
    primary(composeYaml, config)
  } catch (error) {
    assert.ok(error instanceof LabBootError)
    assert.equal(error.code, 'LAB_PRIMARY_SERVICE_AMBIGUOUS')
    return error.message
  }
  return assert.fail('an ambiguous stack must be refused')
}

const REMEDY =
  /exactly one service \(first compose `expose:` entry, or `internalPort` in labConfig\.services\) and set labConfig\.internalPort/

describe('LAB_PRIMARY_SERVICE_AMBIGUOUS names a remedy that clears it', () => {
  it('a pin no service declares: the refusal reports the pin and asks for the declaration', () => {
    const message = refusal(compose([], []), { internalPort: 8080 })
    assert.match(
      message,
      /labConfig\.internalPort 8080 is not the declared port of exactly one service/,
    )
    assert.match(message, REMEDY)
  })

  it('a pin two services declare is refused with the same remedy', () => {
    const message = refusal(compose(['8080'], ['8080']), { internalPort: 8080 })
    assert.match(
      message,
      /labConfig\.internalPort 8080 is not the declared port of exactly one service/,
    )
    assert.match(message, REMEDY)
  })

  it('without a pin the refusal names both steps and claims no pin', () => {
    const message = refusal(compose([], []), {})
    assert.match(message, REMEDY)
    assert.doesNotMatch(message, /is not the declared port/)
  })

  it('following the compose remedy selects the declaring service, whichever it is', () => {
    assert.equal(primary(compose(['8080'], []), { internalPort: 8080 }), 'web')
    assert.equal(primary(compose([], ['8080']), { internalPort: 8080 }), 'worker')
    assert.equal(primary(compose(['8080'], ['9090']), { internalPort: 8080 }), 'web')
  })

  it('a pin listed after another `expose:` entry is refused until it is the first entry', () => {
    assert.match(refusal(compose(['9000, 8080'], ['9090']), { internalPort: 8080 }), REMEDY)
    assert.equal(primary(compose(['8080, 9000'], ['9090']), { internalPort: 8080 }), 'web')
  })

  it('following the labConfig.services remedy selects the declaring service', () => {
    const services = [
      { name: 'web', image: 'example/web:1', internalPort: 8080 },
      { name: 'worker', image: 'example/worker:1' },
    ]
    assert.equal(primary(compose([], []), { internalPort: 8080, services }), 'web')
  })
})
