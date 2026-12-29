import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'

const CONTAINER_FLAGS = [
  '--cap-drop=ALL',
  '--security-opt=no-new-privileges',
  '--user=1000:1000',
  '--network=none',
  '--log-driver=none',
]

/** Every verb that takes container env, in each spelling the engine CLI accepts. */
function envArgvs(assignment: string): string[][] {
  return [['-e', assignment], ['--env', assignment], [`--env=${assignment}`]].flatMap(flag => [
    ['run', ...CONTAINER_FLAGS, ...flag, 'app-a:latest'],
    ['create', ...CONTAINER_FLAGS, ...flag, 'app-a:latest'],
    ['exec', ...flag, 'kovo-lab-app-a', 'id'],
  ])
}

const ACCEPTED = [
  'FOO=bar',
  'FOO=',
  '_FOO=bar',
  'FOO=a=b c',
  'APP_CONF_System.Listen=:5212',
  'MY-APP.HOST=localhost',
]

const REJECTED = [
  'FOO',
  'APP_CONF_System.Listen',
  'MY-APP',
  '',
  '=val',
  '-BAD=1',
  '.BAD=1',
  '1BAD=1',
  'BAD KEY=1',
  ' BAD=1',
  'BAD =1',
  'BAD\tKEY=1',
  'BAD\nKEY=1',
  'BAD\0KEY=1',
  'BAD/KEY=1',
  'BAD$KEY=1',
  'BÄD=1',
]

describe('SANDBOX-RULE env assignment', () => {
  for (const assignment of ACCEPTED) {
    test(`admits ${JSON.stringify(assignment)}`, () => {
      for (const argv of envArgvs(assignment)) {
        assert.doesNotThrow(() => assertSandboxRuleArgv(argv, 'lab'), JSON.stringify(argv))
      }
    })
  }

  for (const assignment of REJECTED) {
    test(`refuses ${JSON.stringify(assignment)}`, () => {
      for (const argv of envArgvs(assignment)) {
        assert.throws(
          () => assertSandboxRuleArgv(argv, 'lab'),
          { name: 'SandboxRuleViolation', message: /\[forbidden_value\].*explicit KEY=VALUE/s },
          JSON.stringify(argv),
        )
      }
    })
  }
})
