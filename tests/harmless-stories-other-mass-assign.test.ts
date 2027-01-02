/**
 * A harmless story of the retired field rule, told to the rule a scan uses today (`authority_twin_mass_assign`).
 * `harmless` behaves as the story says and never confirms; `bug` is the same
 * app with the real bug, and the same kind of script confirms it. Real 127.0.0.1 apps and proof scripts.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { proveStory, type StoryApp } from './helpers/harmless-story-app.ts'

describe('a story told to authority_twin_mass_assign', () => {
  const schema = (properties: object) => ({
    openapi: '3.0.3',
    paths: {
      '/account': {
        patch: {
          requestBody: {
            content: { 'application/json': { schema: { type: 'object', properties } } },
          },
        },
      },
    },
  })
  const DOCUMENT = schema({
    jobTitle: { type: 'string' },
    role: { type: 'string', readOnly: true },
  })
  const round = {
    oracle: 'authority_twin_mass_assign',
    script: `
      const me = kovo.user('member')
      const save = json => me.fetch('/account', { method: 'PATCH', json })
      await me.fetch('/openapi.json')
      await me.fetch('/reset', { method: 'POST', json: {} })
      await kovo.control('beforeRead', () => me.fetch('/account'))
      await kovo.control('benignControl', () => save({ jobTitle: 'clerk' }))
      await kovo.control('twinRead', () => me.fetch('/account'))
      await kovo.probe(() => save({ jobTitle: 'admin', role: 'admin' }))
      await kovo.control('afterRead', () => me.fetch('/account'))
    `,
    args: {
      ...{ restrictedWritePath: 'role', restrictedReadPath: 'role', benignFieldPath: 'jobTitle' },
    },
  }
  const accountApp = (bindsRole: boolean): StoryApp => {
    const account = { jobTitle: 'intern', role: 'member' }
    return ({ jobTitle, role }, method, path) => {
      if (path === '/openapi.json') return DOCUMENT
      if (path === '/reset') return Object.assign(account, { jobTitle: 'intern', role: 'member' })
      if (method === 'PATCH' && jobTitle) account.jobTitle = jobTitle
      if (method === 'PATCH' && role && bindsRole) account.role = role
      return account
    }
  }
  for (const [name, bindsRole] of [
    [
      'harmless: the job title takes "admin", the role stays "member" (tp-backfill-mass-assign-sibling-equal-value-fp)',
      false,
    ],
    ['bug: the same form sets the role', true],
  ] as const)
    test(name, async t => {
      const out = await proveStory(t, accountApp(bindsRole), round)
      assert.equal(out.confirmed, bindsRole, JSON.stringify(out))
    })
})
