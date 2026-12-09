/**
 * Static Server Action pairing: live `Next-Action` ids (observed on the wire by the agent's tools) pair with
 * `'use server'` declarations downstream (`pairStaticServerActions`) only when the page route makes the pairing
 * unambiguous.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { RepoServerActionDeclaration } from '../src/server/discovery/server-action-declarations.ts'
import { pairStaticServerActions } from '../src/server/engine/app-knowledge-static-ops.ts'

const hex40 = (n: number): string => n.toString(16).padStart(40, '0')

const declaration = (name: string, file: string, line: number): RepoServerActionDeclaration => ({ name, file, line })

describe('route-module closure fallback pairing', () => {
  const origin = 'http://app.test'
  const records = [
    declaration('updateSurveyAction', 'app/environments/[environmentId]/surveys/actions.ts', 4),
    declaration('createTagAction', 'app/environments/[environmentId]/tags/actions.ts', 3),
    declaration('deleteTagAction', 'app/environments/[environmentId]/tags/actions.ts', 9),
  ]

  it('pairs a nameless live action with its page sole unpaired static export', () => {
    const { live, sourceOnly } = pairStaticServerActions(
      [{ origin, actionId: hex40(20), pageRoute: '/environments/env-1/surveys' }],
      records,
    )
    assert.equal(live[0]!.source?.name, 'updateSurveyAction')
    assert.deepEqual(sourceOnly.map(s => s.symbol).sort(), ['createTagAction', 'deleteTagAction'])
  })

  it('stays unpaired on ambiguity: two static exports on the page, or two nameless live actions', () => {
    const twoStatic = pairStaticServerActions([{ origin, actionId: hex40(21), pageRoute: '/environments/env-1/tags' }], records)
    assert.equal(twoStatic.live[0]!.source, undefined)
    const twoLive = pairStaticServerActions(
      [
        { origin, actionId: hex40(22), pageRoute: '/environments/env-1/surveys' },
        { origin, actionId: hex40(23), pageRoute: '/environments/env-1/surveys' },
      ],
      records,
    )
    assert.deepEqual(twoLive.live.map(l => l.source), [undefined, undefined])
    // Once the named action pairs, the remaining nameless one is its page's sole unpaired action again.
    const named = pairStaticServerActions(
      [
        { origin, actionId: hex40(24), exportName: 'createTagAction', pageRoute: '/environments/env-1/tags' },
        { origin, actionId: hex40(25), pageRoute: '/environments/env-1/tags' },
      ],
      records,
    )
    assert.deepEqual(named.live.map(l => l.source?.name), ['createTagAction', 'deleteTagAction'])
  })
})
