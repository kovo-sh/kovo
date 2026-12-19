/**
 * An expired Claude OAuth login (`Failed to authenticate: OAuth session expired and could not be refreshed`, an
 * `is_error` result with subtype `success`) is a reviewer auth outage (`auth_missing`), never a `review_failed`
 * content error: auth_missing ranges auto-replay after re-login and trip the outage alarm.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { isClaudeLoginPrompt } from '../scripts/lib/dispatch-claude-auth.mts'
import { classifyReviewError } from '../scripts/lib/post-merge-review.mts'

const EXPIRED = 'Failed to authenticate: OAuth session expired and could not be refreshed'

test('the expired-OAuth result text is a login prompt', () => {
  assert.equal(isClaudeLoginPrompt(EXPIRED), true)
  assert.equal(isClaudeLoginPrompt('OAuth token has expired'), true)
  assert.equal(isClaudeLoginPrompt('Not logged in · Please run /login'), true)
})

test('a reviewer outcome carrying the expired-OAuth text is classified auth_missing', () => {
  const r = classifyReviewError(`review shard 1: ${EXPIRED}`, {
    authMissing: false,
    transportError: false,
  })
  assert.equal(r.errorClass, 'auth_missing')
  assert.match(r.reason, /^auth-missing: /)
})

test('ordinary review failures stay review_failed', () => {
  assert.equal(isClaudeLoginPrompt('API Error: 503 upstream overloaded'), false)
  const r = classifyReviewError('reviewer exited 1: verdict file missing', {
    authMissing: false,
    transportError: false,
  })
  assert.equal(r.errorClass, 'review_failed')
})
