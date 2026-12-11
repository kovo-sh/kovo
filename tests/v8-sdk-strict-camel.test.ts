/**
 * v8 Bucket 3 — SDK Strict camelCase Option & Canonical Surface Tests.
 *
 * Defensive QA: verifies that `worker/kovo_verify/kovo_verify.ts` removes dead v6/v7 shims
 * (`httpSend`, `http2`, `timing`, `TimingResult`) and legacy dual `snake_case` option-key
 * translators while preserving the canonical RPC wire contract (`http_send`, `seal_capability`,
 * `hmac_sign`, `jwt_sign`, `await_async`, `prove_composite`, `prove_*`) and strict camelCase
 * option interfaces, and that `src/server/agent-prompts.ts`
 * match the single canonical surface with zero contamination.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SDK_PATH = join(REPO_ROOT, 'worker/kovo_verify/kovo_verify.ts')
const PROMPTS_PATH = join(REPO_ROOT, resolveCanonicalPath('src/server/agent-prompts.ts', loadRepoMoveLedger(REPO_ROOT)))

test('kovo_verify.ts drops dead v6/v7 shims and all redundant snake_case option aliases', () => {
  const sdk = readFileSync(SDK_PATH, 'utf8')
  const loc = sdk.trimEnd().split('\n').length
  assert.ok(loc <= 800, `kovo_verify.ts should stay <= 800 LOC after strict camelCase cleanup, got ${loc}`)

  const removedTokens = [
    'httpSend(',
    'async http2(',
    'readonly timing =',
    'interface TimingResult',
    'capability_target',
    'capability_header_name',
    'capability_cookie_name',
    'capability_query_param',
    'hop_receipt_id',
    'hop_id',
    'ttl_ms',
    'default_header_name',
    'default_cookie_name',
    'allowed_origins',
    'key_handle',
    'poll_request',
    'match_predicate',
    'expect_status',
    'timeout_ms',
    'interval_ms',
    'max_attempts?:',
    'r.max_attempts',
    'trigger_exchange_id',
    't_trigger_ms',
    'correlation_id',
    'correlation_ids',
    'entity_id',
    'body_matches',
    'expect_delta',
    'immediate_ms',
    'window_ms',
    // Capability-injection snake_case aliases (`header_name` / `body_field` / `json_path`) — the SDK reads camelCase only.
    'json_path',
    "header_name ??",
    'body_field ??',
  ]
  for (const token of removedTokens) {
    assert.equal(sdk.includes(token), false, `legacy alias/shim "${token}" must be removed from kovo_verify.ts`)
  }
  // Contract update: a small set of call-shape aliases was deliberately reintroduced by the SDK preflight /
  // alias-normalization layer (commits ac312c7e "align kovo_verify SDK ... (R3 lever 3)" and 8d154c4f
  // "hmac_sign / hash argument-alias normalization"): `exchange_id` (EXCHANGE_ARG_KEYS), `secret_handle`
  // (HMAC_HANDLE_KEYS, runtime mirror of rpc-contract normalizeHmacSignArgs), and the `hopId` seal alias
  // (capability-injection `json_path` / `cap_id` guessing was later removed). They are pinned to those normalizer tables rather than
  // scattered option translators. Live coverage: tests/recall-r3-sdk-skills.test.ts,
  // tests/v8-q27-fix-sdk-ergo.test.ts, tests/sdk-hash-and-redacted-preflight.test.ts.
  assert.ok(sdk.includes("EXCHANGE_ARG_KEYS = ['exchangeId', 'exchange', 'exchange_id',"), 'exchange_id must only appear as an EXCHANGE_ARG_KEYS normalizer alias')
  assert.ok(sdk.includes("HMAC_HANDLE_KEYS = ['secretHandle', 'handle', 'capability', 'keyHandle', 'secret', 'key', 'secret_handle']"), 'secret_handle must only appear as a HMAC_HANDLE_KEYS normalizer alias')
})

test('agent-prompts.ts aligns with canonical surface, budgets, and zero contamination', () => {
  const prompts = readFileSync(PROMPTS_PATH, 'utf8')

  assert.equal(prompts.includes('ctx.httpSend'), false)
  assert.equal(prompts.includes('ctx.http2'), false)
  assert.equal(prompts.includes('ctx.timing'), false)
  // Real-repo v8 contamination scan: asserted once in tests/v8-contamination.test.ts and by scripts/check-v8-contamination.ts (worker-gate + CI).
})
