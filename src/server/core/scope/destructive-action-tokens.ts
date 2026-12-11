/**
 * Sole destructive-action verb set shared by durable-lease body scanning, lease-side JSON-RPC classification, and
 * request-admission JSON-RPC classification, so the three can never drift apart.
 */

const DESTRUCTIVE_ACTION_TOKENS: ReadonlySet<string> = new Set([
  'delete',
  'destroy',
  'drop',
  'purge',
  'wipe',
  'truncate',
  'terminate',
  'deactivate',
  'unregister',
  'unsubscribe',
  'remove',
  'cancel',
  'close',
  'reset',
  'revoke',
  'rotate',
  'reissue',
  'regenerate',
  'refund',
  'charge',
  'payout',
  'transfer',
  'withdraw',
  'wire',
  'impersonate',
  'escalate',
  'broadcast',
  'exec',
  'eval',
  'shell',
  'deploy',
  'nuke',
  'kill',
  'shutdown',
])

/**
 * Splits an identifier into lowercase tokens: camelCase / PascalCase boundaries are detected case-sensitively
 * (`dropdownOptions` -> `dropdown`, `options`; `HTTPDelete` -> `http`, `delete`) BEFORE lowercasing, then any
 * non-alphanumeric run separates tokens (`wallet.transfer`, `user_delete`, `rpc:kill`).
 */
function splitIdentifierTokens(value: string): string[] {
  return value
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean)
}

/** True when any whole identifier token of `value` is a canonical destructive-action verb. */
export function hasDestructiveActionToken(value: string): boolean {
  return splitIdentifierTokens(value).some(token => DESTRUCTIVE_ACTION_TOKENS.has(token))
}
