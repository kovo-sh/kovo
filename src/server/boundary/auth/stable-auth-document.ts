/** The auth-document normalizer (split from `session-liveness.ts`): a leaf, so every sign-in comparison can share it. */
import { assertNever } from '../../../shared/run-status.ts'

const SCRIPT_ELEMENT_RE = /<script\b[^>]*>[\s\S]*?<\/script>/gi
const PER_RESPONSE_ATTRIBUTE_RE =
  /\s(?:nonce|integrity|value|content)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi
const WHITESPACE_RE = /\s+/g
const OPAQUE_RUN_RE = /[A-Za-z0-9+/_=-]{24,}/g

/**
 * THE auth-document normalizer. Both modes drop per-response attribute values (`nonce`, `integrity`, `value`,
 * `content`: CSP nonces, hidden anti-forgery inputs, `<meta>` tokens) and collapse opaque runs (>= 24 token chars) and
 * whitespace.
 * - `fingerprint` (persisted calibration fingerprints; byte-stable): also collapses `<script>` bodies and digits, so a
 *   login shell matches across builds and clocks.
 * - `diff` (authenticated vs anonymous same-route comparison): keeps scripts and digits, so per-principal payload
 *   (counts, ids, hydration state) still differs while per-response nonces / anti-forgery tokens do not.
 */
export function stableAuthDocument(body: string, mode: 'fingerprint' | 'diff'): string {
  switch (mode) {
    case 'fingerprint':
      return body
        .replace(SCRIPT_ELEMENT_RE, '<script>')
        .replace(PER_RESPONSE_ATTRIBUTE_RE, '')
        .replace(OPAQUE_RUN_RE, '#')
        .replace(/\d+/g, '0')
        .replace(WHITESPACE_RE, ' ')
        .trim()
    case 'diff':
      return body
        .replace(PER_RESPONSE_ATTRIBUTE_RE, '')
        .replace(OPAQUE_RUN_RE, '#')
        .replace(WHITESPACE_RE, ' ')
        .trim()
    default:
      return assertNever(mode)
  }
}
