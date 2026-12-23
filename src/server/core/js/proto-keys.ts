/**
 * Canonical JS prototype-pollution key set: the own-property names that must never be copied onto, or looked up on, a
 * plain object built from untrusted input (`__proto__`, `constructor`, `prototype`). Pure leaf with zero imports so
 * every layer can share the one table instead of hand-typing its own copy.
 */
// @syntactic-regex: rfc ECMA-262 §20.1.3 — JS object prototype-chain property names, not a semantic wordlist
export const RESERVED_PROTO_KEYS: ReadonlySet<string> = new Set([
  '__proto__',
  'constructor',
  'prototype',
])
