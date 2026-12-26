/** Frozen canonical vulnerability-class taxonomy table (re-exported by `src/vuln-taxonomy.ts`). Browser-safe. */
import type { DedupeFamilyException, VulnTaxonomyEntry } from './vuln-taxonomy-types.ts'
import { VULN_TAXONOMY_TAIL_ENTRIES } from './vuln-taxonomy-table-tail.ts'

/**
 * Frozen canonical vulnerability-class taxonomy table.
 * Derived consumers (`exec-verify.ts`, `coverage-category.ts`, `dedupe.ts`) MUST read from this
 * table rather than maintaining parallel regex ladders or separate CWE-family maps.
 */
/** Shared object/tenant authorization CWE family (BOLA, dual-tenant ABAC, cross-tenant data access). */
const AUTHORIZATION_CWE_FAMILY: readonly string[] = Object.freeze([
  'CWE-639',
  'CWE-284',
  'CWE-285',
  'CWE-862',
  'CWE-863',
  'CWE-566',
  'CWE-1220',
])

export const VULN_TAXONOMY: readonly VulnTaxonomyEntry[] = Object.freeze([
  {
    id: 'bola',
    aliases: [
      'bola',
      'boli',
      'idor',
      'cross_tenant',
      'cross_tenant_read',
      'cross_tenant_write',
      'cross_tenant_export',
      'cross_tenant_document_read',
      'cross_tenant_exfiltration',
      'cross_tenant_repo_theft',
      'cross_tenant_secret_read',
      'cross_tenant_partner_export',
      'cross_tenant_admin_takeover',
      'cross_tenant_chain',
      'cache_tenant_bleed',
      'authz_bypass',
      'authorization_bypass',
      'authz_escalation',
      'authorization',
      'access_control',
      'broken_access_control',
      'object_level_authz',
      'insecure_direct_object_reference',
      'graphql_bola',
      'graphql_authz',
      'signed_url_mint',
      'presigned_url_mint',
      'signed_url_traversal',
      'storage_signed_url',
      'gcs_signed_url',
      's3_presigned_url',
      'azure_sas_mint',
      'horizontal_privesc',
      'horizontal_escalation',
      'broken_object_level_authorization',
      'bac',
      'access_control_bypass',
      'unauthorized_access',
    ],
    canonicalCwe: 'CWE-639',
    cweFamily: AUTHORIZATION_CWE_FAMILY,
    dedupeFamily: 'authorization',
    reviewScope: 'access_control',
    owaspCategory: 'broken-access-control',
    label: 'broken object-level authorization',
    impact: 'An authenticated actor read or changed a resource owned by another tenant or user.',
    remediation:
      'Enforce an object-level authorization check on every request that names a resource id.',
  },
  {
    id: 'dual_tenant_abac',
    aliases: ['dual_tenant_abac', 'abac_bypass'],
    canonicalCwe: 'CWE-639',
    cweFamily: AUTHORIZATION_CWE_FAMILY,
    dedupeFamily: 'authorization',
    reviewScope: 'access_control',
    owaspCategory: 'broken-access-control',
    label: 'cross-tenant ABAC authorization bypass',
    impact:
      'An actor crossed a multi-tenant or role-matrix authorization boundary via a chained sequence.',
    remediation:
      'Enforce tenant and object-level authorization invariants uniformly on every read, batch, and mutation path.',
  },
  {
    id: 'cross_tenant_data_access',
    aliases: [
      'cross_tenant_data_access',
      'owner_setup_idor',
      'cross_tenant_access',
      'tenant_isolation',
      'tenant_isolation_bypass',
      'multi_tenant_bypass',
    ],
    canonicalCwe: 'CWE-639',
    cweFamily: AUTHORIZATION_CWE_FAMILY,
    dedupeFamily: 'authorization',
    reviewScope: 'access_control',
    owaspCategory: 'broken-access-control',
    label: 'cross-tenant data access',
    impact:
      'An authenticated actor in one tenant read or changed an object that another tenant’s account created.',
    remediation:
      'Scope every object lookup to the caller’s tenant server-side and return 403/404 for objects owned by another tenant.',
  },
  {
    id: 'bfla',
    aliases: [
      'bfla',
      'privilege_escalation',
      'privesc',
      'function_level_authz',
      'graphql_bfla',
      'priv_esc',
      'role_escalation',
      'vertical_privesc',
      'vertical_escalation',
      'admin_escalation',
      'broken_function_level_authorization',
    ],
    canonicalCwe: 'CWE-285',
    cweFamily: [
      'CWE-285',
      'CWE-269',
      'CWE-862',
      'CWE-863',
      'CWE-639',
      'CWE-284',
      'CWE-566',
      'CWE-1220',
    ],
    dedupeFamily: 'authorization',
    reviewScope: 'access_control',
    owaspCategory: 'broken-access-control',
    label: 'broken function-level authorization',
    impact: 'A lower-privileged actor invoked a privileged function that should be role-gated.',
    remediation: 'Gate the function server-side on the caller role, not on client-side visibility.',
  },
  {
    id: 'mass_assignment',
    aliases: ['mass_assignment'],
    canonicalCwe: 'CWE-915',
    cweFamily: ['CWE-915', 'CWE-285', 'CWE-863'],
    dedupeFamily: 'mass_assignment',
    reviewScope: 'not_access_control',
    owaspCategory: 'broken-access-control',
    label: 'mass assignment',
    impact: 'An over-posted field persisted a value the actor was not allowed to set.',
    remediation: 'Allowlist assignable fields and bind them explicitly server-side.',
  },
  {
    id: 'path_traversal',
    aliases: [
      'path_traversal',
      'directory_traversal',
      'lfi',
      'local_file_inclusion',
      'arbitrary_file_read',
      'file_inclusion',
    ],
    canonicalCwe: 'CWE-22',
    cweFamily: ['CWE-22', 'CWE-23', 'CWE-73'],
    dedupeFamily: 'path_traversal',
    reviewScope: 'not_access_control',
    owaspCategory: 'broken-access-control',
    label: 'path traversal',
    impact: 'Path input escaped the intended base directory on the server.',
    remediation:
      'Resolve canonical paths and verify they remain inside the allowed root directory.',
  },
  {
    id: 'archive_entry_traversal',
    aliases: ['archive_entry_traversal'],
    canonicalCwe: 'CWE-22',
    cweFamily: ['CWE-22', 'CWE-23', 'CWE-73'],
    dedupeFamily: 'path_traversal',
    reviewScope: 'not_access_control',
    owaspCategory: 'broken-access-control',
    label: 'archive entry traversal',
    impact:
      'An archive served to another principal carried an entry name that escapes the extraction root when unpacked.',
    remediation:
      'Reject or sanitize archive entry names that are absolute or contain parent-directory segments before packing or serving.',
  },
  {
    id: 'sqli',
    aliases: [
      'sqli',
      'sql_injection',
      'sqli_error',
      'sql_boolean',
      'sql_boolean_diff',
      'boolean_sqli',
      'boolean_differential',
      'blind_sqli',
      'sqli_status',
      'sql_status',
      'sql_status_diff',
      'status_sqli',
      'status_boolean',
      'sqli_time',
      'sql_time',
      'timing',
      'sqli_boolean',
      'blind_time_sqli',
    ],
    canonicalCwe: 'CWE-89',
    // One-directional: specific SQLi receipts accept generic CWE-74 proposals, never the reverse.
    cweFamily: ['CWE-89', 'CWE-564', 'CWE-74'],
    dedupeFamily: 'sqli',
    reviewScope: 'not_access_control',
    owaspCategory: 'injection-input',
    label: 'SQL injection',
    impact:
      'Injected input changed the SQL query structure or timing of the server-side operation.',
    remediation:
      'Use parameterized queries / prepared statements; never concatenate input into SQL.',
  },
  {
    id: 'nosqli',
    aliases: ['nosqli', 'nosql_injection'],
    canonicalCwe: 'CWE-943',
    // One-directional: specific NoSQLi receipts accept generic CWE-74 proposals, never CWE-89.
    cweFamily: ['CWE-943', 'CWE-74'],
    dedupeFamily: 'nosqli',
    reviewScope: 'not_access_control',
    owaspCategory: 'injection-input',
    label: 'NoSQL injection',
    impact: 'Injected query operators or predicates altered a server-side NoSQL query.',
    remediation:
      'Validate and coerce input types strictly and reject untrusted query operator objects.',
  },
  {
    id: 'ssti',
    aliases: ['ssti', 'template_injection'],
    canonicalCwe: 'CWE-1336',
    cweFamily: ['CWE-1336', 'CWE-94', 'CWE-74'],
    dedupeFamily: 'ssti',
    reviewScope: 'not_access_control',
    owaspCategory: 'injection-input',
    label: 'server-side template injection',
    impact: 'Untrusted input was evaluated by a server-side template engine.',
    remediation:
      'Pass user input as template data rather than compiling it as template source; use a logic-less or sandboxed template context.',
  },
  {
    id: 'command_injection',
    aliases: [
      'command_injection',
      'os_command_injection',
      'cmdi',
      'rce',
      'code_injection',
      'eval_injection',
      'code_eval',
      'blind_time_cmdi',
    ],
    canonicalCwe: 'CWE-78',
    cweFamily: ['CWE-78', 'CWE-77', 'CWE-94', 'CWE-74'],
    dedupeFamily: 'cmdi',
    reviewScope: 'not_access_control',
    owaspCategory: 'injection-input',
    label: 'command injection',
    impact: 'Injected input altered a server-side OS command execution.',
    remediation:
      'Pass arguments as an argv array without a shell and strictly allowlist dynamic parameters.',
  },
  {
    id: 'injection',
    aliases: ['injection', 'injection_input'],
    canonicalCwe: 'CWE-74',
    // Tight by design (F1): generic `injection` receipt accepts ONLY CWE-74 so it can never
    // satisfy a specific confirmed CWE-89/CWE-78/CWE-1336/CWE-943 drift check on reverify.
    cweFamily: ['CWE-74'],
    dedupeFamily: 'injection_generic',
    reviewScope: 'not_access_control',
    owaspCategory: 'injection-input',
    label: 'injection',
    impact:
      'Injected input changed the query/command structure or timing of the server-side operation.',
    remediation:
      'Use parameterized queries and context-appropriate encoding; never concatenate input into a command.',
  },
  {
    id: 'xxe',
    aliases: ['xxe', 'blind_xxe', 'xml_external_entity'],
    canonicalCwe: 'CWE-611',
    cweFamily: ['CWE-611'],
    dedupeFamily: 'xxe',
    reviewScope: 'not_access_control',
    owaspCategory: 'injection-input',
    label: 'XML external entity injection',
    impact: 'The XML parser resolved an attacker-supplied external entity or out-of-band canary.',
    remediation: 'Disable external entities and DTD processing in the XML parser.',
  },
  {
    id: 'parser_cache_differential',
    aliases: [
      'parser_cache_differential',
      'cache_poisoning',
      'cache_deception',
      'request_smuggling',
      'http_request_smuggling',
      'smuggling',
      'cache_bleed',
      'web_cache_deception',
      'web_cache_poisoning',
      'path_confusion',
    ],
    canonicalCwe: 'CWE-444',
    cweFamily: ['CWE-444', 'CWE-436', 'CWE-525', 'CWE-524'],
    dedupeFamily: 'parser_cache',
    reviewScope: 'not_access_control',
    owaspCategory: 'injection-input',
    label: 'parser / cache differential boundary bypass',
    impact:
      'A parser or cache key differential between surfaces bypassed access or tenant isolation.',
    remediation:
      'Normalize parsing across layers and key shared caches by tenant and authenticated identity.',
  },
  {
    id: 'xss',
    aliases: [
      'xss',
      'xss_stored',
      'stored_xss',
      'xss_reflected',
      'reflected_xss',
      'dom_xss',
      'xss_dom',
      'browser_xss',
      'browser_dom',
      'browser_exec',
      'cross_site_scripting',
      'markup',
      'html_injection',
    ],
    canonicalCwe: 'CWE-79',
    cweFamily: ['CWE-79', 'CWE-80', 'CWE-83'],
    dedupeFamily: 'xss',
    reviewScope: 'not_access_control',
    owaspCategory: 'cors-client-side',
    label: 'cross-site scripting',
    impact:
      'Actor-supplied markup was stored or reflected and executed in another user’s browser context.',
    remediation:
      'Encode output for the HTML context and apply a restrictive Content-Security-Policy.',
  },
  {
    id: 'csrf',
    aliases: ['csrf', 'xsrf', 'cross_site_request_forgery'],
    canonicalCwe: 'CWE-352',
    cweFamily: ['CWE-352'],
    dedupeFamily: 'csrf',
    reviewScope: 'not_access_control',
    owaspCategory: 'cors-client-side',
    label: 'cross-site request forgery',
    impact:
      'A cross-site request performed a state change as the victim without a valid intent token.',
    remediation:
      'Require a per-session anti-CSRF token (or SameSite=Lax cookies) on state-changing routes.',
  },
  {
    id: 'postmessage',
    aliases: ['postmessage'],
    canonicalCwe: 'CWE-346',
    cweFamily: ['CWE-346', 'CWE-942'],
    dedupeFamily: 'cors',
    reviewScope: 'not_access_control',
    owaspCategory: 'cors-client-side',
    label: 'insecure postMessage origin validation',
    impact: 'A client-side postMessage handler trusted messages from an unverified origin.',
    remediation:
      'Validate event.origin against an explicit allowlist before acting on postMessage payloads.',
  },
  {
    id: 'cors_misconfiguration',
    aliases: ['cors_misconfiguration'],
    canonicalCwe: 'CWE-942',
    cweFamily: ['CWE-942', 'CWE-346'],
    dedupeFamily: 'cors',
    reviewScope: 'not_access_control',
    owaspCategory: 'cors-client-side',
    label: 'permissive CORS configuration',
    impact:
      'Cross-origin responses reflected untrusted origins or exposed authenticated data cross-origin.',
    remediation:
      'Allowlist trusted origins explicitly and never reflect arbitrary Origin headers with credentials.',
  },
  {
    id: 'security_headers',
    aliases: ['security_headers', 'csp'],
    canonicalCwe: 'CWE-693',
    cweFamily: ['CWE-693', 'CWE-1021'],
    dedupeFamily: 'security_headers',
    reviewScope: 'not_access_control',
    owaspCategory: 'misconfig-exposure',
    label: 'missing or weak security headers',
    impact:
      'Missing browser protection headers weakened defense-in-depth against client-side attacks.',
    remediation:
      'Serve restrictive Content-Security-Policy, X-Content-Type-Options, and framing protection headers.',
  },
  {
    id: 'cookie_flags',
    aliases: ['cookie_flags', 'insecure_cookie'],
    canonicalCwe: 'CWE-614',
    cweFamily: ['CWE-614', 'CWE-1004', 'CWE-1275'],
    dedupeFamily: 'cookie_flags',
    reviewScope: 'not_access_control',
    owaspCategory: 'crypto-tls-transport',
    label: 'insecure cookie attributes',
    impact: 'Session cookies lacked Secure, HttpOnly, or SameSite attributes.',
    remediation:
      'Set Secure, HttpOnly, and an appropriate SameSite attribute on all authentication cookies.',
  },
  {
    id: 'transport_crypto',
    aliases: ['plaintext_transport', 'weak_cipher'],
    canonicalCwe: 'CWE-319',
    cweFamily: ['CWE-319', 'CWE-295', 'CWE-327'],
    dedupeFamily: 'transport_crypto',
    reviewScope: 'not_access_control',
    owaspCategory: 'crypto-tls-transport',
    label: 'weak transport or cryptographic posture',
    impact: 'Traffic or secrets relied on weak TLS/cipher settings or unencrypted transport.',
    remediation: 'Enforce modern TLS (1.2+) with HSTS and strong AEAD cipher suites.',
  },
  {
    id: 'ssrf',
    aliases: ['ssrf', 'blind_ssrf', 'oob_ssrf', 'oob', 'blind_oob', 'server_side_request_forgery'],
    canonicalCwe: 'CWE-918',
    cweFamily: ['CWE-918'],
    dedupeFamily: 'ssrf',
    reviewScope: 'not_access_control',
    owaspCategory: 'ssrf-redirects',
    label: 'server-side request forgery',
    impact: 'The target fetched an attacker-supplied destination or out-of-band canary.',
    remediation:
      'Allowlist outbound destinations and block private, loopback, and link-local IP ranges after DNS resolution.',
  },
  {
    id: 'cross_surface_pivot',
    aliases: ['cross_surface_pivot', 'cross_surface', 'internal_pivot', 'ssrf_pivot'],
    canonicalCwe: 'CWE-918',
    cweFamily: ['CWE-918', 'CWE-284', 'CWE-639'],
    dedupeFamily: 'ssrf',
    reviewScope: 'access_control',
    owaspCategory: 'ssrf-redirects',
    label: 'cross-surface multi-hop privilege pivot',
    impact:
      'An attacker-origin chain pivoted across application surfaces to reach a protected internal or privileged action.',
    remediation:
      'Enforce strict authentication, allowlists, and provenance checks at every cross-service and async boundary.',
  },
  {
    id: 'open_redirect',
    aliases: ['open_redirect', 'redirect', 'url_redirect', 'unvalidated_redirect'],
    canonicalCwe: 'CWE-601',
    cweFamily: ['CWE-601'],
    dedupeFamily: 'open_redirect',
    reviewScope: 'not_access_control',
    owaspCategory: 'ssrf-redirects',
    label: 'open redirect',
    impact: 'An attacker-controlled redirect target sent users to an untrusted external origin.',
    remediation:
      'Restrict redirect targets to relative paths or an explicit allowlist of trusted origins.',
  },
  {
    id: 'webhook_forgery',
    aliases: ['webhook_forgery', 'webhook_signature', 'hmac_bypass', 'signature_bypass'],
    canonicalCwe: 'CWE-345',
    cweFamily: ['CWE-345', 'CWE-347', 'CWE-287'],
    dedupeFamily: 'auth_bypass',
    reviewScope: 'access_control',
    owaspCategory: 'auth-identity',
    label: 'webhook signature forgery',
    impact:
      'A webhook handler accepted an unsigned or forged payload without validating its cryptographic signature.',
    remediation:
      'Verify webhook HMAC signatures in constant time over the raw request body using server-side secret material and enforce replay timestamps.',
  },
  {
    id: 'jwt_forgery',
    aliases: ['jwt_forgery', 'jwt', 'jwt_none', 'token_forgery'],
    canonicalCwe: 'CWE-347',
    cweFamily: ['CWE-347', 'CWE-287', 'CWE-345'],
    dedupeFamily: 'auth_bypass',
    reviewScope: 'access_control',
    owaspCategory: 'auth-identity',
    label: 'JWT / token forgery authentication bypass',
    impact:
      'A forged or improperly verified authentication token bypassed authentication on a protected route.',
    remediation:
      'Verify token signatures strictly against an explicit algorithm allowlist and server-controlled key material; reject alg=none and untrusted headers.',
  },
  ...VULN_TAXONOMY_TAIL_ENTRIES,
])

/**
 * Explicit narrow exceptions where a CWE accepted on an entry's receipt `cweFamily` MUST NOT
 * inherit that entry's `dedupeFamily`, preserving intentional cross-class vetoes in semantic
 * deduplication (e.g. keeping Mass Assignment CWE-915 disjoint from BOLA/BFLA CWE-285/CWE-863).
 */
export const DEDUPE_FAMILY_EXCEPTIONS: readonly DedupeFamilyException[] = Object.freeze([
  {
    entryId: 'mass_assignment',
    cwe: 'CWE-285',
    reason:
      'Keep Mass Assignment (CWE-915) disjoint from BOLA/BFLA (CWE-285/CWE-639) in semantic dedupe so both bugs on the same mutation route stay separate.',
  },
  {
    entryId: 'mass_assignment',
    cwe: 'CWE-863',
    reason:
      'Keep Mass Assignment (CWE-915) disjoint from BOLA/BFLA (CWE-863/CWE-639) in semantic dedupe so both bugs on the same mutation route stay separate.',
  },
  {
    entryId: 'cross_surface_pivot',
    cwe: 'CWE-284',
    reason:
      'A cross-surface pivot receipt may be attributed to the access-control CWE its oracle confirms, but the pivot (SSRF dedupe family) must stay disjoint from plain BOLA/BFLA findings on the same route.',
  },
  {
    entryId: 'cross_surface_pivot',
    cwe: 'CWE-639',
    reason:
      'A cross-surface pivot receipt may be attributed to the access-control CWE its oracle confirms, but the pivot (SSRF dedupe family) must stay disjoint from plain BOLA/BFLA findings on the same route.',
  },
  {
    entryId: 'prompt_injection',
    cwe: 'CWE-77',
    reason:
      'Prompt injection accepts the generic CWE-77 neutralization parent on receipts, but must never dedupe-merge with OS command injection findings on the same route.',
  },
])
