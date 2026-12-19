/**
 * Isomorphic OWASP coverage-cell projection shared by the server coverage store and the run UI.
 *
 * Keeps `Finding.category` untouched (preserving benchmark grader keys) while projecting every
 * floor, agentic, and baseline evidence-review finding category onto its canonical OWASP coverage
 * cell. Browser-safe: zero `node:*` and zero `src/server/*` imports.
 */
import { owaspCategories, type OwaspCategory } from '../domain.ts'
import { CANONICAL_CLASS_TO_OWASP } from '../vuln-taxonomy.ts'

const OWASP_SET: ReadonlySet<string> = new Set(owaspCategories)

const CLASS_TO_OWASP: Readonly<Record<string, OwaspCategory>> = {
  // Broken Access Control
  authz: 'broken-access-control',
  graphql: 'broken-access-control',
  'force-browsing': 'broken-access-control',

  // Auth & Identity
  'auth-identity': 'auth-identity',
  auth: 'auth-identity',
  authn: 'auth-identity',
  authentication: 'auth-identity',
  session: 'auth-identity',
  oidc: 'auth-identity',
  saml: 'auth-identity',
  mfa: 'auth-identity',
  'account-takeover': 'auth-identity',
  ato: 'auth-identity',
  'credential-stuffing': 'auth-identity',
  'brute-force': 'auth-identity',
  webhook: 'auth-identity',

  // Injection & Input Validation (canonical xxe/sqli/nosqli/cmdi/ssti/cache entries derived from src/vuln-taxonomy.ts)
  ldapi: 'injection-input',
  'ldap-injection': 'injection-input',
  'xpath-injection': 'injection-input',
  crlf: 'injection-input',
  'crlf-injection': 'injection-input',
  'header-injection': 'injection-input',
  'expression-language': 'injection-input',
  'el-injection': 'injection-input',
  ognl: 'injection-input',
  'log-injection': 'injection-input',
  cache: 'injection-input',
  'cwe-89': 'injection-input',

  // CORS & Client-Side (canonical xss/csrf/postmessage entries derived from src/vuln-taxonomy.ts)
  'cors-client-side': 'cors-client-side',
  cors: 'cors-client-side',
  clickjacking: 'cors-client-side',
  'dom-clobbering': 'cors-client-side',
  csti: 'cors-client-side',
  'client-side': 'cors-client-side',
  tabnabbing: 'cors-client-side',
  'websocket-hijacking': 'cors-client-side',
  cswsh: 'cors-client-side',

  // SSRF & Redirects
  'ssrf-redirects': 'ssrf-redirects',

  // Crypto, TLS & Transport
  'crypto-tls-transport': 'crypto-tls-transport',
  crypto: 'crypto-tls-transport',
  cryptography: 'crypto-tls-transport',
  'weak-crypto': 'crypto-tls-transport',
  tls: 'crypto-tls-transport',
  ssl: 'crypto-tls-transport',
  hsts: 'crypto-tls-transport',
  cleartext: 'crypto-tls-transport',
  'weak-hash': 'crypto-tls-transport',
  'padding-oracle': 'crypto-tls-transport',
  'insecure-random': 'crypto-tls-transport',
  prng: 'crypto-tls-transport',
  'weak-secret': 'crypto-tls-transport',

  // Misconfiguration & Exposure
  'misconfig-exposure': 'misconfig-exposure',
  misconfig: 'misconfig-exposure',
  misconfiguration: 'misconfig-exposure',
  'security-misconfiguration': 'misconfig-exposure',
  secrets: 'misconfig-exposure',
  'stack-trace': 'misconfig-exposure',
  'debug-exposure': 'misconfig-exposure',
  'directory-listing': 'misconfig-exposure',
  'graphql-introspection': 'misconfig-exposure',
  'verbose-error': 'misconfig-exposure',
  'source-disclosure': 'misconfig-exposure',
  'backup-file': 'misconfig-exposure',
  'env-exposure': 'misconfig-exposure',
  'swagger-exposure': 'misconfig-exposure',

  // Upload & Storage
  'upload-storage': 'upload-storage',
  upload: 'upload-storage',
  'zip-slip': 'upload-storage',
  'polyglot-upload': 'upload-storage',
  storage: 'upload-storage',
  'bucket-exposure': 'upload-storage',
  's3-exposure': 'upload-storage',
  'blob-exposure': 'upload-storage',
  'arbitrary-file-write': 'upload-storage',

  // Business Logic & Race
  'business-logic-race': 'business-logic-race',
  'replay-attack': 'business-logic-race',
  'rate-limit-bypass': 'business-logic-race',

  // DNS Takeover & Infrastructure
  'dns-takeover-infra': 'dns-takeover-infra',
  dns: 'dns-takeover-infra',
  'dangling-cname': 'dns-takeover-infra',
  'host-header': 'dns-takeover-infra',
  'host-header-injection': 'dns-takeover-infra',
  infra: 'dns-takeover-infra',
  infrastructure: 'dns-takeover-infra',
  'container-escape': 'dns-takeover-infra',
  'cloud-metadata': 'dns-takeover-infra',
  imds: 'dns-takeover-infra',
  kubernetes: 'dns-takeover-infra',
  k8s: 'dns-takeover-infra',

  // Server baseline evidence-review rule labels (`store-session-check-rules.ts` `category`), normalized.
  'transport-security': 'crypto-tls-transport',
  'browser-hardening': 'misconfig-exposure',
  'information-exposure': 'misconfig-exposure',
  'ui-redress-protection': 'cors-client-side',
  'cross-origin-access-control': 'cors-client-side',
  'error-handling': 'misconfig-exposure',
  'session-management': 'auth-identity',
  authorization: 'broken-access-control',

  // LLM & AI Security
  'llm-ai-security': 'llm-ai-security',
  llm: 'llm-ai-security',
  'ai-security': 'llm-ai-security',
  'model-extraction': 'llm-ai-security',
  'tool-abuse': 'llm-ai-security',
  'rag-poisoning': 'llm-ai-security',
}

const PREFIX_FALLBACKS: ReadonlyArray<readonly [RegExp, OwaspCategory]> = [
  [
    /^(?:sqli|sql|nosql|cmdi|command|ssti|xxe|ldap|xpath|crlf|deser|proto|smuggl|cache)/,
    'injection-input',
  ],
  [
    /^(?:bola|bfla|idor|authz|access|priv|cross-tenant|mass-assign|graphql|path-travers|dir-travers|lfi)/,
    'broken-access-control',
  ],
  [/^(?:jwt|auth|session|oauth|oidc|saml|mfa|sso|password|webhook|token)/, 'auth-identity'],
  [/^(?:xss|csrf|xsrf|cors|clickjack|dom-|postmessage)/, 'cors-client-side'],
  [/^(?:ssrf|redirect|open-redirect|oob)/, 'ssrf-redirects'],
  [
    /^(?:race|double-spend|price-|workflow|business-logic|toctou|coupon|quota)/,
    'business-logic-race',
  ],
  [/^(?:upload|file-upload|zip-slip|storage|bucket|s3)/, 'upload-storage'],
  [/^(?:crypto|tls|ssl|hsts|cipher|cookie)/, 'crypto-tls-transport'],
  [
    /^(?:info|secret|misconfig|debug|swagger|env-|backup|pii|data-expos|sensitive-data)/,
    'misconfig-exposure',
  ],
  [/^(?:dns|subdomain|host-header|imds|k8s|kube|infra)/, 'dns-takeover-infra'],
  [/^(?:llm|prompt-|rag-|ai-)/, 'llm-ai-security'],
]

/**
 * Project any floor or agentic finding category / vulnClass / intent string
 * onto its canonical OWASP coverage cell without mutating `Finding.category`.
 */
export function categoryToOwaspCoverageCategory(
  category: string | null | undefined,
): OwaspCategory | null {
  if (!category || typeof category !== 'string') return null
  const trimmed = category.trim().toLowerCase()
  if (!trimmed) return null
  if (OWASP_SET.has(trimmed)) return trimmed as OwaspCategory
  const normalized = trimmed
    .replace(/[\s_/]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '')
  if (!normalized) return null
  if (OWASP_SET.has(normalized)) return normalized as OwaspCategory
  const canonical = CANONICAL_CLASS_TO_OWASP[normalized]
  if (canonical) return canonical
  const exact = CLASS_TO_OWASP[normalized]
  if (exact) return exact
  for (const [pattern, mapped] of PREFIX_FALLBACKS) {
    if (pattern.test(normalized)) return mapped
  }
  return null
}
