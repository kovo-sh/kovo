/**
 * Handler / policy class and file-path grammar plus privileged handler-name grammar of the policy model extractor
 * (`policy-model-extractor.ts`). Language / framework grammar only, no target-app identifiers.
 */
import { resKey } from './policy-surface-cohorts.ts'

const CLASS_RE =
  /^\s*(?:export\s+)?(?:default\s+)?(?:(?:public|private|protected|final|abstract|static|sealed|open|data)\s+)*class\s+([A-Za-z_]\w*)(.*)$/
const HANDLER_CLASS_RE =
  /(?:Controller|Handlers?|Resource|ViewSet|APIView|Views?|Resolver|Router|Api|API|Endpoints?)$/
const HANDLER_DIR_RE =
  /(?:^|\/)(?:controllers?|handlers?|routers?|routes?|views?|resolvers?|api|endpoints?|actions?|procedures?|trpc)(?:\/|[._-]|$)|(?:^|\/)[\w-]+-(?:router|resolver|controller)(?:\/|$)/i
const HANDLER_FILE_RE = /(?:controller|handler|router|resolver|views|endpoint)s?\.\w+$/i
export const isHandlerPath = (rel: string): boolean =>
  HANDLER_DIR_RE.test(rel) || HANDLER_FILE_RE.test(rel)
const POLICY_CLASS_RE = /(?:Policy|Ability|Permission)$|^Is[A-Z]/
const RES_SUFFIX_RE =
  /(?:Controller|Handlers?|Resource|ViewSet|APIView|Views?|Resolver|Router|Api|API|Endpoints?|Service|Procedures?|Policy)$/
export const PRIV_VERB_RE =
  /delete|destroy|remove|purge|revoke|ban|suspend|promote|demote|transfer|invite|grant|archive|impersonat/i
export const PRIV_OBJECT_RE =
  /role|billing|subscription|setting|permission|member|owner|admin|danger|plan/i
/**
 * Self-service flows (accept an invite, leave a team, edit own profile) are never privileged sibling candidates. Matched
 * on whole name words (`ownershipTransfer` is not `own`), and credential words never mark self-service: a privileged
 * credential reset (`adminResetUserPassword`) carries its own privileged evidence.
 */
const SELF_SERVICE_WORD_RE =
  /^(?:accept|decline|leave|join|self|profile|login|logout|register|signup|verify|confirm|me|own)$/
export const isSelfService = (name: string): boolean =>
  nameWords(name).some(w => SELF_SERVICE_WORD_RE.test(w))
/**
 * Clearly privileged tenant-level actions (grammar only, no app identifiers): tenant teardown (`deleteOrg`,
 * `destroy_workspace`, `OrganizationsController#destroy`), role / permission change, ownership transfer, and
 * billing / plan / API-key / webhook / SSO mutation. These may become a lead with a single owner/admin-guarded
 * sibling mutation (medium confidence). Any other object in the name (`removeTeamMember`) disqualifies the teardown rule.
 */
const TENANT_OBJ_RE = /^(?:orgs?|organi[sz]ations?|workspaces?|teams?|tenants?|compan(?:y|ies))$/
const TEARDOWN_VERB_RE = /^(?:delete|destroy|remove|purge|wipe|close|terminate|deactivate|disable)$/
const FILLER_WORDS: ReadonlySet<string> = new Set([
  'my',
  'current',
  'this',
  'the',
  'by',
  'id',
  'action',
  'handler',
  'route',
  'procedure',
  'entire',
  'whole',
])
const ROLE_CHANGE_VERB_RE = /^(?:change|update|set|assign|grant|revoke|edit|modify|promote|demote)$/
const ROLE_OBJ_RE = /^(?:roles?|permissions?|privileges?|admins?|owners?)$/
const SENSITIVE_CONFIG_OBJ_RE =
  /^(?:billing|plans?|subscriptions?|apikeys?|webhooks?|sso|saml|oidc|scim)$/
const CONFIG_MUTATION_VERB_RE =
  /^(?:create|add|update|set|change|edit|modify|delete|remove|destroy|rotate|revoke|regenerate|reset|cancel|upgrade|downgrade|enable|disable|configure)$/
const nameWords = (name: string): string[] =>
  name
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/\bapi[\s_-]*keys?\b/gi, 'apikey')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean)
export function tenantPrivilegedAction(name: string, resource: string): boolean {
  const words = nameWords(name),
    verbs = words.filter(w => TEARDOWN_VERB_RE.test(w))
  const objects = words.filter(w => !TEARDOWN_VERB_RE.test(w) && !FILLER_WORDS.has(w))
  if (
    verbs.length &&
    (objects.length ? objects.every(w => TENANT_OBJ_RE.test(w)) : TENANT_OBJ_RE.test(resource))
  )
    return true
  if (
    words.includes('transfer') &&
    words.some(w => /^owner(?:ship)?s?$/.test(w) || TENANT_OBJ_RE.test(w))
  )
    return true
  if (
    words.some(w => /^(?:promote|demote)$/.test(w)) ||
    (words.some(w => ROLE_CHANGE_VERB_RE.test(w)) && words.some(w => ROLE_OBJ_RE.test(w)))
  )
    return true
  return (
    words.some(w => CONFIG_MUTATION_VERB_RE.test(w)) &&
    words.some(w => SENSITIVE_CONFIG_OBJ_RE.test(w))
  )
}
const WRITE_VERB_RE =
  /\b(?:update|create|save|upsert|insert|set|assign|promote|demote|change|patch|put)\w*[!?]?\s*\(|\.(?:update|save|create)\w*[!?]?\b/i
export const normRes = (cls: string): string =>
  resKey(cls.replace(RES_SUFFIX_RE, '')) || resKey(cls)
/** Class / write grammar handed to the unit parser (`policy-unit-parse.ts`) through `UNIT_HOST`. */
export const UNIT_GRAMMAR = { CLASS_RE, POLICY_CLASS_RE, HANDLER_CLASS_RE, WRITE_VERB_RE }
