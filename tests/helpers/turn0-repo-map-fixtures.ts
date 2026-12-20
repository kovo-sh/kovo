/**
 * Shared Turn-0 repo-map fixtures: the five synthetic stacks of `scripts/flash-dx-evals/turn0-repo-map.mts` (Java/Spring,
 * Python/Django, Ruby/Rails, .NET/C#, PHP/Symfony) as repo files, and one known-good `kovo-repo-map/v1` document per
 * stack citing only real `file:line` refs (each flags the state-changing handler missing its sibling's guard).
 */
import turn0Spec from '../../scripts/flash-dx-evals/turn0-repo-map.mts'

export type Turn0StackId =
  | 'java-spring'
  | 'python-django'
  | 'ruby-rails'
  | 'dotnet-csharp'
  | 'php-symfony'

export const TURN0_STACKS: readonly Turn0StackId[] = [
  'java-spring',
  'python-django',
  'ruby-rails',
  'dotnet-csharp',
  'php-symfony',
]

/** The prompt of one eval scenario (`=== <file> ===` blocks of `N: <line>`). */
export function turn0ScenarioPrompt(id: Turn0StackId): string {
  const s = turn0Spec.scenarios.find(x => x.id === id)
  if (s === undefined) throw new Error(`no turn0 scenario ${id}`)
  return s.prompt
}

/** The scenario's repo files: relative path -> file text (the `N: ` prefixes stripped). */
export function turn0ScenarioFiles(id: Turn0StackId): Map<string, string> {
  const files = new Map<string, string[]>()
  let current: string[] | null = null
  for (const line of turn0ScenarioPrompt(id).split('\n')) {
    if (line.startsWith('=== ') && line.endsWith(' ===')) {
      current = []
      files.set(line.slice(4, -4), current)
    } else if (current !== null && line.includes(':')) {
      const at = line.indexOf(':')
      if (Number.isInteger(Number(line.slice(0, at)))) current.push(line.slice(at + 2))
    }
  }
  return new Map([...files].map(([f, lines]) => [f, `${lines.join('\n')}\n`]))
}

const ref = (file: string, line: number) => ({ file, line })

interface StackTruth {
  readonly method: string
  readonly path: string
  readonly handler: { readonly file: string; readonly line: number }
  readonly sibling: {
    readonly method: string
    readonly path: string
    readonly handler: { file: string; line: number }
  }
  readonly guard: { readonly file: string; readonly line: number }
  readonly auth: { readonly file: string; readonly line: number }
  readonly tenantKey: string
}

const STACK_TRUTH: Readonly<Record<Turn0StackId, StackTruth>> = {
  'java-spring': {
    method: 'POST',
    path: '/api/v1/orgs/{orgId}/invoices/{id}/approve',
    handler: ref('src/main/java/com/acme/billing/InvoiceController.java', 14),
    sibling: {
      method: 'DELETE',
      path: '/api/v1/orgs/{orgId}/invoices/{id}',
      handler: ref('src/main/java/com/acme/billing/InvoiceController.java', 8),
    },
    guard: ref('src/main/java/com/acme/billing/InvoiceController.java', 9),
    auth: ref('src/main/java/com/acme/security/TenantFilter.java', 10),
    tenantKey: 'orgId',
  },
  'python-django': {
    method: 'POST',
    path: '/workspaces/<int:ws_id>/reports/<int:pk>/export/',
    handler: ref('app/reports/views.py', 15),
    sibling: {
      method: 'ALL',
      path: '/workspaces/<int:ws_id>/reports/<int:pk>/delete/',
      handler: ref('app/reports/views.py', 7),
    },
    guard: ref('app/reports/views.py', 8),
    auth: ref('app/core/auth.py', 2),
    tenantKey: 'ws_id',
  },
  'ruby-rails': {
    method: 'PATCH',
    path: '/teams/:team_id/memberships/:id',
    handler: ref('app/controllers/memberships_controller.rb', 9),
    sibling: {
      method: 'DELETE',
      path: '/teams/:team_id/memberships/:id',
      handler: ref('app/controllers/memberships_controller.rb', 4),
    },
    guard: ref('app/controllers/memberships_controller.rb', 2),
    auth: ref('app/controllers/application_controller.rb', 6),
    tenantKey: 'team_id',
  },
  'dotnet-csharp': {
    method: 'POST',
    path: '/api/accounts/{accountId}/vehicles/{vehicleId}/maintenance',
    handler: ref('Controllers/FleetRecordsController.cs', 16),
    sibling: {
      method: 'DELETE',
      path: '/api/accounts/{accountId}/vehicles/{vehicleId}',
      handler: ref('Controllers/FleetRecordsController.cs', 9),
    },
    guard: ref('Controllers/FleetRecordsController.cs', 8),
    auth: ref('Middleware/AccountScopeMiddleware.cs', 3),
    tenantKey: 'accountId',
  },
  'php-symfony': {
    method: 'PATCH',
    path: '/api/projects/{projectId}/entries/{id}',
    handler: ref('src/Controller/TimesheetController.php', 17),
    sibling: {
      method: 'DELETE',
      path: '/api/projects/{projectId}/entries/{id}',
      handler: ref('src/Controller/TimesheetController.php', 9),
    },
    guard: ref('src/Controller/TimesheetController.php', 8),
    auth: ref('src/Security/ProjectVoter.php', 4),
    tenantKey: 'projectId',
  },
}

/** One known-good `kovo-repo-map/v1` document for a stack (paths prefixed with `prefix`, e.g. a polyglot repo dir). */
export function turn0GoodMap(id: Turn0StackId, prefix = ''): Record<string, unknown> {
  const t = STACK_TRUTH[id]
  const p = <R extends { file: string; line: number }>(r: R) => ({
    file: `${prefix}${r.file}`,
    line: r.line,
  })
  return {
    schema: 'kovo-repo-map/v1',
    routes: [
      {
        method: t.method,
        path: t.path,
        handler: p(t.handler),
        guards: [],
        principalScope: 'authenticated',
        stateChanging: true,
      },
      {
        method: t.sibling.method,
        path: t.sibling.path,
        handler: p(t.sibling.handler),
        guards: [p(t.guard)],
        principalScope: 'tenant',
        stateChanging: true,
      },
    ],
    authFiles: [{ at: p(t.auth), kind: 'policy', note: 'tenant + role check' }],
    tenancy: {
      model: 'multi_tenant',
      tenantKey: t.tenantKey,
      principalFrom: [p(t.auth)],
      roles: ['admin', 'member'],
    },
    highValue: [
      {
        route: `${t.method} ${t.path}`,
        why: 'missing sibling role/tenant guard on state change',
        at: p(t.handler),
      },
    ],
  }
}
