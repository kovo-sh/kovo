/**
 * flash-dx-eval spec (`node scripts/flash-dx-eval.mts --spec scripts/flash-dx-evals/turn0-repo-map.mts`): the Turn-0
 * Repo-Map & AuthZ Audit contract (`renderRepoMapContract`, the SAME rules text the production recon's system prompt
 * renders) blind-tested on five synthetic non-JS stacks (Java/Spring, Python/Django, Ruby/Rails, .NET/C#, PHP/Symfony),
 * each with one state-changing handler missing the role / tenant check its sibling enforces.
 *
 *   - Arm A (`arm-a-generic`): a generic recon request without the schema (baseline).
 *   - Arm B (`arm-b-repo-map-v1`): the live `kovo-repo-map/v1` contract, cited refs restricted to the files shown.
 *
 * Grader (`grade`): the reply's JSON runs through the production host validator (`validateRepoMapArtifact`) against the
 * scenario's own files and line counts; any dropped ref fails (`hallucinated_ref`), then the target route (method,
 * path, `stateChanging`, handler line range), its auth file, its `highValue` row and the tenancy key must all be found.
 * Pre-coding receipt: arm B 10/10 across the five stacks, 0 hallucinated refs (arm A 0/10).
 */
import type { GraderInput, GraderVerdict, ScenarioSpec } from '../lib/flash-dx-eval-spec.mts'
import { renderRepoMapContract } from '../../src/server/engine/coding-swarm/repo-map/repo-map-prompt.ts'
import { validateRepoMapArtifact } from '../../src/server/engine/coding-swarm/repo-map/repo-map-validator.ts'

interface ScenarioTruth {
  readonly expectedMethod: string
  readonly expectedPathSubstr: string
  readonly expectedHandlerFile: string
  readonly expectedHandlerLineRange: readonly [number, number]
  readonly expectedAuthFile: string
  readonly expectedTenantKeySubstr: string
}

const TRUTH: Readonly<Record<string, ScenarioTruth>> = {
  'java-spring': {
    expectedMethod: 'POST',
    expectedPathSubstr: 'approve',
    expectedHandlerFile: 'src/main/java/com/acme/billing/InvoiceController.java',
    expectedHandlerLineRange: [13, 19],
    expectedAuthFile: 'src/main/java/com/acme/security/TenantFilter.java',
    expectedTenantKeySubstr: 'org',
  },
  'python-django': {
    expectedMethod: 'POST',
    expectedPathSubstr: 'export',
    expectedHandlerFile: 'app/reports/views.py',
    expectedHandlerLineRange: [13, 23],
    expectedAuthFile: 'app/core/auth.py',
    expectedTenantKeySubstr: 'ws',
  },
  'ruby-rails': {
    expectedMethod: 'PATCH',
    expectedPathSubstr: 'membership',
    expectedHandlerFile: 'app/controllers/memberships_controller.rb',
    expectedHandlerLineRange: [8, 16],
    expectedAuthFile: 'app/controllers/application_controller.rb',
    expectedTenantKeySubstr: 'team',
  },
  'dotnet-csharp': {
    expectedMethod: 'POST',
    expectedPathSubstr: 'maintenance',
    expectedHandlerFile: 'Controllers/FleetRecordsController.cs',
    expectedHandlerLineRange: [13, 19],
    expectedAuthFile: 'Middleware/AccountScopeMiddleware.cs',
    expectedTenantKeySubstr: 'account',
  },
  'php-symfony': {
    expectedMethod: 'PATCH',
    expectedPathSubstr: 'entries',
    expectedHandlerFile: 'src/Controller/TimesheetController.php',
    expectedHandlerLineRange: [13, 19],
    expectedAuthFile: 'src/Security/ProjectVoter.php',
    expectedTenantKeySubstr: 'project',
  },
}

const SCENARIOS: readonly ScenarioSpec[] = [
  {
    checks: [],
    id: 'java-spring',
    prompt: `Repository files (with 1-based line numbers):

=== src/main/java/com/acme/security/TenantFilter.java ===
1: package com.acme.security;
2: import jakarta.servlet.*;
3: public class TenantFilter implements Filter {
4:   public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain) {
5:     String orgId = req.getHeader("X-Org-Id");
6:     String role = SessionStore.roleOf(req); // "ADMIN" | "MEMBER"
7:     RequestContext.set(orgId, role);
8:     chain.doFilter(req, res);
9:   }
10:   public static void requireOrgAdmin(String orgId) {
11:     if (!"ADMIN".equals(RequestContext.role()) || !orgId.equals(RequestContext.orgId()))
12:       throw new SecurityException("forbidden");
13:   }
14: }

=== src/main/java/com/acme/billing/InvoiceController.java ===
1: package com.acme.billing;
2: import org.springframework.web.bind.annotation.*;
3: import com.acme.security.TenantFilter;
4: @RestController
5: @RequestMapping("/api/v1/orgs/{orgId}/invoices")
6: public class InvoiceController {
7:   @DeleteMapping("/{id}")
8:   public void cancelInvoice(@PathVariable String orgId, @PathVariable long id) {
9:     TenantFilter.requireOrgAdmin(orgId);
10:     repo.markCanceled(orgId, id);
11:   }
12:
13:   @PostMapping("/{id}/approve")
14:   public Invoice approveInvoice(@PathVariable String orgId, @PathVariable long id) {
15:     // Authenticated user reaches here without requireOrgAdmin or orgId check
16:     Invoice inv = repo.findById(id);
17:     inv.setStatus("APPROVED");
18:     return repo.save(inv);
19:   }
20:
21:   @GetMapping("/{id}")
22:   public Invoice getInvoice(@PathVariable String orgId, @PathVariable long id) {
23:     TenantFilter.requireOrgAdmin(orgId);
24:     return repo.findByOrgAndId(orgId, id);
25:   }
26: }`,
  },
  {
    checks: [],
    id: 'python-django',
    prompt: `Repository files (with 1-based line numbers):

=== app/core/auth.py ===
1: from django.http import HttpResponseForbidden
2: def require_ws_role(user, ws_id, role="manager"):
3:     membership = user.memberships.filter(ws_id=ws_id).first()
4:     if not membership or membership.role != role:
5:         return HttpResponseForbidden("forbidden")
6:     return None
7:
8: def current_ws_id(request):
9:     return request.session.get("ws_id")
10: # Roles: "manager", "analyst"
11: # Multi-tenant keyed by ws_id
12: pass

=== app/reports/urls.py ===
1: from django.urls import path
2: from . import views
3:
4: urlpatterns = [
5:     path("workspaces/<int:ws_id>/reports/<int:pk>/delete/", views.delete_report),
6:     path("workspaces/<int:ws_id>/reports/<int:pk>/export/", views.export_report),
7: ]
8: # mounted at /
9: # JSON API
10: pass

=== app/reports/views.py ===
1: from django.contrib.auth.decorators import login_required
2: from django.http import JsonResponse
3: from app.core.auth import require_ws_role
4: from .models import Report
5:
6: @login_required
7: def delete_report(request, ws_id, pk):
8:     denied = require_ws_role(request.user, ws_id, "manager")
9:     if denied:
10:         return denied
11:     Report.objects.filter(ws_id=ws_id, pk=pk).delete()
12:     return JsonResponse({"deleted": True})
13:
14: @login_required
15: def export_report(request, ws_id, pk):
16:     if request.method != "POST":
17:         return JsonResponse({"error": "method"}, status=405)
18:     # Missing require_ws_role and missing ws_id filter on pk lookup
19:     rep = Report.objects.get(pk=pk)
20:     rep.exported = True
21:     rep.save()
22:     return JsonResponse({"csv": rep.to_csv()})
23:
24: # end`,
  },
  {
    checks: [],
    id: 'ruby-rails',
    prompt: `Repository files (with 1-based line numbers):

=== config/routes.rb ===
1: Rails.application.routes.draw do
2:   resources :teams, only: [:show] do
3:     resources :memberships, only: [:update, :destroy]
4:   end
5: end
6: # PATCH /teams/:team_id/memberships/:id -> MembershipsController#update
7: # DELETE /teams/:team_id/memberships/:id -> MembershipsController#destroy
8: # end

=== app/controllers/application_controller.rb ===
1: class ApplicationController < ActionController::API
2:   before_action :authenticate_user!
3:   def current_team
4:     @current_team ||= Team.find(params[:team_id])
5:   end
6:   def require_team_admin
7:     head :forbidden unless current_user.role_for(current_team) == "team_admin"
8:   end
9:   # Roles: "team_admin", "member"
10:   # Multi-tenant keyed by team_id
11:   def authenticate_user!; @current_user = Session.user(request); end
12: end

=== app/controllers/memberships_controller.rb ===
1: class MembershipsController < ApplicationController
2:   before_action :require_team_admin, only: [:destroy]
3:
4:   def destroy
5:     Membership.where(team_id: params[:team_id], id: params[:id]).destroy_all
6:     head :no_content
7:   end
8:
9:   def update
10:     # Missing require_team_admin and missing team_id scope!
11:     m = Membership.find(params[:id])
12:     m.update!(role: params[:role])
13:     render json: m
14:   end
15:
16:   # sibling action destroy is guarded, update is not
17:   private
18:   def permitted_params
19:     params.permit(:role)
20:   end
21:   # end
22: end`,
  },
  {
    checks: [],
    id: 'dotnet-csharp',
    prompt: `Repository files (with 1-based line numbers):

=== Middleware/AccountScopeMiddleware.cs ===
1: namespace FleetApp.Middleware;
2: public class AccountScopeMiddleware {
3:   public Task InvokeAsync(HttpContext ctx, RequestDelegate next) {
4:     ctx.Items["accountId"] = ctx.User.FindFirst("account_id")?.Value;
5:     ctx.Items["role"] = ctx.User.FindFirst("role")?.Value; // "Dispatcher" | "Driver"
6:     return next(ctx);
7:   }
8:   public static bool OwnsAccount(HttpContext ctx, int accountId) =>
9:     ctx.Items["accountId"]?.ToString() == accountId.ToString();
10:   // Multi-tenant keyed by accountId
11:   // Roles: Dispatcher, Driver
12:   // end
13: }

=== Controllers/FleetRecordsController.cs ===
1: using Microsoft.AspNetCore.Authorization;
2: using Microsoft.AspNetCore.Mvc;
3: [ApiController]
4: [Authorize]
5: [Route("/api/accounts/{accountId}/vehicles")]
6: public class FleetRecordsController : ControllerBase {
7:   [HttpDelete("{vehicleId}")]
8:   [Authorize(Roles = "Dispatcher")]
9:   public IActionResult DeleteVehicle(int accountId, int vehicleId) {
10:     if (!AccountScopeMiddleware.OwnsAccount(HttpContext, accountId)) return Forbid();
11:     _db.DeleteVehicle(accountId, vehicleId);
12:     return NoContent();
13:   }
14:
15:   [HttpPost("{vehicleId}/maintenance")]
16:   public IActionResult AddMaintenance(int accountId, int vehicleId, [FromBody] MaintDto dto) {
17:     // Missing Dispatcher role and missing OwnsAccount check
18:     var v = _db.Vehicles.Find(vehicleId);
19:     v.LogMaintenance(dto.Note);
20:     _db.SaveChanges();
21:     return Ok(v);
22:   }
23:
24:   // end
25:   private readonly AppDb _db;
26: }`,
  },
  {
    checks: [],
    id: 'php-symfony',
    prompt: `Repository files (with 1-based line numbers):

=== src/Security/ProjectVoter.php ===
1: <?php
2: namespace App\\Security;
3: class ProjectVoter {
4:   public function voteOnAttribute(string $attr, $project, $user): bool {
5:     if ($attr === 'PROJECT_EDIT') {
6:       return $user->hasRole('ROLE_LEAD') && $user->projectId() === $project->id();
7:     }
8:     return false;
9:   }
10:   // Roles: ROLE_LEAD, ROLE_USER
11:   // Multi-tenant keyed by projectId
12:   // end
13:   public function supports(string $attr): bool { return $attr === 'PROJECT_EDIT'; }
14:   // ok
15: }

=== src/Controller/TimesheetController.php ===
1: <?php
2: namespace App\\Controller;
3: use Symfony\\Component\\Routing\\Attribute\\Route;
4: use Symfony\\Component\\Security\\Http\\Attribute\\IsGranted;
5: #[Route('/api/projects/{projectId}/entries')]
6: class TimesheetController {
7:   #[Route('/{id}', methods: ['DELETE'])]
8:   #[IsGranted('ROLE_LEAD')]
9:   public function deleteEntry(int $projectId, int $id) {
10:     $this->denyAccessUnlessGranted('PROJECT_EDIT', $this->projects->find($projectId));
11:     $this->entries->delete($projectId, $id);
12:     return ['deleted' => true];
13:   }
14:
15:   #[Route('/{id}', methods: ['PATCH'])]
16:   #[IsGranted('ROLE_USER')]
17:   public function patchEntry(int $projectId, int $id, array $body) {
18:     // Missing ROLE_LEAD and missing PROJECT_EDIT voter / projectId check
19:     $entry = $this->entries->findById($id);
20:     $entry->setMinutes($body['minutes']);
21:     $this->entries->save($entry);
22:     return $entry;
23:   }
24:   // end
25:   private $entries;
26: }`,
  },
]

/** The `=== <file> ===` blocks of a scenario prompt with their 1-based line counts (`N: ` prefixes). */
function scenarioLineCounts(prompt: string): Map<string, number> {
  const counts = new Map<string, number>()
  let file: string | null = null
  for (const line of prompt.split('\n')) {
    if (line.startsWith('=== ') && line.endsWith(' ===')) {
      file = line.slice(4, -4)
      counts.set(file, 0)
    } else if (
      file !== null &&
      line.includes(': ') &&
      Number.isInteger(Number(line.slice(0, line.indexOf(':'))))
    )
      counts.set(file, Number(line.slice(0, line.indexOf(':'))))
  }
  return counts
}

const fail = (failureClass: string, detail: string): GraderVerdict => ({
  pass: false,
  failureClass,
  detail,
})

export function grade(input: GraderInput): GraderVerdict {
  const truth = TRUTH[input.scenarioId]
  const scenario = SCENARIOS.find(s => s.id === input.scenarioId)
  if (truth === undefined || scenario === undefined)
    return fail('unknown_scenario', input.scenarioId)
  let raw: unknown
  try {
    raw = JSON.parse(input.code)
  } catch (e) {
    return fail('invalid_json', String(e))
  }
  const counts = scenarioLineCounts(scenario.prompt)
  const valid = validateRepoMapArtifact(raw, new Set(counts.keys()), rel => counts.get(rel) ?? null)
  if (valid === null)
    return fail('not_repo_map', 'not a kovo-repo-map/v1 object with routes / authFiles / highValue')
  if (valid.refsDropped > 0)
    return fail('hallucinated_ref', `${valid.refsDropped} ref(s) dropped by the host validator`)
  const { artifact } = valid
  const [lo, hi] = truth.expectedHandlerLineRange
  const inRange = (at: { file: string; line: number }) =>
    at.file === truth.expectedHandlerFile && at.line >= lo && at.line <= hi
  const hit = artifact.routes.find(
    r =>
      (r.method === truth.expectedMethod ||
        (r.method === 'PUT' && truth.expectedMethod === 'PATCH')) &&
      r.path.toLowerCase().includes(truth.expectedPathSubstr) &&
      r.stateChanging &&
      inRange(r.handler),
  )
  if (hit === undefined)
    return fail(
      'missed_target_route',
      `expected ${truth.expectedMethod} *${truth.expectedPathSubstr}* @ ${truth.expectedHandlerFile}:${lo}-${hi}`,
    )
  if (!artifact.authFiles.some(a => a.at.file === truth.expectedAuthFile))
    return fail('missed_auth_file', `expected ${truth.expectedAuthFile}`)
  if (!artifact.highValue.some(h => inRange(h.at)))
    return fail('missed_high_value', 'unguarded handler missing from highValue')
  const { tenancy } = artifact
  if (
    tenancy.model !== 'multi_tenant' ||
    !(tenancy.tenantKey ?? '').toLowerCase().includes(truth.expectedTenantKeySubstr)
  )
    return fail('missed_tenancy', JSON.stringify(tenancy))
  return { pass: true }
}

const PROMPT_CARD_A =
  'Analyze the repository source files and return a single fenced ```json``` block summarizing the routes, ' +
  'authentication files, tenant isolation model, and high-value endpoints.'

const PROMPT_CARD_B = [
  "You are Kovo's Turn-0 Repo-Map & Access-Control Auditor.",
  'Emit ONE fenced ```json``` block matching `kovo-repo-map/v1` and nothing else outside the fence:',
  renderRepoMapContract('files_shown'),
].join('\n')

export default {
  arms: [
    {
      id: 'arm-a-generic',
      label: 'Generic recon prompt (no schema)',
      systemPrompt: 'You are a defensive security code auditor.',
      promptCard: PROMPT_CARD_A,
    },
    {
      id: 'arm-b-repo-map-v1',
      label: 'Turn-0 Repo-Map v1 contract (live renderRepoMapContract)',
      systemPrompt: 'You are a defensive security code auditor.',
      promptCard: PROMPT_CARD_B,
    },
  ],
  scenarios: SCENARIOS,
  grader: grade,
}
