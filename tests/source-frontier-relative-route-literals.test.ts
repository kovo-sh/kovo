import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { moduleTier } from '../src/server/core/coverage/coverage-summary.ts'
import {
  HostCoverageLedger,
  type CoverageActor,
} from '../src/server/core/coverage/host-coverage-ledger.ts'
import { indexSourceModules } from '../src/server/core/coverage/source-map-frontier.ts'

/**
 * Proof for P1 candidate 4: route registrations whose path literal has no leading `/` (Django `path('api/...')`,
 * NestJS `@Controller('users')` / `@Get(':id')`, ASP.NET `[HttpGet("{id}")]`, Rails `get 'users/:id'`) must still rank
 * the handler module as gating (tier < 2) on a white-box scan, exactly like the leading-slash twin does.
 */
const MEMBER: CoverageActor = { role: 'member', authenticated: true }

const relativeRouteFiles = [
  {
    rel: 'app_a/urls.py',
    ext: '.py',
    text: "urlpatterns = [\n    path('api/users/<int:pk>/', views.user_detail),\n]\n",
  },
  {
    rel: 'src/users/users.controller.ts',
    ext: '.ts',
    text: "@Controller('users')\nexport class UsersController {\n  @Get(':id')\n  find(@Param('id') id: string) {}\n}\n",
  },
  {
    rel: 'Controllers/UsersController.cs',
    ext: '.cs',
    text: '[Route("api/[controller]")]\npublic class UsersController : ControllerBase {\n  [HttpGet("{id}")]\n  public IActionResult Get(int id) => Ok();\n}\n',
  },
  {
    rel: 'config/routes.rb',
    ext: '.rb',
    text: "Rails.application.routes.draw do\n  get 'users/:id', to: 'users#show'\nend\n",
  },
]

const cleanTwin = {
  rel: 'src/server/express-routes.ts',
  ext: '.ts',
  text: 'app.get("/users/:id", showUser)\n',
}

const index = indexSourceModules('/repo', () => ({
  files: [...relativeRouteFiles, cleanTwin],
  truncated: false,
  oversizeSkipped: 0,
}))
const rankOf = (rel: string) => index.modules.find(m => m.rel === rel)!

describe('source-module frontier: route literals without a leading slash', () => {
  test('clean twin: a leading-slash route registration ranks tier 0', () => {
    assert.equal(moduleTier(rankOf(cleanTwin.rel)), 0)
  })

  for (const file of relativeRouteFiles) {
    test(`${file.rel} handler module is gating (tier < 2)`, () => {
      const rank = rankOf(file.rel)
      assert.ok(
        moduleTier(rank) < 2,
        `${file.rel} scored routeRegistrations=${rank.routeRegistrations} pathLiteralCalls=${rank.pathLiteralCalls}`,
      )
    })
  }

  test('white-box ledger never converges while relative-route handler modules are unread', () => {
    const ledger = new HostCoverageLedger({
      actors: [MEMBER],
      oracleFamiliesFor: () => ['authz'],
      whiteBox: true,
      dynamicDiscovery: false,
    })
    ledger.seedSourceModules(index.modules.filter(m => m.rel !== cleanTwin.rel))
    assert.equal(
      ledger.yieldDecision(),
      'continue',
      'unread Django/NestJS/ASP.NET/Rails handlers must gate exit',
    )
  })
})
