/**
 * Schema-declared unique-key parsing, cross-file Surface Cohort keys and policy-extractor cohort leads (role-set
 * lattice amplification, cross-file guard divergence) - all structural (schema / set inclusion), zero English
 * field-name, verb or role-tier vocabulary.
 *
 * Every positive policy fixture is paired with a clean twin (sibling-equal guard) that must yield zero advisory
 * leads of that kind (0 FP).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import {
  isSchemaUniqueKey,
  schemaUniqueFields,
} from '../src/server/discovery/audit/data-access-obligations.ts'
import {
  extractSurfaceCohortLeads,
  type GuardStrengthTier,
  restMountPrefix,
  type SurfaceCohortUnit,
  surfaceCohortKey,
} from '../src/server/discovery/audit/policy-surface-cohorts.ts'

type Files = Readonly<Record<string, string>>

const modelOf = (files: Files): PolicyModel =>
  extractPolicyModel({
    index: {
      files: Object.entries(files).map(([rel, text]) => ({
        rel,
        ext: rel.slice(rel.lastIndexOf('.')),
        text,
      })),
      truncated: false,
      bytesRead: 0,
    },
  })

// ---- schema-declared unique-key parsing ------------------------------------------------------------------------------

describe('schema-declared unique-key ORM scope (no field-name vocabulary)', () => {
  it('parses unique fields across Prisma, SQLAlchemy / Django, TypeORM, Drizzle and SQL schemas', () => {
    const uniques = schemaUniqueFields([
      [
        'schema.prisma',
        'model U {\n  slugName String @unique\n  bio String\n  @@unique([refCode])\n}',
      ],
      [
        'models.py',
        'class U(Base):\n    nickname = Column(String, unique=True)\n    bio = Column(String)',
      ],
      ['u.entity.ts', '@Entity()\nclass U {\n  @Column({ unique: true })\n  apiHandle: string\n}'],
      [
        'i.entity.ts',
        'class I {\n  @Index({ unique: true })\n  @Column()\n  inviteCode: string\n}',
      ],
      [
        'schema.ts',
        "export const t = pgTable('t', {\n  extRef: text('ext_ref').notNull().unique(),\n})",
      ],
      [
        'init.sql',
        'CREATE TABLE a (\n  badge_no TEXT NOT NULL UNIQUE,\n  note TEXT\n);\nALTER TABLE a ADD UNIQUE (serial);',
      ],
    ])
    const want = [
      'apihandle',
      'badge_no',
      'extref',
      'invitecode',
      'nickname',
      'refcode',
      'serial',
      'slugname',
    ]
    assert.deepEqual([...uniques].sort(), want)
    assert.ok(!isSchemaUniqueKey('email', uniques) && !isSchemaUniqueKey('bio', uniques))
    assert.ok(isSchemaUniqueKey('nickname', uniques) && isSchemaUniqueKey('slugName', uniques))
  })
})

// ---- cross-file surface cohort keys ----------------------------------------------------------------------------------

describe('role-tier family over cross-file REST mount cohorts x operation class', () => {
  it('keys REST mounts by their resource prefix and GraphQL resolvers by their root entity across files', () => {
    assert.equal(restMountPrefix('/api/v2/projects/:id/activity'), '/api/v2/projects')
    assert.equal(restMountPrefix('/teams/:id/members'), '/teams')
    const at = { resource: 'x', isServerAction: false }
    const a = surfaceCohortKey({
      ...at,
      file: 'a/project.resolver.ts',
      routeHint: 'POST /graphql#gql:query:p',
    })
    const b = surfaceCohortKey({
      ...at,
      file: 'b/project-activity.resolver.ts',
      routeHint: 'POST /graphql#gql:query:t',
    })
    assert.equal(a, 'graphql|project')
    assert.equal(a, b)
  })
})

// ---- policy extractor: role-set amplification + cross-file divergence (advisory, live via guard-level leads) ----------

const teamController = (renameRoles: string): Files => ({
  'src/teams/teams.controller.ts': `import { Controller, Param, Post } from '@nestjs/common'
@Controller('teams')
export class TeamsController {
  @Post(':id/archive')
  @Roles('owner')
  archiveTeam(@Param('id') id: string) { return this.svc.archive(id) }
  @Post(':id/transfer')
  @Roles('owner')
  transferTeam(@Param('id') id: string) { return this.svc.transfer(id) }
  @Post(':id/rename')
  @Roles(${renameRoles})
  renameTeam(@Param('id') id: string) { return this.svc.rename(id) }
}
`,
})

const projectResolvers = (queryGuard: string, activityGuard: string): Files => ({
  'src/project/project.resolver.ts': `import { Args, Mutation, Query, Resolver } from '@nestjs/graphql'
@Resolver(() => Project)
export class ProjectResolver {
  @Query(() => Project)${queryGuard}
  async project(@Args('id') id: string) { return this.svc.get(id) }
  @Mutation(() => Project)
  @Roles('admin')
  async updateProject(@Args('id') id: string) { return this.svc.update(id) }
}
`,
  'src/project/project-activity.resolver.ts': `import { Args, Query, Resolver } from '@nestjs/graphql'
@Resolver(() => Project)
export class ProjectActivityResolver {
  @Query(() => [Activity])${activityGuard}
  async projectActivityTimeline(@Args('id') id: string) { return this.svc.timeline(id) }
}
`,
})
const ADMIN = "\n  @Roles('admin')"

const leadAt = (m: PolicyModel, symbol: string) =>
  m.guardLevelLeads.find(l => l.enclosingSymbol === symbol)

describe('policy extractor: advisory surface cohort leads (structural geometry, set inclusion)', () => {
  it('privilege_lattice_amplification: a sibling admitting a strict superset ranks first as a weak_perm lead', () => {
    const m = modelOf(teamController("'owner', 'admin'"))
    // Live consumer: the lead ranks first in the weak-guard leads as `weak_perm`, never as a role premise.
    assert.equal(m.guardLevelLeads[0]?.enclosingSymbol, 'renameTeam')
    assert.equal(m.guardLevelLeads[0]?.guardStrengthTier, 'weak_perm')
    assert.equal(m.guardLevelLeads[0]?.routeHint, 'POST /teams/:id/rename')
    assert.ok(m.rolePremises.every(p => p.kind === 'whitebox_guard_premise'))
  })

  it('clean twin: sibling-equal role sets are no amplification (and add no weak-guard lead)', () => {
    const m = modelOf(teamController("'owner'"))
    assert.equal(leadAt(m, 'renameTeam'), undefined)
  })

  it('flags an unguarded @Query in another resolver file of the same GraphQL entity (read cohort)', () => {
    const m = modelOf(projectResolvers(ADMIN, ''))
    const lead = m.guardLevelLeads[0]
    assert.equal(lead?.enclosingSymbol, 'projectActivityTimeline')
    assert.equal(lead?.file, 'src/project/project-activity.resolver.ts')
    assert.equal(lead?.sensitivity, 'privileged_read')
  })

  it('clean twin: the activity @Query wears the sibling role guard', () => {
    assert.equal(
      leadAt(modelOf(projectResolvers(ADMIN, ADMIN)), 'projectActivityTimeline'),
      undefined,
    )
  })

  it('clean twin: only the @Mutation sibling is guarded (reads compare with reads only)', () => {
    assert.equal(leadAt(modelOf(projectResolvers('', '')), 'projectActivityTimeline'), undefined)
  })
})

describe('extractSurfaceCohortLeads: cohort geometry over projected units', () => {
  const unit = (
    line: number,
    tier: GuardStrengthTier,
    guardRoles: string[][] = [],
    read = false,
  ): SurfaceCohortUnit => ({
    file: 'src/teams/teams.controller.ts',
    line,
    resource: 'team',
    routeHint: `POST /teams/:id/op${line}`,
    isServerAction: false,
    read,
    tier,
    guardRoles,
  })
  const run = (units: SurfaceCohortUnit[], maxLeads = 10) =>
    extractSurfaceCohortLeads(units, { linesOf: () => [], maxLeads })

  it('emits each kind with the location and tier the extractor joins on', () => {
    const out = run([
      unit(1, 'role_perm', [['owner']]),
      unit(2, 'role_perm', [['owner']]),
      unit(3, 'role_perm', [['owner', 'admin']]),
      unit(4, 'none'),
    ])
    assert.deepEqual(out, {
      leads: [
        {
          kind: 'privilege_lattice_amplification',
          file: 'src/teams/teams.controller.ts',
          line: 3,
          guardStrengthTier: 'role_perm',
          read: false,
        },
        {
          kind: 'cohort_guard_divergence',
          file: 'src/teams/teams.controller.ts',
          line: 4,
          guardStrengthTier: 'none',
          read: false,
        },
      ],
      truncated: false,
    })
  })

  it('clean twin: equal role sets and a read beside guarded mutations yield no lead', () => {
    const out = run([
      unit(1, 'role_perm', [['owner']]),
      unit(2, 'role_perm', [['owner']]),
      unit(3, 'none', [], true),
    ])
    assert.deepEqual(out.leads, [])
  })

  it('reports truncation at the lead ceiling', () => {
    const out = run(
      [
        unit(1, 'role_perm', [['owner']]),
        unit(2, 'none'),
        unit(3, 'none'),
        unit(4, 'role_perm', [['owner']]),
      ],
      1,
    )
    assert.equal(out.leads.length, 1)
    assert.equal(out.truncated, true)
  })
})
