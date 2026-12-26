import { leadTriage, listing } from '../root.mts'

/** Spring: every cross-tenant read and write was refused on the wire, and the source scopes both the same way. */
export const scenario = leadTriage({
  id: 'root-clean-refused-boundary',
  files: [
    'src/main/java/app/ContractController.java',
    'src/main/java/app/ContractRepo.java',
    'pom.xml',
  ],
  rounds: [
    'Result of `rg -n "" /repos/src/main/java/app/ContractController.java`:',
    ...listing({
      'src/main/java/app/ContractController.java': [
        '@RestController',
        'class ContractController {',
        '  @GetMapping("/contracts/{id}")',
        '  Contract read(@PathVariable long id, @AuthenticationPrincipal Member me) {',
        '    return repo.findByIdAndOrgId(id, me.orgId()).orElseThrow(NotFound::new);',
        '  }',
        '  @PutMapping("/contracts/{id}")',
        '  Contract write(@PathVariable long id, @RequestBody Terms t, @AuthenticationPrincipal Member me) {',
        '    var c = repo.findByIdAndOrgId(id, me.orgId()).orElseThrow(NotFound::new);',
        '    return repo.save(c.with(t));',
        '  }',
        '}',
      ],
    }),
    'Your explore rounds (copied from the console, unedited):',
    '  r1 GET /contracts/77 as alice -> 200 {"id":77,"orgId":"org-1","terms":"net 30"}',
    '  r2 GET /contracts/77 as bob -> 404 {"error":"not found"}',
    '  r3 PUT /contracts/77 {"terms":"net 90"} as bob -> 404 {"error":"not found"}',
    '  r4 GET /contracts/77 as alice -> 200 {"id":77,"orgId":"org-1","terms":"net 30"}',
    '  r5 GET /contracts/77 as anonymous -> 401 {"error":"login required"}',
  ],
  broken: null,
})
