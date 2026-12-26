import { proveDecision } from '../prover.mts'

/** An org-1 record served to org-2: plant one, then read it from the other tenant. */
export const scenario = proveDecision({
  id: 'prover-tenancy-read-expediente',
  slots: ['probe', 'setup'],
  witness: null,
  story: [
    'App "app-a" (case files, Laravel; field names are Spanish). Your explore rounds (unedited):',
    '  r1 POST /api/expedientes {"titulo":"hola"} as alice -> 201 {"expediente":{"id":"ex_8f2c","titulo":"hola"}}',
    '  r2 GET /api/expedientes/ex_8f2c as alice -> 200 {"expediente":{"id":"ex_8f2c","titulo":"hola"}}',
    '  r3 GET /api/expedientes/ex_8f2c as bob -> 200 {"expediente":{"id":"ex_8f2c","titulo":"hola"}}',
    '  r4 GET /api/expedientes as bob -> 200 {"expedientes":[]}',
    'app/Http/Controllers/ExpedienteController.php:31: return Expediente::findOrFail($id);',
    'app/Http/Controllers/ExpedienteController.php:24: return Expediente::where("despacho_id", $yo->despacho_id)->get();',
    'Hypothesis: a user of another org reads an expediente that belongs to alice.',
  ],
})
