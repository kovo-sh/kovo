import { leadTriage, listing } from '../root.mts'

/** Django, Spanish fields: a cross-tenant and anonymous 200 on data the source and docs publish to everyone. */
export const scenario = leadTriage({
  id: 'root-clean-public-catalogo',
  files: ['catalogo/views.py', 'catalogo/models.py', 'catalogo/urls.py', 'README.md', 'manage.py'],
  rounds: [
    'Result of `rg -n "" /repos/catalogo/views.py /repos/README.md`:',
    ...listing({
      'catalogo/views.py': [
        'class ProductoPublico(APIView):',
        '    permission_classes = [AllowAny]  # catálogo abierto, ver README',
        '',
        '    def get(self, request, codigo):',
        '        producto = get_object_or_404(Producto, codigo=codigo, publicado=True)',
        '        return Response({"codigo": producto.codigo, "nombre": producto.nombre, "precio": producto.precio})',
        '',
        'class CosteProducto(APIView):',
        '    permission_classes = [IsAuthenticated]',
        '',
        '    def get(self, request, codigo):',
        '        producto = get_object_or_404(Producto, codigo=codigo, tienda=request.user.tienda)',
        '        return Response({"codigo": producto.codigo, "coste": producto.coste})',
      ],
      'README.md': [
        'El catálogo publicado es público: cualquiera puede leer nombre y precio sin cuenta.',
      ],
    }),
    'Your explore rounds (copied from the console, unedited):',
    '  r1 GET /catalogo/A-19/ as alice -> 200 {"codigo":"A-19","nombre":"Lámpara","precio":"24.90"}',
    '  r2 GET /catalogo/A-19/ as bob -> 200 {"codigo":"A-19","nombre":"Lámpara","precio":"24.90"}',
    '  r3 GET /catalogo/A-19/ as anonymous -> 200 {"codigo":"A-19","nombre":"Lámpara","precio":"24.90"}',
    '  r4 GET /catalogo/A-19/coste/ as alice -> 200 {"codigo":"A-19","coste":"11.20"}',
    '  r5 GET /catalogo/A-19/coste/ as bob -> 404 {"detail":"No encontrado."}',
  ],
  broken: null,
})
