# AGENTS.md · PP11 Vigía externo

## Comandos
Python: `D:\ClaudeBrain\Videos\Hacer Dinero Digital\proyectos\jeiperd-core\.venv\Scripts\python.exe`

| Qué | Comando |
|---|---|
| Laboratorio + KEV real | `python scripts/make_lab.py` |
| Medir laboratorio | `python scripts/run_lab.py` → `verificacion/resultados.json` |
| Prueba real (solo dominios propios) | `python scripts/run_own.py` → `data/own/` (privado, fuera de git) |
| Sitio + PDF | `python scripts/build_site.py` |
| Pruebas | `python -m unittest discover -s tests -t .` |
| Desplegar | `git push` a `main` (Vercel `pp11-vigia-externo`, Root Directory `site`) |

Puertos: 4330–4339.

## Reglas
- **Solo pasivo y solo con autorización escrita** (`docs/AUTORIZACION-ALCANCE.md`). `LiveSources` exige `authorized=True`.
- Nada de escaneo de puertos, fuerza bruta de subdominios, fuzzing ni explotación. Nunca escanear prospectos.
- Los resultados de dominios reales NO se publican (data/own/ está en .gitignore); a lo público solo van conteos.
- Los rangos de versión de `vigia/kev.py` salen de los avisos del fabricante; cada CVE del mapa debe existir en KEV (lo vigila un test).
- Tokens en 3 capas en `web/vigia.css`; el color del MSP vive en `brand.css` generado. Sin scripts ni estilos en línea.
