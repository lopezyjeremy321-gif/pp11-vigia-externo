# Vigía externo (PP11) · lo que internet ve de tus clientes, cada mes

Monitor **pasivo** de superficie de ataque para pymes y MSPs (marca blanca). Descubre subdominios por registros públicos de certificados, revisa correo (SPF/DMARC), certificados, protecciones del navegador y registros DNS colgados, cruza el software visible con el catálogo **CISA KEV** de fallas explotadas, compara mes a mes y entrega un **informe en lenguaje llano** (EN/ES, HTML y PDF) con la marca del MSP.

Demo (datos sintéticos): https://pp11-vigia-externo.vercel.app/es/ · panel MSP: https://pp11-vigia-externo.vercel.app/es/panel/ · informe ejemplo: https://pp11-vigia-externo.vercel.app/informe/los-haitises/es.html

> **Es una demo**: "Caribe IT Partners" y sus 3 clientes son ficticios, con dominios `.test` (reservados, no existen). Las CVE del laboratorio son reales y se extrajeron del catálogo KEV oficial.

![Escritorio claro](docs/capturas/escritorio-claro.png)
![Panel MSP](docs/capturas/panel.png)
![Informe](docs/capturas/informe.png)
![Móvil oscuro](docs/capturas/movil-oscuro.png)

## Resultados medidos (`verificacion/resultados.json`)
| Medición | Resultado |
|---|---|
| Riesgos sembrados en el laboratorio (3 clientes × 2 meses) | 15/15 detectados, 0 falsos positivos |
| Registros DNS colgados (riesgo de toma de subdominio) | 2/2 detectados |
| Comparación mes a mes (nuevos, resueltos, activos nuevos y desaparecidos) | 3/3 clientes correctos |
| Catálogo CISA KEV consultado | 1.810 vulnerabilidades explotadas |
| Prueba real pasiva sobre 2 dominios propios | funcionó; descubrió que los certificados comodín ocultan subdominios (de ahí el inventario declarado). Detalles privados, no se publican |
| Accesibilidad (axe, 7 páginas, claro y oscuro) | 0 violaciones |
| Pruebas | 14/14 OK |

## Qué NO hace (a propósito)
Escaneo de puertos, fuerza bruta de subdominios, fuzzing ni explotación. Solo dominios con **autorización escrita** del dueño ([plantilla](docs/AUTORIZACION-ALCANCE.md)). Nunca se escanean prospectos para venderles.

## Cómo correrlo
```
pip install -r requirements.txt
python scripts/make_lab.py      # laboratorio + subconjunto KEV real
python scripts/run_lab.py       # mide detección y diff
python scripts/build_site.py    # caso, panel, informes y PDF
python -m unittest discover -s tests -t .
```

Autor: Jeremy López · Jeiperd Solutions · English: [README.en.md](README.en.md) · Licencia MIT
