# Decisiones · PP11

1. **Laboratorio sintético en lugar de servidores vulnerables reales.** Montar equipos expuestos a propósito es un riesgo; los activos se simulan con fuentes de prueba (`FixtureSources`) que tienen la misma interfaz que las reales.
2. **CVE reales verificadas.** El subconjunto KEV del laboratorio se extrae del catálogo oficial de CISA; los rangos de versión vienen de los avisos de Fortinet, Citrix y ConnectWise.
3. **Inventario declarado en vez de fuerza bruta.** La prueba real mostró que los certificados comodín (Cloudflare) ocultan subdominios en CT. Adivinar nombres sería fuerza bruta; el MSP declara los hosts que conoce.
4. **"Activo" = resuelve en DNS ese mes.** CT nunca olvida nombres; para el diff cuenta lo que existe hoy.
5. **Sin montos en dólares inventados.** El informe explica el impacto en lenguaje llano; las cifras citadas tienen fuente (DBIR 2025, CISA).
6. **Marca blanca por archivo `brand.css`** generado desde la configuración del MSP, con color de texto elegido por contraste.
7. **Diseño "radar"**: Barlow Condensed para titulares de informe técnico, Public Sans (tipografía pensada para servicios públicos) para leer, Fira Code para hosts y versiones.
