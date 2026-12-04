"""Sitio público (solo datos sintéticos del laboratorio):
/ y /es/ (caso), /panel/ y /es/panel/ (panel del MSP), /informe/<cliente>/{en,es}.html + PDF (marca blanca).
Uso: python scripts/run_lab.py && python scripts/build_site.py"""
import json
import shutil
import sys
from collections import Counter
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from vigia.explain import SEV, explain  # noqa: E402

SITE = ROOT / "site"
BASE = "https://pp11-vigia-externo.vercel.app"
CAL = "https://cal.com/viralclip-studio/15min"
P = json.loads((ROOT / "data" / "portfolio.json").read_text(encoding="utf-8"))
R = json.loads((ROOT / "verificacion" / "resultados.json").read_text(encoding="utf-8"))
MSP = P["msp"]
ORDER = ["critico", "alto", "medio", "bajo"]
L = {
    "en": {"skip": "Skip to content", "theme": "Dark / light", "case": "Case study", "panel": "MSP panel", "other": "Español"},
    "es": {"skip": "Saltar al contenido", "theme": "Oscuro / claro", "case": "Caso", "panel": "Panel MSP", "other": "English"},
}


def head(lang, title, desc, rel, path, alt):
    return (f'<!doctype html>\n<html lang="{lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
            f'<title>{escape(title)}</title><meta name="description" content="{escape(desc)}">'
            f'<link rel="canonical" href="{BASE}{path}"><link rel="alternate" hreflang="{"es" if lang == "en" else "en"}" href="{BASE}{alt}">'
            f'<link rel="icon" href="/favicon.svg" type="image/svg+xml"><link rel="preload" href="{rel}fonts/BarlowCondensed-700.woff2" as="font" type="font/woff2" crossorigin>'
            f'<link rel="stylesheet" href="{rel}vigia.css"><link rel="stylesheet" href="{rel}brand.css"><script src="{rel}theme.js" defer></script></head><body>')


def topbar(lang, rel, here, other_href):
    t = L[lang]
    home, panel = ("/es/", "/es/panel/") if lang == "es" else ("/", "/panel/")
    cur = lambda k: ' aria-current="page"' if k == here else ""
    return (f'<a class="skip" href="#main">{t["skip"]}</a><div class="wrap"><header class="top"><a class="brand" href="{home}"><span class="dot" aria-hidden="true"></span>Vigía externo</a>'
            f'<nav aria-label="{"Main" if lang == "en" else "Principal"}"><a class="chip" href="{home}"{cur("case")}>{t["case"]}</a><a class="chip" href="{panel}"{cur("panel")}>{t["panel"]}</a>'
            f'<a class="chip" href="{other_href}" lang="{"es" if lang == "en" else "en"}">{t["other"]}</a><button class="theme-btn" id="theme" type="button">{t["theme"]}</button></nav></header></div>')


def counts(snap):
    c = Counter(f["severity"] for f in snap["findings"])
    return [c.get(s, 0) for s in ORDER]


def sev_cells(snap, lang):
    return "".join(f'<td class="num">{n}</td>' for n in counts(snap))


def report(c, lang):
    es = lang == "es"
    snap, d = c["latest"], c["diff"]
    items = sorted(snap["findings"], key=lambda f: (ORDER.index(f["severity"]), f["host"]))
    todo = "".join(f'<li><div><strong>{escape(explain(f, lang)["do"])}</strong><br><span class="mono">{escape(explain(f, lang)["owner"])} · {escape(explain(f, lang)["when"])}</span></div></li>'
                   for f in items[:3])
    cards = ""
    for f in items:
        e = explain(f, lang)
        cards += (f'<article class="finding {f["severity"]}"><h3>{escape(e["title"])}</h3><p class="meta"><span class="sev sev-{f["severity"]}">{e["severity"]}</span>'
                  f'<span class="mono">{escape(f["host"])}</span><span>{escape(e["when"])}</span></p><dl>'
                  f'<dt>{"Por qué importa" if es else "Why it matters"}</dt><dd>{escape(e["why"])}</dd>'
                  f'<dt>{"Qué hacer" if es else "What to do"}</dt><dd>{escape(e["do"])}</dd>'
                  f'<dt>{"Responsable" if es else "Owner"}</dt><dd>{escape(e["owner"])}</dd></dl></article>')
    if not items:
        cards = f'<p class="sev sev-ok">{"Sin hallazgos este mes." if es else "No findings this month."}</p>'
    fixed = "".join(f"<li>{escape(explain(f, lang)['title'])} — <span class='mono'>{escape(f['host'])}</span></li>" for f in d["findings_fixed"]) or f"<li>{'Nada' if es else 'None'}</li>"
    new = "".join(f"<li>{escape(explain(f, lang)['title'])} — <span class='mono'>{escape(f['host'])}</span></li>" for f in d["findings_new"]) or f"<li>{'Nada' if es else 'None'}</li>"
    assets = "".join(f'<tr><td class="mono">{escape(a["host"])}</td><td>{"sí" if es and a["resolves"] else "yes" if a["resolves"] else "no"}</td>'
                     f'<td class="num">{a.get("cert_days", "—")}</td><td class="mono">{escape(a.get("product", "—"))}</td></tr>' for a in snap["assets"])
    chg = ([f"+{len(d['assets_new'])} activos nuevos" if es else f"+{len(d['assets_new'])} new assets", f"−{len(d['assets_gone'])} desaparecidos" if es else f"−{len(d['assets_gone'])} gone"])
    title = f'{"Informe mensual" if es else "Monthly report"} · {c["name"]}'
    other = "en.html" if es else "es.html"
    pdf = "informe-es.pdf" if es else "report-en.pdf"
    body = (f'<a class="skip" href="#main">{L[lang]["skip"]}</a><header class="wrap"><div class="report-head"><div class="msp"><span class="msp-badge" aria-hidden="true">{escape(MSP["short"])}</span><div><b>{escape(MSP["name"])}</b><br>'
            f'<span class="mono">{escape(MSP["contact"])}</span></div></div><nav aria-label="Report" class="actions"><a class="chip" href="{other}" lang="{"en" if es else "es"}">{"English" if es else "Español"}</a>'
            f'<a class="chip" href="{pdf}">PDF</a><a class="chip" href="{"/es/panel/" if es else "/panel/"}">{"Panel" if es else "Panel"}</a></nav></div></header>'
            f'<main id="main" class="wrap"><h1>{"Informe de seguridad externa" if es else "External security report"}: {escape(c["name"])}</h1><p class="mono">{"Monitoreo externo pasivo" if es else "Passive external monitoring"} · {snap["date"]}</p>'
            f'<p class="lede">{"Lo que cualquiera en internet puede ver de la empresa este mes, en lenguaje llano, y qué hacer." if es else "What anyone on the internet can see about the company this month, in plain language, and what to do."} <span class="mono">{escape(c["domain"])}</span></p>'
            f'<div class="metrics" role="group" aria-label="{"Resumen" if es else "Summary"}">' + "".join(f'<div><div class="n">{n}</div><div class="l">{SEV[lang][s]}</div></div>' for s, n in zip(ORDER, counts(snap))) + '</div>'
            f'<section aria-labelledby="todo"><h2 id="todo">{"Esta semana" if es else "This week"}</h2><ol class="todo">{todo or ("<li><div>Nada urgente.</div></li>" if es else "<li><div>Nothing urgent.</div></li>")}</ol></section>'
            f'<section aria-labelledby="chg"><h2 id="chg">{"Cambios desde el mes pasado" if es else "Changes since last month"}</h2><p>{" · ".join(chg)}</p>'
            f'<div class="cards"><div class="card"><h3>{"Resuelto" if es else "Fixed"}</h3><ul>{fixed}</ul></div><div class="card"><h3>{"Nuevo" if es else "New"}</h3><ul>{new}</ul></div></div></section>'
            f'<section aria-labelledby="fnd"><h2 id="fnd">{"Hallazgos" if es else "Findings"}</h2>{cards}</section>'
            f'<section aria-labelledby="ast"><h2 id="ast">{"Activos visibles" if es else "Visible assets"}</h2><div class="table-wrap" tabindex="0" role="region" aria-label="{"Tabla de activos" if es else "Assets table"}"><table><thead><tr><th scope="col">Host</th>'
            f'<th scope="col">{"Resuelve" if es else "Resolves"}</th><th scope="col">{"Días de certificado" if es else "Cert days left"}</th><th scope="col">{"Software visible" if es else "Visible software"}</th></tr></thead><tbody>{assets}</tbody></table></div></section>'
            f'<section aria-labelledby="mt"><h2 id="mt">{"Método y límites" if es else "Method and limits"}</h2><p>{"Monitoreo pasivo y autorizado: registros públicos de certificados, DNS, una visita a cada sitio y el catálogo KEV de CISA. No es una prueba de penetración: no se escanean puertos ni se intenta entrar." if es else "Passive, authorized monitoring: public certificate logs, DNS, one visit per site and the CISA KEV catalog. This is not a penetration test: no port scanning and no attempts to break in."}</p>'
            f'<p class="disclaimer">{"Datos de demostración: empresa y dominio ficticios." if es else "Demo data: fictional company and domain."}</p></section></main>'
            f'<footer class="wrap"><p>{escape(MSP["name"])} · {"tecnología de" if es else "powered by"} Vigía externo (Jeremy López · Jeiperd Solutions)</p></footer></body></html>')
    return head(lang, title, title, "../../", f"/informe/{c['id']}/{lang}.html", f"/informe/{c['id']}/{other}") + body


def panel(lang):
    es = lang == "es"
    rows = ""
    for c in P["clients"]:
        d = c["diff"]
        rows += (f'<tr><th scope="row">{escape(c["name"])}<br><span class="mono">{escape(c["domain"])}</span></th><td class="num">{sum(a["resolves"] for a in c["latest"]["assets"])}</td>'
                 f'{sev_cells(c["latest"], lang)}<td class="num">+{len(d["findings_new"])} / −{len(d["findings_fixed"])}</td>'
                 f'<td><a href="/informe/{c["id"]}/{lang}.html">{"Informe" if es else "Report"}</a> · <a href="/informe/{c["id"]}/{"informe-es" if es else "report-en"}.pdf">PDF</a></td></tr>')
    tot = [sum(x) for x in zip(*(counts(c["latest"]) for c in P["clients"]))]
    fixed = sum(len(c["diff"]["findings_fixed"]) for c in P["clients"])
    body = (topbar(lang, "../" if es else "", "panel", "/panel/" if es else "/es/panel/") +
            f'<main id="main" class="wrap"><div class="hero"><div>'
            f'<h1>{"Panel de seguridad de marca blanca" if es else "White-label security dashboard"}: {escape(MSP["name"])}</h1><p class="lede">{"Todos los clientes del MSP en una vista: riesgos de este mes, cambios desde el anterior e informe listo para enviar con su marca." if es else "Every MSP client in one view: this month’s risks, changes since last month and a ready-to-send report under the MSP’s brand."}</p></div>'
            f'<div class="radar" aria-hidden="true"><span class="blip b1"></span><span class="blip b2"></span><span class="blip b3"></span><span class="blip b4"></span></div></div>'
            f'<div class="metrics" role="group" aria-label="{"Cartera" if es else "Portfolio"}"><div><div class="n">{len(P["clients"])}</div><div class="l">{"clientes" if es else "clients"}</div></div>'
            f'<div><div class="n">{tot[0]}</div><div class="l">{"críticos abiertos" if es else "open critical"}</div></div><div><div class="n">{tot[1] + tot[2]}</div><div class="l">{"altos y medios" if es else "high and medium"}</div></div>'
            f'<div><div class="n">{fixed}</div><div class="l">{"resueltos este mes" if es else "fixed this month"}</div></div></div>'
            f'<section aria-labelledby="cl"><h2 id="cl">{"Clientes" if es else "Clients"}</h2><div class="table-wrap" tabindex="0" role="region" aria-label="{"Tabla de clientes" if es else "Clients table"}"><table><thead><tr><th scope="col">{"Cliente" if es else "Client"}</th><th scope="col">{"Activos" if es else "Assets"}</th>'
            + "".join(f'<th scope="col">{SEV[lang][s]}</th>' for s in ORDER) + f'<th scope="col">{"Nuevos / resueltos" if es else "New / fixed"}</th><th scope="col">{"Informe" if es else "Report"}</th></tr></thead><tbody>{rows}</tbody></table></div></section></main>'
            f'<footer class="wrap"><p>{"Empresas y dominios ficticios (.test)." if es else "Fictional companies and domains (.test)."} Jeremy López · Jeiperd Solutions</p></footer></body></html>')
    p = "/es/panel/" if es else "/panel/"
    return head(lang, f'{"Panel MSP" if es else "MSP panel"} · Vigía externo', "Panel de marca blanca para MSPs." if es else "White-label panel for MSPs.", "../../" if es else "../", p, "/panel/" if es else "/es/panel/") + body


def case(lang):
    es = lang == "es"
    lab, df, live = R["lab"], R["diff"], R.get("live_own_domains", {})
    m = [(f'{lab["detected"]}/{lab["seeded_findings"]}', "riesgos sembrados detectados" if es else "seeded risks detected"),
         (str(lab["false_positives"]), "falsos positivos" if es else "false positives"),
         (f'{df["correct"]}/{df["clients"]}', "comparaciones mes a mes correctas" if es else "month-over-month diffs correct"),
         (f'{R["kev_catalog_entries"]:,}', "fallas explotadas en el catálogo KEV" if es else "exploited flaws in the KEV catalog")]
    metrics = "".join(f'<div><div class="n">{a}</div><div class="l">{escape(b)}</div></div>' for a, b in m)
    steps = ([("Descubre", "Subdominios en registros públicos de certificados más el inventario que el MSP ya conoce. Sin adivinar nombres."),
              ("Revisa", "Correo (SPF, DMARC), certificados, protecciones del navegador y registros DNS colgados."),
              ("Cruza con KEV", "Si un equipo de borde muestra una versión con una falla explotada activamente, sale como crítico."),
              ("Explica y compara", "Informe mensual en lenguaje llano con la marca del MSP: qué cambió, qué hacer y quién.")] if es else
             [("Discovers", "Subdomains from public certificate logs plus the inventory the MSP already knows. No name guessing."),
              ("Checks", "Email (SPF, DMARC), certificates, browser protections and dangling DNS records."),
              ("Matches KEV", "If an edge device shows a version with an actively exploited flaw, it is flagged critical."),
              ("Explains and compares", "A plain-language monthly report under the MSP’s brand: what changed, what to do, who.")])
    cards = "".join(f'<li class="card"><h3>{escape(a)}</h3><p>{escape(b)}</p></li>' for a, b in steps)
    nd = len(live.get("domains", []))
    honest = (f'<p>En el laboratorio (3 clientes ficticios × 2 meses) detectó los {lab["seeded_findings"]} riesgos sembrados, incluidos dos registros colgados, sin falsos positivos. '
              f'También lo corrí en modo real sobre {nd} dominios propios: encontró que los certificados comodín ocultan subdominios en los registros públicos, por eso el monitor acepta un inventario declarado. '
              'Límites: es pasivo (no es una prueba de penetración); las versiones de software solo se ven si un servicio las publica o con una fuente como Shodan/Censys con clave del cliente, que aún no está conectada.</p>' if es else
              f'<p>In the lab (3 fictional clients × 2 months) it detected all {lab["seeded_findings"]} seeded risks, including two dangling records, with no false positives. '
              f'I also ran it live on {nd} of my own domains: wildcard certificates hide subdomains from public logs, so the monitor accepts a declared inventory. '
              'Limits: it is passive (not a penetration test); software versions are only visible when a service exposes them or through a source like Shodan/Censys with the client’s key, not connected yet.</p>')
    path = "/es/" if es else "/"
    body = (topbar(lang, "../" if es else "", "case", "/" if es else "/es/") +
            f'<main id="main" class="wrap"><div class="hero"><div>'
            f'<h1>{"Monitoreo de la superficie de ataque externa para MSPs" if es else "External attack surface monitoring for MSPs"}</h1>'
            f'<p class="lede">{"Lo que internet ve de tus clientes, revisado cada mes de forma pasiva: subdominios olvidados, equipos de borde con fallas explotadas, certificados por vencer y correo suplantable, explicado para el dueño de la pyme y con la marca del MSP." if es else "What the internet sees of your clients, checked passively every month: forgotten subdomains, edge devices with exploited flaws, expiring certificates and spoofable email, explained for the business owner under the MSP’s brand."}</p>'
            f'<div class="actions"><a class="btn" href="{"/es/panel/" if es else "/panel/"}">{"Ver el panel demo" if es else "See the demo panel"}</a><a class="btn ghost" href="/informe/los-haitises/{lang}.html">{"Ver un informe" if es else "See a report"}</a></div></div>'
            f'<div class="radar" aria-hidden="true"><span class="blip b1"></span><span class="blip b2"></span><span class="blip b3"></span><span class="blip b4"></span></div></div>'
            f'<div class="metrics" role="group" aria-label="{"Resultados" if es else "Results"}">{metrics}</div>'
            f'<section aria-labelledby="how"><h2 id="how">{"Cómo funciona" if es else "How it works"}</h2><ul class="cards">{cards}</ul></section>'
            f'<section aria-labelledby="hon"><h2 id="hon">{"Lo medido, sin adornos" if es else "What was measured, plainly"}</h2><div class="honest">{honest}</div></section>'
            f'<section aria-labelledby="why"><h2 id="why">{"Por qué importa" if es else "Why it matters"}</h2><ul>'
            f'<li>{"El informe DBIR 2025 de Verizon encontró ransomware en el 88 % de las brechas de pymes analizadas." if es else "Verizon’s 2025 DBIR found ransomware in 88% of the small-business breaches it analyzed."} <a href="https://www.verizon.com/business/resources/infographics/2025-dbir-smb-snapshot.pdf">{"Fuente" if es else "Source"}</a></li>'
            f'<li>{"CISA mantiene el catálogo KEV de fallas explotadas en ataques reales; varias de las más usadas afectan VPN y accesos remotos expuestos a internet." if es else "CISA maintains the KEV catalog of flaws exploited in real attacks; several of the most used ones hit internet-facing VPNs and remote access."} <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">{"Fuente" if es else "Source"}</a></li></ul></section>'
            f'<section aria-labelledby="cta"><h2 id="cta">{"¿Eres un MSP?" if es else "Are you an MSP?"}</h2><p>{"Lo opero en marca blanca para tus clientes: tú entregas el informe con tu logo, yo mantengo el monitor. Solo con autorización escrita de cada dueño de dominio." if es else "I run it white-label for your clients: you deliver the report with your logo, I maintain the monitor. Only with written authorization from each domain owner."}</p><p><a class="btn ghost" href="{CAL}">{"Agenda 15 minutos" if es else "Book 15 minutes"}</a></p></section></main>'
            f'<footer class="wrap"><p>{"Empresas y dominios de la demo son ficticios." if es else "Demo companies and domains are fictional."} Jeremy López · Jeiperd Solutions</p></footer></body></html>')
    title = "Vigía externo · monitoreo pasivo para MSPs" if es else "Vigía externo · passive attack-surface monitoring for MSPs"
    return head(lang, title, "Monitoreo externo pasivo con informe en lenguaje llano y marca blanca." if es else "Passive external monitoring with plain-language, white-label reports.", "../" if es else "", path, "/" if es else "/es/") + body


def brand_css():
    hx = MSP["color"].lstrip("#")
    lum = lambda c: (c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4)
    r, g, b = (lum(int(hx[i:i + 2], 16) / 255) for i in (0, 2, 4))
    L_ = 0.2126 * r + 0.7152 * g + 0.0722 * b
    fg = "#ffffff" if (1.05 / (L_ + 0.05)) >= 4.5 else "#0d1a14"
    return f"/* Marca del MSP (generada desde lab/msp.json) */\n:root {{ --msp: #{hx}; --msp-fg: {fg}; }}\n"


FAVICON = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="7" fill="#07110d"/><circle cx="16" cy="16" r="10" fill="none" stroke="#4be3a4" stroke-width="2"/><circle cx="16" cy="16" r="4" fill="none" stroke="#4be3a4" stroke-width="2"/><circle cx="22" cy="10" r="2.6" fill="#ff8f86"/></svg>'


def main():
    if SITE.exists():
        for child in SITE.iterdir():
            if child.name != ".vercel":
                shutil.rmtree(child) if child.is_dir() else child.unlink()
    SITE.mkdir(exist_ok=True)
    shutil.copytree(ROOT / "web" / "fonts", SITE / "fonts")
    for f in ("vigia.css", "theme.js"):
        shutil.copy(ROOT / "web" / f, SITE / f)
    (SITE / "brand.css").write_text(brand_css(), encoding="utf-8")
    (SITE / "favicon.svg").write_text(FAVICON, encoding="utf-8")
    pages = {"index.html": case("en"), "es/index.html": case("es"), "panel/index.html": panel("en"), "es/panel/index.html": panel("es")}
    for c in P["clients"]:
        for lang in ("en", "es"):
            pages[f"informe/{c['id']}/{lang}.html"] = report(c, lang)
    for rel, html in pages.items():
        p = SITE / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(html, encoding="utf-8")
    from playwright.sync_api import sync_playwright
    with sync_playwright() as pw:
        b = pw.chromium.launch()
        pg = b.new_page()
        pg.emulate_media(media="print", color_scheme="light")
        for c in P["clients"]:
            for lang, name in (("en", "report-en.pdf"), ("es", "informe-es.pdf")):
                d = SITE / "informe" / c["id"]
                pg.goto((d / f"{lang}.html").as_uri(), wait_until="networkidle")
                pg.pdf(path=str(d / name), format="Letter", print_background=True, margin={"top": "12mm", "bottom": "12mm", "left": "12mm", "right": "12mm"})
        b.close()
    urls = ["/", "/es/", "/panel/", "/es/panel/"]
    (SITE / "sitemap.xml").write_text('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' + "".join(f"  <url><loc>{BASE}{u}</loc></url>\n" for u in urls) + "</urlset>\n", encoding="utf-8")
    (SITE / "robots.txt").write_text(f"User-agent: *\nAllow: /\n\nSitemap: {BASE}/sitemap.xml\n", encoding="utf-8")
    shutil.copy(ROOT / "vercel.json", SITE / "vercel.json")
    print("ok: sitio en", SITE, "-", len(pages), "páginas")


if __name__ == "__main__":
    main()
    import seo  # SEO: og/twitter/JSON-LD que falten (scripts/seo.py)
    print("SEO completado en", seo.completar(ROOT), "páginas")
