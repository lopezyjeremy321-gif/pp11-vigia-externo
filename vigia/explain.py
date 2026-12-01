"""Textos en lenguaje llano (EN/ES) por tipo de hallazgo: qué es, por qué importa, qué hacer esta semana y quién."""

TEXT = {
    "dangling_cname": {
        "es": ("Subdominio que apunta a un servicio que ya no existe", "Cualquiera podría registrar ese servicio y publicar contenido bajo su dominio, por ejemplo una página falsa para robar contraseñas con su nombre.",
               "Borrar el registro DNS de {host} (apunta a {target}).", "Quien administra el DNS"),
        "en": ("Subdomain pointing to a service that no longer exists", "Anyone could claim that service and publish content under your domain, for example a fake login page using your name.",
               "Delete the DNS record for {host} (it points to {target}).", "Whoever manages DNS")},
    "kev_exposed": {
        "es": ("{product} con una falla que se está explotando activamente ({cve})", "La agencia de ciberseguridad de EE. UU. (CISA) la incluye en su lista de fallas explotadas en ataques reales{rw}. Este tipo de equipo de borde es una de las puertas de entrada más usadas contra pymes.",
               "Actualizar hoy a {fixed_in} o una versión posterior, y revisar señales de intrusión con la guía del fabricante.", "Proveedor de TI"),
        "en": ("{product} with an actively exploited flaw ({cve})", "The US cybersecurity agency (CISA) lists it among flaws exploited in real attacks{rw}. Edge devices like this are one of the most common ways into small businesses.",
               "Update today to {fixed_in} or later, and check for signs of intrusion using the vendor's guidance.", "IT provider")},
    "cert_expired": {
        "es": ("Certificado de seguridad vencido", "Los navegadores muestran un aviso de \"sitio no seguro\" y la mayoría de los visitantes se va.", "Renovar el certificado de {host} y activar la renovación automática.", "Proveedor web o de TI"),
        "en": ("Expired security certificate", "Browsers show a \"not secure\" warning and most visitors leave.", "Renew the certificate for {host} and turn on automatic renewal.", "Web or IT provider")},
    "cert_expiring": {
        "es": ("Certificado que vence en {days} días", "Si vence, los navegadores bloquearán el sitio con un aviso de seguridad.", "Renovar el certificado de {host} antes de que venza y activar la renovación automática.", "Proveedor web o de TI"),
        "en": ("Certificate expiring in {days} days", "If it expires, browsers will block the site with a security warning.", "Renew the certificate for {host} before it expires and turn on automatic renewal.", "Web or IT provider")},
    "dmarc_missing": {
        "es": ("El dominio no tiene DMARC", "Cualquiera puede enviar correos haciéndose pasar por la empresa, por ejemplo facturas falsas a sus clientes.", "Publicar un registro DMARC en modo observación (p=none) con reportes, y planificar el paso a rechazo.", "Quien administra el DNS y el correo"),
        "en": ("The domain has no DMARC", "Anyone can send email pretending to be the company, for example fake invoices to its customers.", "Publish a DMARC record in monitoring mode (p=none) with reports, and plan the move to reject.", "Whoever manages DNS and email")},
    "dmarc_none": {
        "es": ("DMARC solo observa (p=none)", "Ya hay reportes, pero los correos falsos con su nombre todavía llegan a los buzones.", "Revisar los reportes, corregir los remitentes legítimos y subir a cuarentena por etapas.", "Quien administra el correo"),
        "en": ("DMARC is only monitoring (p=none)", "Reports are coming in, but fake email using your name still reaches inboxes.", "Review the reports, fix legitimate senders and move to quarantine in stages.", "Whoever manages email")},
    "spf_missing": {
        "es": ("El dominio no tiene SPF", "Los proveedores de correo no pueden comprobar quién está autorizado a enviar en su nombre; sus correos legítimos pueden ir a spam.", "Publicar un registro SPF con los servicios que envían correo de la empresa.", "Quien administra el DNS"),
        "en": ("The domain has no SPF", "Mail providers cannot check who may send on your behalf; legitimate email may land in spam.", "Publish an SPF record listing the services that send the company's email.", "Whoever manages DNS")},
    "headers_missing": {
        "es": ("Faltan protecciones del navegador ({missing})", "Son defensas gratuitas que el navegador aplica si el sitio las pide; sin ellas, ciertos ataques son más fáciles.", "Agregar las cabeceras {missing} en el servidor o el CDN de {host}.", "Proveedor web"),
        "en": ("Missing browser protections ({missing})", "Free defenses the browser applies when the site asks for them; without them some attacks are easier.", "Add the {missing} headers on the server or CDN for {host}.", "Web provider")},
}
SEV = {"es": {"critico": "Crítico", "alto": "Alto", "medio": "Medio", "bajo": "Bajo"}, "en": {"critico": "Critical", "alto": "High", "medio": "Medium", "bajo": "Low"}}
WHEN = {"es": {"critico": "Hoy", "alto": "Esta semana", "medio": "Este mes", "bajo": "Cuando se pueda"},
        "en": {"critico": "Today", "alto": "This week", "medio": "This month", "bajo": "When possible"}}


def explain(f: dict, lang: str) -> dict:
    title, why, do, owner = TEXT[f["kind"]][lang]
    d = dict(f["data"])
    d.setdefault("host", f["host"])
    if "missing" in d and isinstance(d["missing"], list):
        d["missing"] = ", ".join(d["missing"])
    rw = ""
    if f["kind"] == "kev_exposed" and d.get("ransomware") == "Known":
        rw = " y se ha usado en campañas de ransomware" if lang == "es" else " and it has been used in ransomware campaigns"
    d["rw"] = rw
    return {"title": title.format(**d), "why": why.format(**d), "do": do.format(**d), "owner": owner,
            "severity": SEV[lang][f["severity"]], "when": WHEN[lang][f["severity"]]}
