#!/usr/bin/env python3
"""Raccolta quotidiana degli avvisi pubblici anti-truffa per Scudo Digitale.

Legge i feed RSS pubblici di Polizia di Stato (Commissariato di PS Online), CERT-AgID, FTC Consumer
Alerts e NCSC UK e aggiorna, nella radice del repository:

  - malicious_domains.txt   domini malevoli citati negli avvisi in forma "disinnescata"
                            (hxxp://, esempio[.]com): sono indicatori espliciti, non link di servizio.
                            Scaricata ogni giorno dalla VPN dell'app (fonte SCUDO_ALERTS).
  - new_scams_digest.md     ultimi avvisi su truffe via SMS, email, telefono e chat, da leggere a mano
                            per decidere se scrivere una nuova regola in scam_rules.json.
  - alerts_state.json       stato interno (domini con data di prima segnalazione, avvisi già visti).
  - scam_rules.json         SOLO il campo "last_check": le regole si cambiano a mano. Il file viene
                            riscritto solo se resta un JSON valido secondo lo schema.

Solo libreria standard. Se una fonte non risponde si va avanti con le altre: i file restano validi.
Uso:  python scripts/collect_alerts.py            (aggiorna i file)
      python scripts/collect_alerts.py --check    (valida soltanto scam_rules.json; esce con 1 se non valido)
"""
from __future__ import annotations

import datetime as dt
import html
import json
import os
import re
import sys
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
USER_AGENT = "ScudoDigitale-AlertCollector/1.0 (+https://github.com/mescalistan/scudodigitale-data)"
MAX_BYTES = 3 * 1024 * 1024
DOMAIN_TTL_DAYS = 180
DIGEST_ITEMS = 60
# Pagine di avvisi nuovi da leggere per esecuzione (indicatori nel testo completo dell'articolo).
MAX_PAGES = 20
PAGE_HOSTS = ("www.commissariatodips.it", "cert-agid.gov.it", "consumer.ftc.gov", "www.ncsc.gov.uk")

# Per ogni fonte, gli indirizzi da provare in ordine (il primo che risponde con un RSS valido).
SOURCES = {
    "Polizia di Stato – Commissariato di PS Online": ["https://www.commissariatodips.it/rss.xml"],
    "CERT-AgID": ["https://cert-agid.gov.it/feed/", "https://cert-agid.gov.it/feed/?paged=2"],
    "FTC Consumer Alerts": [
        "https://consumer.ftc.gov/consumer-alerts/feed",
        "https://consumer.ftc.gov/blog/gd-rss.xml",
        "https://www.consumer.ftc.gov/blog/gd-rss.xml",
    ],
    "NCSC UK": [
        "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml",
        "https://www.ncsc.gov.uk/api/1/services/v1/news-rss-feed.xml",
    ],
}
# CERT-AgID: entrambe le pagine sono utili (non solo la prima che risponde).
READ_ALL_URLS = {"CERT-AgID"}

# Avvisi su truffe testuali (SMS, email, chat, telefonate): parole nel titolo o nel riassunto.
TEXT_SCAM = re.compile(
    r"\b(sms|smishing|phishing|vishing|truff|whatsapp|telegram|email|e-mail|pec|messagg|telefonat|"
    r"text message|scam|fraud|impersonat|fake|falso|falsi|false|finto|finti|rimbors|refund|pacco|parcel|"
    r"dogan|customs|conto sicuro|safe account|tessera sanitaria|vinted|subito|marketplace)",
    re.IGNORECASE,
)

# Indicatori disinnescati: hxxp(s)://dominio, dominio[.]tld, dominio(.)tld, dominio[dot]tld
DEFANGED_URL = re.compile(r"h[xX]{2}ps?(?:\[:\]|:)//([^\s/\"'<>\]\)]+)")
DEFANGED_HOST = re.compile(
    r"\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\[\.\]|\(\.\)|\[dot\]|\.))*"
    r"[a-z0-9-]{1,63}(?:\[\.\]|\(\.\)|\[dot\])[a-z]{2,24})\b",
    re.IGNORECASE,
)
VALID_HOST = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")

# Mai in lista, anche se citati in un avviso (enti, grandi piattaforme, esempi).
NEVER = (
    "gov.it", "gov.uk", "ftc.gov", "europa.eu", "poliziadistato.it", "commissariatodips.it", "cert-agid.gov.it",
    "agid.gov.it", "ncsc.gov.uk", "google.com", "apple.com", "microsoft.com", "amazon.com", "amazon.it",
    "paypal.com", "poste.it", "posteitaliane.it", "inps.it", "agenziaentrate.gov.it", "whatsapp.com",
    "facebook.com", "instagram.com", "telegram.org", "youtube.com", "example.com", "example.org", "esempio.it",
)


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/rss+xml, application/xml, text/xml"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        if resp.status != 200:
            raise OSError(f"HTTP {resp.status}")
        data = resp.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise OSError("risposta troppo grande")
    return data


def strip_tags(text: str) -> str:
    return html.unescape(re.sub(r"<[^>]+>", " ", text or ""))


def parse_rss(data: bytes) -> list[dict]:
    root = ET.fromstring(data)
    items = []
    for item in root.iter():
        if item.tag.split("}")[-1] not in ("item", "entry"):
            continue
        fields = {child.tag.split("}")[-1]: (child.text or "") for child in item}
        link = fields.get("link", "").strip()
        if not link:
            link_el = next((c for c in item if c.tag.split("}")[-1] == "link" and c.get("href")), None)
            link = link_el.get("href") if link_el is not None else ""
        items.append({
            "title": strip_tags(fields.get("title", "")).strip(),
            "link": link.strip(),
            "date": (fields.get("pubDate") or fields.get("published") or fields.get("updated") or "").strip(),
            "text": " ".join(strip_tags(fields.get(k, "")) for k in ("description", "summary", "encoded", "content")),
        })
    return items


def refang(host: str) -> str:
    h = host.lower().strip(".,;:")
    for a in ("[.]", "(.)", "[dot]"):
        h = h.replace(a, ".")
    return h.split(":")[0].removeprefix("www.")


def extract_domains(text: str) -> set[str]:
    found = set()
    for m in DEFANGED_URL.finditer(text):
        found.add(refang(m.group(1)))
    for m in DEFANGED_HOST.finditer(text):
        found.add(refang(m.group(1)))
    return {d for d in found if VALID_HOST.match(d) and not any(d == n or d.endswith("." + n) for n in NEVER)}


# ---------------------------------------------------------------------------------------------
# scam_rules.json: stessa validazione dell'app (ScamRuleSet.parse), più severa sul file intero
# ---------------------------------------------------------------------------------------------

SIGNALS = {"link", "phone", "urgency", "payment", "data_request"}
RULE_ID = re.compile(r"^[a-z0-9_]{3,40}$")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def validate_rules(doc: dict) -> list[str]:
    errors = []
    if doc.get("schema") != 1:
        errors.append("schema deve essere 1")
    if not DATE.match(str(doc.get("updated", ""))):
        errors.append("updated deve essere AAAA-MM-GG")
    rules = doc.get("rules")
    if not isinstance(rules, list) or not rules:
        return errors + ["rules deve essere una lista non vuota"]
    seen = set()
    for i, r in enumerate(rules):
        where = f"regola {i} ({r.get('id', '?') if isinstance(r, dict) else '?'})"
        if not isinstance(r, dict):
            errors.append(f"{where}: non è un oggetto"); continue
        if not RULE_ID.match(str(r.get("id", ""))) or r["id"] in seen:
            errors.append(f"{where}: id mancante, non valido o duplicato")
        seen.add(r.get("id"))
        if not 5 <= len(str(r.get("title", "")).strip()) <= 80:
            errors.append(f"{where}: title tra 5 e 80 caratteri")
        if not 20 <= len(str(r.get("advice", "")).strip()) <= 300:
            errors.append(f"{where}: advice tra 20 e 300 caratteri")
        if r.get("severity") not in ("HIGH", "MEDIUM"):
            errors.append(f"{where}: severity HIGH o MEDIUM")
        groups = r.get("required_any")
        if not isinstance(groups, list) or len(groups) < 2:
            errors.append(f"{where}: required_any con almeno 2 gruppi")
        else:
            for g in groups:
                if not isinstance(g, list) or not g or len(g) > 40 or any(len(str(w).strip()) < 4 for w in g):
                    errors.append(f"{where}: ogni gruppo 1-40 parole di almeno 4 caratteri")
        boost = r.get("optional_boost")
        if not isinstance(boost, list) or not boost or any(b not in SIGNALS for b in boost):
            errors.append(f"{where}: optional_boost tra {sorted(SIGNALS)}")
        elif not 1 <= int(r.get("min_boost", 1)) <= len(set(boost)):
            errors.append(f"{where}: min_boost tra 1 e il numero di segnali")
        excl = r.get("exclude_if", [])
        if not isinstance(excl, list) or any(len(str(w).strip()) < 4 for w in excl):
            errors.append(f"{where}: exclude_if parole di almeno 4 caratteri")
    return errors


def write_atomic(path: str, text: str) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    os.replace(tmp, path)


def load_json(path: str, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def main() -> int:
    rules_path = os.path.join(ROOT, "scam_rules.json")
    rules_doc = load_json(rules_path, None)
    rule_errors = validate_rules(rules_doc) if isinstance(rules_doc, dict) else ["scam_rules.json mancante o non è JSON"]
    if "--check" in sys.argv:
        for e in rule_errors:
            print("ERRORE:", e)
        print("scam_rules.json valido" if not rule_errors else "scam_rules.json NON valido")
        return 1 if rule_errors else 0

    today = dt.date.today().isoformat()
    state = load_json(os.path.join(ROOT, "alerts_state.json"), {})
    domains: dict[str, str] = state.get("domains", {})
    alerts: dict[str, dict] = state.get("alerts", {})
    report = []

    for source, urls in SOURCES.items():
        ok = False
        for url in urls:
            try:
                items = parse_rss(fetch(url))
            except Exception as e:  # una fonte giù non deve fermare le altre
                report.append(f"{source}: {url} non disponibile ({type(e).__name__})")
                continue
            ok = True
            for it in items:
                for d in extract_domains(it["title"] + " " + it["text"]):
                    domains.setdefault(d, today)
                if it["link"] and it["link"] not in alerts and TEXT_SCAM.search(it["title"] + " " + it["text"][:600]):
                    alerts[it["link"]] = {"source": source, "title": it["title"][:200], "date": it["date"][:40], "seen": today}
            report.append(f"{source}: {len(items)} avvisi letti da {url}")
            if source not in READ_ALL_URLS:
                break
        if not ok:
            report.append(f"{source}: nessun indirizzo disponibile oggi")

    # Testo completo degli avvisi nuovi (solo siti delle fonti), una volta per avviso.
    pages = 0
    for link, a in alerts.items():
        if a.get("page_checked") or pages >= MAX_PAGES:
            continue
        if urllib.parse.urlsplit(link).hostname not in PAGE_HOSTS:
            a["page_checked"] = today
            continue
        pages += 1
        try:
            text = strip_tags(fetch(link).decode("utf-8", "replace"))
            for d in extract_domains(text):
                domains.setdefault(d, today)
            a["page_checked"] = today
        except Exception as e:
            report.append(f"Pagina non letta ({type(e).__name__}): {link}")
    report.append(f"Pagine di avvisi lette: {pages}")

    # Domini: si tengono per DOMAIN_TTL_DAYS dalla prima segnalazione.
    limit = (dt.date.today() - dt.timedelta(days=DOMAIN_TTL_DAYS)).isoformat()
    domains = {d: s for d, s in domains.items() if s >= limit}
    newest = sorted(alerts.items(), key=lambda kv: kv[1]["seen"], reverse=True)[:300]
    alerts = dict(newest)

    lines = [
        "# Domini malevoli citati negli avvisi pubblici (Polizia di Stato, CERT-AgID, FTC, NCSC)",
        f"# Aggiornato: {today} · voci: {len(domains)} · conservate {DOMAIN_TTL_DAYS} giorni",
        "# Generato da scripts/collect_alerts.py: non modificare a mano.",
    ] + sorted(domains)
    write_atomic(os.path.join(ROOT, "malicious_domains.txt"), "\n".join(lines) + "\n")

    digest = [
        "# Nuove truffe segnalate",
        "",
        f"Ultimo controllo: {today}. Avvisi su truffe via SMS, email, telefono e chat da valutare per nuove regole "
        "in `scam_rules.json` (le regole si scrivono a mano e si validano con `python scripts/collect_alerts.py --check`).",
        "",
        "| Visto il | Fonte | Avviso |",
        "|---|---|---|",
    ]
    for link, a in newest[:DIGEST_ITEMS]:
        title = a["title"].replace("|", "/")
        digest.append(f"| {a['seen']} | {a['source']} | [{title}]({link}) |")
    digest += ["", "## Esito delle fonti", ""] + [f"- {r}" for r in report]
    write_atomic(os.path.join(ROOT, "new_scams_digest.md"), "\n".join(digest) + "\n")

    write_atomic(os.path.join(ROOT, "alerts_state.json"),
                 json.dumps({"domains": dict(sorted(domains.items())), "alerts": alerts}, ensure_ascii=False, indent=1) + "\n")

    # scam_rules.json: solo il campo last_check, e solo se il file resta valido.
    if not rule_errors:
        rules_doc["last_check"] = today
        text = json.dumps(rules_doc, ensure_ascii=False, indent=2) + "\n"
        if not validate_rules(json.loads(text)):
            write_atomic(rules_path, text)
    else:
        report.append("scam_rules.json non valido: lasciato com'è")

    print("\n".join(report))
    print(f"Domini: {len(domains)} · avvisi nel riepilogo: {min(len(newest), DIGEST_ITEMS)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
