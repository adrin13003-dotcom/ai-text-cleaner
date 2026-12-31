"""Recherche réseau réelle d'une adresse, uniquement sur demande confirmée.

L'analyse statique des URL reste entièrement hors ligne. Ce module est appelé
séparément par l'interface, après confirmation explicite : il interroge le DNS
local et public, les annuaires RDAP, la géolocalisation, les ports déjà observés,
les certificats publics, l'historique du site, puis le serveur lui-même.
"""
from __future__ import annotations

import concurrent.futures
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import tempfile
import urllib.error
import urllib.request
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import quote, urljoin, urlsplit

TIMEOUT = 8
DNS_TIMEOUT = 6
MAX_BYTES = 2_000_000
MAX_SECURITY_TXT = 65_536
MAX_PAGE_BYTES = 600_000
MAX_PUBLIC_FILE = 262_144
MAX_CERT_NAMES = 60
MAX_REDIRECTS = 5
MAX_URLSCAN_RESULTS = 100
USER_AGENT = "AI TEXT INSPECTOR V1 - recherche reseau locale"
SOURCES = {
    "dns": "ton serveur DNS (adresses du domaine)",
    "doh": "dns.google (courriel, noms de serveurs, protections DNS)",
    "ipify": "api.ipify.org (IP publique de ta connexion)",
    "rdap": "rdap.org (propriétaire du domaine et de l'IP)",
    "geo": "ipwho.is (pays, ville, hébergeur, en HTTPS)",
    "shodan": "internetdb.shodan.io (ports et failles déjà observés)",
    "certs": "api.certspotter.com (certificats et sous-domaines publiés)",
    "archive": "archive.org (premières et dernières copies du site)",
    "hsts": "hstspreload.org (liste HSTS de Chrome)",
    "urlscan": "urlscan.io (analyses publiques du domaine)",
    "site": "le serveur du site (page, robots.txt, sitemap, redirections, "
            "en-têtes, security.txt, certificat)",
}
SECURITY_HEADERS = (
    ("strict-transport-security", "HSTS"),
    ("content-security-policy", "CSP"),
    ("x-frame-options", "Anti-cadre"),
    ("x-content-type-options", "Type de contenu"),
    ("referrer-policy", "Politique de référent"),
    ("permissions-policy", "Permissions"),
)
DNS_TYPES = ("MX", "NS", "TXT", "SOA", "CAA")


class NetworkLookupError(Exception):
    """Erreur lisible par l'utilisateur, sans détail technique."""


def _friendly_error(exc: Exception) -> str:
    if isinstance(exc, urllib.error.HTTPError):
        if exc.code == 429:
            return "trop de demandes envoyées à ce service, réessaie plus tard"
        return f"le service a répondu HTTP {exc.code}"
    if isinstance(exc, urllib.error.URLError):
        reason = getattr(exc, "reason", exc)
        return f"service injoignable ({reason})"
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "délai dépassé"
    if isinstance(exc, ssl.SSLError):
        return f"erreur TLS ({exc.reason or exc})"
    return str(exc) or exc.__class__.__name__


def _open_url(url: str, accept: str = "application/json",
              timeout: int = TIMEOUT) -> bytes:
    request = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, "Accept": accept})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read(MAX_BYTES)


def _decode_json(raw: bytes):
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except json.JSONDecodeError as exc:
        raise NetworkLookupError("réponse illisible") from exc


def _fetch_json(url: str, accept: str = "application/rdap+json, application/json") -> dict:
    data = _decode_json(_open_url(url, accept))
    if not isinstance(data, dict):
        raise NetworkLookupError("réponse inattendue")
    return data


def _fetch_json_any(url: str, accept: str = "application/json"):
    return _decode_json(_open_url(url, accept))


def _ip_is_public(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def _encode_host(host: str) -> str:
    try:
        return host.encode("idna").decode("ascii").rstrip(".").lower()
    except UnicodeError as exc:
        raise NetworkLookupError("nom de domaine international invalide") from exc


def _ascii_host(host: str) -> str:
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        return _encode_host(host)


def _strip_dot(value: str) -> str:
    return str(value).strip().rstrip(".")


def _short(value, limit: int = 160) -> str:
    text = " ".join(str(value or "").split())
    if not text:
        return "non communiqué"
    return text if len(text) <= limit else text[:limit - 1] + "…"


def resolve_host(host: str, port: int) -> dict:
    ascii_host = _ascii_host(host)
    try:
        infos = socket.getaddrinfo(ascii_host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise NetworkLookupError(f"nom introuvable ({exc.strerror or exc})") from exc
    addresses: list[str] = []
    for info in infos:
        address = info[4][0]
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise NetworkLookupError("aucune adresse IP trouvée")
    return {
        "hote": ascii_host,
        "ipv4": [item for item in addresses if ":" not in item],
        "ipv6": [item for item in addresses if ":" in item],
        "toutes": addresses,
    }


def fetch_public_ip() -> str:
    value = _open_url("https://api.ipify.org", "text/plain").decode(
        "ascii", "replace").strip()
    try:
        ipaddress.ip_address(value)
    except ValueError as exc:
        raise NetworkLookupError("réponse inattendue") from exc
    return value


def fetch_reverse_dns(address: str) -> str | None:
    try:
        return socket.gethostbyaddr(address)[0]
    except (socket.herror, socket.gaierror, OSError):
        return None


# --------------------------------------------------------------------------
# DNS public complet (Google DoH)
# --------------------------------------------------------------------------

def _clean_txt(value) -> str:
    text = str(value or "").strip()
    parts = re.findall(r'"((?:\\.|[^"\\])*)"', text)
    if parts:
        return "".join(parts).replace('\\"', '"')
    return text


def _parse_mx(values) -> list[dict]:
    rows = []
    for value in values:
        parts = str(value).split()
        if len(parts) >= 2 and parts[0].isdigit():
            rows.append({"priorite": int(parts[0]),
                         "serveur": _strip_dot(" ".join(parts[1:]))})
        elif str(value).strip():
            rows.append({"priorite": None, "serveur": _strip_dot(value)})
    rows.sort(key=lambda item: (item["priorite"] is None, item["priorite"] or 0))
    return rows


def _parse_soa(value) -> dict | None:
    parts = str(value).split()
    if len(parts) < 3:
        return None
    contact = _strip_dot(parts[1])
    if "." in contact:
        contact = contact.replace(".", "@", 1)
    return {
        "serveur": _strip_dot(parts[0]),
        "contact": contact,
        "serie": parts[2],
    }


def _parse_caa(values) -> list[dict]:
    rows = []
    for value in values:
        match = re.match(r'^\s*(\d+)\s+(\w+)\s+"?([^"]+)"?\s*$', str(value))
        if match:
            rows.append({"drapeau": int(match.group(1)),
                         "balise": match.group(2).lower(),
                         "valeur": match.group(3).strip().rstrip(".")})
    return rows


def _parse_dmarc(value) -> dict:
    tags = {}
    for part in str(value or "").split(";"):
        if "=" in part:
            key, val = part.split("=", 1)
            tags[key.strip().lower()] = val.strip()
    return {
        "brut": str(value or ""),
        "politique": tags.get("p"),
        "sous_domaines": tags.get("sp"),
        "pourcentage": tags.get("pct"),
        "rapports": tags.get("rua"),
    }


def _doh_query(name: str, qtype: str) -> dict:
    url = ("https://dns.google/resolve?name=" + quote(name, safe="")
           + "&type=" + qtype)
    return _fetch_json(url, accept="application/dns-json")


def _answer_values(data: dict) -> list[str]:
    values = []
    for item in data.get("Answer", []) or []:
        if isinstance(item, dict) and item.get("data") is not None:
            values.append(str(item.get("data")))
    return values


def fetch_dns_records(domain: str) -> dict:
    queries = {
        "MX": (domain, "MX"),
        "NS": (domain, "NS"),
        "TXT": (domain, "TXT"),
        "SOA": (domain, "SOA"),
        "CAA": (domain, "CAA"),
        "DMARC": (f"_dmarc.{domain}", "TXT"),
    }
    answers: dict[str, dict] = {}
    failures: list[str] = []

    def run(kind, name, record_type):
        try:
            return kind, _doh_query(name, record_type), None
        except Exception as exc:  # une famille ne bloque pas les autres
            return kind, None, exc

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        futures = [pool.submit(run, kind, name, record_type)
                   for kind, (name, record_type) in queries.items()]
        for future in concurrent.futures.as_completed(futures):
            kind, data, error = future.result()
            if error is not None:
                failures.append(kind)
            elif data is not None:
                answers[kind] = data

    if not answers:
        raise NetworkLookupError("aucune réponse du DNS public")

    def values(kind):
        return _answer_values(answers.get(kind) or {})

    txt_values = [_clean_txt(item) for item in values("TXT")]
    dmarc_value = next(
        (item for item in (_clean_txt(entry) for entry in values("DMARC"))
         if item.lower().startswith("v=dmarc1")), None)
    spf_value = next(
        (item for item in txt_values if item.lower().startswith("v=spf1")), None)
    ad = any(bool((answers.get(kind) or {}).get("AD"))
             for kind in ("MX", "NS", "TXT", "SOA", "CAA", "DMARC"))
    return {
        "dnssec": ad,
        "ns": [_strip_dot(item) for item in values("NS")],
        "mx": _parse_mx(values("MX")),
        "txt": txt_values,
        "caa": _parse_caa(values("CAA")),
        "soa": _parse_soa(values("SOA")[0]) if values("SOA") else None,
        "spf": spf_value,
        "dmarc": _parse_dmarc(dmarc_value) if dmarc_value else None,
        "indisponibles": failures,
    }


# --------------------------------------------------------------------------
# Courriel avancé : MTA-STS, TLS-RPT, BIMI, DKIM
# --------------------------------------------------------------------------

DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "s1", "s2",
                  "k1", "mail", "dkim")


def _txt_records(name: str) -> list[str] | None:
    try:
        data = _doh_query(name, "TXT")
    except Exception:
        return None
    return [_clean_txt(item) for item in _answer_values(data)]


def _tag_record(value: str) -> dict:
    tags = {}
    for part in str(value or "").split(";"):
        if "=" in part:
            key, val = part.split("=", 1)
            tags[key.strip().strip('"').lower()] = val.strip().strip('"')
    return tags


def _first_tag(records, prefix: str):
    wanted = prefix.lower()
    for record in records:
        if record.lower().startswith(wanted):
            return record
    return None


def _parse_dkim(selecteur: str, records: list[str]) -> dict:
    record = _first_tag(records, "v=dkim1")
    if record is None:
        record = next((item for item in records if "p=" in item.lower()), None)
    if record is None:
        return {"selecteur": selecteur, "present": False}
    tags = _tag_record(record)
    key = tags.get("p", "")
    return {
        "selecteur": selecteur,
        "present": True,
        "type": tags.get("k") or "non précisé",
        "revoquee": key.strip() == "",
        "longueur_cle": len(key.strip()),
    }


def fetch_email_extras(domain: str) -> dict:
    names = {
        "mta_sts": f"_mta-sts.{domain}",
        "tls_rpt": f"_smtp._tls.{domain}",
        "bimi": f"default._bimi.{domain}",
    }
    answers: dict[str, list[str] | None] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futures = {pool.submit(_txt_records, name): key
                   for key, name in names.items()}
        futures.update({pool.submit(_txt_records, f"{selector}._domainkey.{domain}"):
                        f"dkim:{selector}" for selector in DKIM_SELECTORS})
        for future, key in futures.items():
            try:
                answers[key] = future.result()
            except Exception:
                answers[key] = None

    def records(key: str) -> list[str]:
        return answers.get(key) or []

    mta_sts = _first_tag(records("mta_sts"), "v=stsv1")
    tls_rpt = _first_tag(records("tls_rpt"), "v=tlsrptv1")
    bimi = _first_tag(records("bimi"), "v=bimi1")
    dkim = [_parse_dkim(selector, records(f"dkim:{selector}"))
            for selector in DKIM_SELECTORS]
    verified = any(answers.get(f"dkim:{selector}") is not None
                   for selector in DKIM_SELECTORS)
    tls_tags = _tag_record(tls_rpt) if tls_rpt else {}
    bimi_tags = _tag_record(bimi) if bimi else {}
    return {
        "mta_sts": ({"brut": mta_sts,
                     "id": _tag_record(mta_sts).get("id")} if mta_sts else None),
        "tls_rpt": ({"brut": tls_rpt,
                     "rapports": [item.strip() for item in
                                  (tls_tags.get("rua") or "").split(",") if item.strip()]}
                    if tls_rpt else None),
        "bimi": ({"brut": bimi,
                  "logo": bimi_tags.get("l") or None,
                  "autorite": bimi_tags.get("a") or None} if bimi else None),
        "dkim": dkim,
        "dkim_verifie": verified,
        "selecteurs_testes": len(DKIM_SELECTORS),
        "indisponibles": [key for key in ("mta_sts", "tls_rpt", "bimi")
                          if answers.get(key) is None],
    }


def fetch_mta_sts_policy(domain: str) -> dict:
    url = f"https://mta-sts.{domain}/.well-known/mta-sts.txt"
    raw = _open_url(url, "text/plain", timeout=TIMEOUT)
    text = raw.decode("utf-8", "replace")
    head = text.strip()[:200].lower()
    if head.startswith("<") or "<html" in head:
        raise NetworkLookupError("réponse inattendue (page HTML au lieu d'une politique)")
    fields: dict[str, list[str]] = {}
    for line in text.splitlines():
        if ":" in line and not line.strip().startswith("#"):
            key, value = line.split(":", 1)
            fields.setdefault(key.strip().lower(), []).append(value.strip())
    mode = (_first(fields.get("mode")) or "").lower()
    if mode not in {"enforce", "testing", "none"}:
        raise NetworkLookupError("politique MTA-STS illisible")
    return {
        "url": url,
        "mode": mode,
        "mx": fields.get("mx", [])[:10],
        "max_age": _first(fields.get("max_age")),
    }


# --------------------------------------------------------------------------
# Annuaires et services publics
# --------------------------------------------------------------------------

def fetch_domain_rdap(domain: str) -> dict:
    return _fetch_json(f"https://rdap.org/domain/{quote(domain, safe='')}")


def fetch_ip_rdap(address: str) -> dict:
    return _fetch_json(f"https://rdap.org/ip/{quote(address, safe='')}")


def fetch_certificate_names(domain: str) -> dict:
    domain = _strip_dot(domain).lower()
    url = ("https://api.certspotter.com/v1/issuances?domain=" + quote(domain, safe="")
           + "&include_subdomains=true&expand=dns_names&match_wildcards=true")
    items = _fetch_json_any(url)
    if not isinstance(items, list):
        raise NetworkLookupError("réponse inattendue")
    names: set[str] = set()
    emissions = 0
    latest = None
    for item in items:
        if not isinstance(item, dict):
            continue
        emissions += 1
        stamp = str(item.get("not_before") or "")
        if stamp and (latest is None or stamp > latest):
            latest = stamp
        for name in item.get("dns_names") or []:
            cleaned = str(name).strip().lower().rstrip(".")
            base = cleaned[2:] if cleaned.startswith("*.") else cleaned
            if base == domain or base.endswith("." + domain):
                names.add(cleaned)
    ordered = sorted(names, key=lambda item: (item.startswith("*."), item))
    return {
        "noms": ordered[:MAX_CERT_NAMES],
        "total": len(ordered),
        "emissions": emissions,
        "derniere": latest,
        "tronque": len(ordered) > MAX_CERT_NAMES,
    }


def _wayback_timestamp(value) -> str | None:
    text = str(value or "").strip()
    if len(text) != 14 or not text.isdigit():
        return text or None
    try:
        parsed = datetime.strptime(text, "%Y%m%d%H%M%S")
    except ValueError:
        return text
    return parsed.strftime("%d/%m/%Y à %H:%M UTC")


def _wayback_rows(url: str) -> list[list]:
    data = _fetch_json_any(url)
    if not isinstance(data, list):
        return []
    rows = []
    for row in data:
        if isinstance(row, list) and row and str(row[0]).lower() != "timestamp":
            rows.append(row)
    return rows


def fetch_wayback(domain: str) -> dict:
    base = ("https://web.archive.org/cdx/search/cdx?url=" + quote(domain, safe="")
            + "&output=json&fl=timestamp,statuscode&filter=statuscode:200")
    first = last = None
    errors = []
    try:
        rows = _wayback_rows(base + "&limit=1")
        if rows:
            first = _wayback_timestamp(rows[0][0])
    except Exception as exc:
        errors.append(exc)
    try:
        rows = _wayback_rows(base + "&limit=-1")
        if rows:
            last = _wayback_timestamp(rows[-1][0])
    except Exception as exc:
        errors.append(exc)
    if first is None and last is None and len(errors) == 2:
        raise errors[0]
    return {"premiere": first, "derniere": last}


def _top_counts(counter: dict, limit: int = 5) -> list[dict]:
    rows = sorted(counter.items(), key=lambda item: (-item[1], item[0]))
    return [{"nom": name, "nombre": count} for name, count in rows[:limit]]


def fetch_urlscan(domain: str) -> dict:
    url = ("https://urlscan.io/api/v1/search/?q="
           + quote(f"page.domain:{domain}", safe="")
           + f"&size={MAX_URLSCAN_RESULTS}")
    data = _fetch_json(url)
    results = [item for item in data.get("results") or [] if isinstance(item, dict)]
    countries: dict[str, int] = {}
    servers: dict[str, int] = {}
    ips: set[str] = set()
    titles: list[str] = []
    off_domain = 0
    latest = None
    age_days = None
    for item in results:
        page = item.get("page") or {}
        task = item.get("task") or {}
        country = str(page.get("country") or "").strip()
        if country:
            countries[country] = countries.get(country, 0) + 1
        server = str(page.get("server") or "").strip()
        if server:
            servers[server] = servers.get(server, 0) + 1
        if page.get("ip"):
            ips.add(str(page.get("ip")))
        if str(page.get("redirected") or "").lower() == "off-domain":
            off_domain += 1
        title = str(page.get("title") or "").strip()
        if title and title not in titles:
            titles.append(title)
        stamp = str(task.get("time") or "")
        if stamp and (latest is None or stamp > latest):
            latest = stamp
            age_days = page.get("domainAgeDays") or page.get("apexDomainAgeDays")
    try:
        age_value = int(age_days) if age_days is not None else None
    except (TypeError, ValueError):
        age_value = None
    return {
        "total": int(data.get("total") or 0),
        "analyses": len(results),
        "derniere": latest,
        "age_domaine": age_value,
        "adresses": len(ips),
        "pays": _top_counts(countries),
        "serveurs": _top_counts(servers),
        "hors_domaine": off_domain,
        "titres": titles[:3],
    }


def fetch_hsts(domain: str) -> dict:
    data = _fetch_json(
        "https://hstspreload.org/api/v2/status?domain=" + quote(domain, safe=""))
    return {
        "statut": data.get("status"),
        "sous_domaines": bool(data.get("bulk")),
        "domaine": data.get("name"),
    }


def fetch_shodan(address: str) -> dict:
    try:
        data = _fetch_json("https://internetdb.shodan.io/" + quote(address, safe=""))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {"disponible": False, "ports": [], "hostnames": [],
                    "tags": [], "vulns": [], "cpes": []}
        raise
    ports = []
    for port in data.get("ports") or []:
        try:
            ports.append(int(port))
        except (TypeError, ValueError):
            continue
    return {
        "disponible": True,
        "ports": sorted(set(ports)),
        "hostnames": [str(item) for item in data.get("hostnames") or []][:20],
        "tags": [str(item) for item in data.get("tags") or []][:20],
        "vulns": [str(item) for item in data.get("vulns") or []][:20],
        "cpes": [str(item) for item in data.get("cpes") or []][:10],
    }


def _normalise_geo(data: dict, source: str, encrypted: bool) -> dict:
    connection = data.get("connection") or {}
    tz = data.get("timezone") or {}
    asn = connection.get("asn")
    return {
        "country": data.get("country"),
        "regionName": data.get("region"),
        "city": data.get("city"),
        "zip": data.get("postal"),
        "lat": data.get("latitude"),
        "lon": data.get("longitude"),
        "timezone": tz.get("id") if isinstance(tz, dict) else tz,
        "isp": connection.get("isp"),
        "org": connection.get("org"),
        "as": (f"AS{asn} {connection.get('org') or ''}".strip() if asn else None),
        "reverse": None,
        "mobile": data.get("mobile"),
        "proxy": data.get("proxy"),
        "hosting": data.get("hosting"),
        "query": data.get("ip"),
        "continent": data.get("continent"),
        "pays_code": data.get("country_code"),
        "source": source,
        "chiffre": encrypted,
    }


def fetch_geo(address: str) -> dict:
    try:
        data = _fetch_json("https://ipwho.is/" + quote(address, safe=""))
        if data.get("success") is False or not data.get("ip"):
            raise NetworkLookupError(data.get("message") or "réponse refusée")
        return _normalise_geo(data, "ipwho.is (HTTPS)", True)
    except Exception as first_error:
        try:
            fields = ("status,message,country,regionName,city,zip,lat,lon,timezone,"
                      "isp,org,as,reverse,mobile,proxy,hosting,query")
            data = _fetch_json(
                f"http://ip-api.com/json/{quote(address, safe='')}?fields={fields}")
            if data.get("status") != "success":
                raise NetworkLookupError(data.get("message") or "réponse refusée")
            geo = dict(data)
            geo.update({"source": "ip-api.com (HTTP non chiffré)", "chiffre": False})
            return geo
        except Exception:
            raise first_error


# --------------------------------------------------------------------------
# RDAP
# --------------------------------------------------------------------------

def _vcard_value(entity: dict, key: str):
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
        return None
    for item in vcard[1]:
        if isinstance(item, list) and len(item) >= 4 and item[0] == key:
            value = item[3]
            if isinstance(value, list):
                value = " ".join(str(part) for part in value if part)
            text = str(value).strip()
            return text or None
    return None


def _entity_rows(entities, roles=None, depth=0):
    rows = []
    if not isinstance(entities, list) or depth > 2:
        return rows
    for entity in entities:
        if not isinstance(entity, dict):
            continue
        entity_roles = [str(role) for role in entity.get("roles", []) if role]
        if roles is None or any(role in entity_roles for role in roles):
            name = _vcard_value(entity, "fn") or _vcard_value(entity, "org")
            if name:
                rows.append({"roles": entity_roles, "nom": name,
                             "handle": entity.get("handle"),
                             "email": _vcard_value(entity, "email")})
        rows.extend(_entity_rows(entity.get("entities"), roles, depth + 1))
    return rows


def _event_date(events, action: str):
    for event in events or []:
        if isinstance(event, dict) and event.get("eventAction") == action:
            return event.get("eventDate")
    return None


def _first(values):
    for value in values or []:
        if value:
            return value
    return None


def parse_domain_rdap(data: dict) -> dict:
    entities = data.get("entities", [])
    registrars = _entity_rows(entities, ("registrar",))
    registrants = _entity_rows(entities, ("registrant",))
    nameservers = []
    for server in data.get("nameservers", []) or []:
        if isinstance(server, dict):
            name = server.get("ldhName") or server.get("unicodeName")
            if name:
                nameservers.append(name)
    secure_dns = data.get("secureDNS") or {}
    return {
        "nom": data.get("ldhName") or data.get("unicodeName"),
        "handle": data.get("handle"),
        "statuts": [str(item) for item in data.get("status", []) or []],
        "enregistre": _event_date(data.get("events"), "registration"),
        "expire": _event_date(data.get("events"), "expiration"),
        "modifie": _event_date(data.get("events"), "last changed"),
        "serveurs_dns": nameservers,
        "registrar": _first([item["nom"] for item in registrars]),
        "registrant": _first([item["nom"] for item in registrants]),
        "emails": list(dict.fromkeys(
            item["email"] for item in registrars + registrants if item.get("email"))),
        "dnssec": bool(secure_dns.get("delegationSigned")),
    }


def parse_ip_rdap(data: dict) -> dict:
    entities = data.get("entities", [])
    holders = _entity_rows(entities, ("registrant", "administrative", "technical"))
    return {
        "nom": data.get("name"),
        "handle": data.get("handle"),
        "debut": data.get("startAddress"),
        "fin": data.get("endAddress"),
        "pays": data.get("country"),
        "type": data.get("type"),
        "parent": data.get("parentHandle"),
        "statuts": [str(item) for item in data.get("status", []) or []],
        "titulaire": _first([item["nom"] for item in holders]),
        "emails": list(dict.fromkeys(
            item["email"] for item in holders if item.get("email"))),
    }


# --------------------------------------------------------------------------
# Certificat et chaîne TLS
# --------------------------------------------------------------------------

def _decode_pem_certificate(pem: str) -> dict:
    handle = tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False, encoding="ascii")
    try:
        handle.write(pem)
        handle.close()
        return ssl._ssl._test_decode_cert(handle.name)
    finally:
        try:
            os.unlink(handle.name)
        except OSError:
            pass


def _certificate_name(items) -> str:
    values = []
    for group in items or []:
        for key, value in group:
            if key in {"commonName", "organizationName"}:
                values.append(value)
    return " / ".join(dict.fromkeys(values))


def _certificate_date(value):
    if not value:
        return None
    try:
        return datetime.fromtimestamp(ssl.cert_time_to_seconds(value), timezone.utc)
    except (ValueError, OverflowError):
        return None


def _certificate_from_item(item) -> dict | None:
    try:
        if isinstance(item, bytes):
            der = item
        elif hasattr(item, "public_bytes"):
            encoding = getattr(ssl, "Encoding", None)
            der = item.public_bytes(encoding.DER if encoding else ssl._ssl.ENCODING_DER)
        else:
            return None
        return _decode_pem_certificate(ssl.DER_cert_to_PEM_cert(der))
    except Exception:
        return None


def _certificate_chain(tls) -> list[dict]:
    raw_items = []
    for getter in ("get_verified_chain", "get_unverified_chain"):
        try:
            raw_items = getattr(tls, getter)() or []
        except Exception:
            raw_items = []
        if raw_items:
            break
    rows = []
    for item in raw_items[:6]:
        info = _certificate_from_item(item)
        if not info:
            continue
        rows.append({
            "sujet": _certificate_name(info.get("subject")),
            "emetteur": _certificate_name(info.get("issuer")),
            "debut": _certificate_date(info.get("notBefore")),
            "fin": _certificate_date(info.get("notAfter")),
        })
    return rows


def parse_certificate(cert: dict, verified: bool, tls_version=None, cipher=None,
                      error: str | None = None, chain=None) -> dict:
    not_before = _certificate_date(cert.get("notBefore"))
    not_after = _certificate_date(cert.get("notAfter"))
    days = None
    if not_after:
        days = (not_after - datetime.now(timezone.utc)).days
    sans = []
    for kind, value in cert.get("subjectAltName", []) or []:
        if kind in {"DNS", "IP Address"}:
            sans.append(value)
    return {
        "verifie": verified,
        "erreur": error,
        "sujet": _certificate_name(cert.get("subject")),
        "emetteur": _certificate_name(cert.get("issuer")),
        "debut": not_before,
        "fin": not_after,
        "jours_restants": days,
        "sans": sans,
        "version_tls": tls_version,
        "chiffrement": cipher[0] if cipher else None,
        "chaine": chain or [],
    }


def fetch_certificate(host: str, address: str, port: int) -> dict:
    context = ssl.create_default_context()
    verified = True
    error = None
    tls = None
    try:
        try:
            raw = socket.create_connection((address, port), timeout=TIMEOUT)
            try:
                tls = context.wrap_socket(raw, server_hostname=host)
            except ssl.SSLError:
                raw.close()
                raise
        except ssl.SSLError as exc:
            verified = False
            error = _friendly_error(exc)
            context = ssl._create_unverified_context()
            raw = socket.create_connection((address, port), timeout=TIMEOUT)
            tls = context.wrap_socket(raw, server_hostname=host)
        cert = tls.getpeercert()
        if not cert:
            der = tls.getpeercert(binary_form=True)
            cert = _decode_pem_certificate(ssl.DER_cert_to_PEM_cert(der))
        chain = _certificate_chain(tls)
        return parse_certificate(cert, verified, tls.version(), tls.cipher(),
                                 error, chain)
    finally:
        if tls is not None:
            try:
                tls.close()
            except OSError:
                pass


# --------------------------------------------------------------------------
# Serveur web : redirections, en-têtes, security.txt
# --------------------------------------------------------------------------

def _host_header(host: str, port: int, scheme: str) -> str:
    shown = f"[{host}]" if ":" in host else host
    default = 443 if scheme == "https" else 80
    return shown if port == default else f"{shown}:{port}"


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, address: str, port: int, context):
        super().__init__(host, port, timeout=TIMEOUT, context=context)
        self._address = address

    def connect(self):
        sock = socket.create_connection((self._address, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except Exception:
            sock.close()
            raise


def _http_request(method: str, host: str, address: str, scheme: str, port: int,
                  context=None, path: str = "/", read_body: bool = False,
                  limit: int | None = None) -> dict:
    if scheme == "https":
        connection = _PinnedHTTPSConnection(host, address, port, context)
    else:
        connection = http.client.HTTPConnection(address, port, timeout=TIMEOUT)
    try:
        connection.request(method, path or "/", headers={
            "Host": _host_header(host, port, scheme),
            "User-Agent": USER_AGENT,
            "Accept": "*/*",
        })
        response = connection.getresponse()
        headers = response.getheaders()
        body = b""
        if read_body:
            body = response.read(limit or MAX_SECURITY_TXT)
        elif method == "GET":
            response.read(1)
        return {"statut": response.status, "raison": response.reason,
                "entetes": headers, "corps": body}
    finally:
        connection.close()


def _request_hop(host: str, address: str, scheme: str, port: int, method: str,
                 path: str = "/", read_body: bool = False,
                 limit: int | None = None) -> dict:
    if scheme == "https":
        try:
            data = _http_request(method, host, address, scheme, port,
                                 ssl.create_default_context(), path, read_body,
                                 limit)
            data["tls_verifie"] = True
        except ssl.SSLError:
            data = _http_request(method, host, address, scheme, port,
                                 ssl._create_unverified_context(), path, read_body,
                                 limit)
            data["tls_verifie"] = False
    else:
        data = _http_request(method, host, address, scheme, port, None, path,
                             read_body, limit)
        data["tls_verifie"] = None
    return data


def _compose_url(scheme: str, host: str, port: int, path: str) -> str:
    shown = f"[{host}]" if ":" in host else host
    default = 443 if scheme == "https" else 80
    netloc = shown if port == default else f"{shown}:{port}"
    return f"{scheme}://{netloc}{path or '/'}"


def _public_target(host: str, port: int) -> tuple[str, str]:
    ascii_host = _ascii_host(host)
    resolved = resolve_host(ascii_host, port)
    public = [item for item in resolved["toutes"] if _ip_is_public(item)]
    if not public:
        raise NetworkLookupError(
            f"redirection vers « {ascii_host} » refusée : adresse privée ou réservée.")
    return ascii_host, next((item for item in public if ":" not in item), public[0])


def fetch_http_headers(host: str, address: str, scheme: str, port: int) -> dict:
    current = {"hote": host, "adresse": address, "schema": scheme,
               "port": port, "chemin": "/"}
    chain: list[dict] = []
    seen: set[tuple] = set()
    final: dict = {}
    for _step in range(MAX_REDIRECTS + 1):
        key = (current["hote"], current["schema"], current["port"], current["chemin"])
        if key in seen:
            break
        seen.add(key)
        final = _request_hop(current["hote"], current["adresse"], current["schema"],
                             current["port"], "HEAD", current["chemin"])
        url = _compose_url(current["schema"], current["hote"], current["port"],
                           current["chemin"])
        chain.append({"url": url, "statut": final["statut"],
                      "raison": final.get("raison"),
                      "tls_verifie": final.get("tls_verifie")})
        headers = {name.lower(): value for name, value in final.get("entetes", [])}
        location = headers.get("location")
        if final["statut"] not in {301, 302, 303, 307, 308} or not location:
            break
        try:
            target = urlsplit(urljoin(url, location))
        except ValueError:
            break
        if target.scheme not in {"http", "https"} or target.username or not target.hostname:
            break
        try:
            new_port = target.port or (443 if target.scheme == "https" else 80)
        except ValueError:
            break
        new_host = target.hostname
        new_path = target.path or "/"
        if target.query:
            new_path += "?" + target.query
        if (new_host == current["hote"] and target.scheme == current["schema"]
                and new_port == current["port"]):
            new_address = current["adresse"]
            new_ascii = current["hote"]
        else:
            new_ascii, new_address = _public_target(new_host, new_port)
        current = {"hote": new_ascii, "adresse": new_address,
                   "schema": target.scheme, "port": new_port,
                   "chemin": new_path}

    if final.get("statut") in {405, 501}:
        try:
            fallback = _request_hop(current["hote"], current["adresse"],
                                    current["schema"], current["port"], "GET",
                                    current["chemin"])
            fallback["tls_verifie"] = final.get("tls_verifie")
            chain[-1]["statut"] = fallback["statut"]
            chain[-1]["raison"] = fallback.get("raison")
            final = fallback
        except Exception:
            pass
    return {
        "statut": final.get("statut"),
        "raison": final.get("raison"),
        "entetes": final.get("entetes", []),
        "tls_verifie": final.get("tls_verifie"),
        "chaine": chain,
        "url_finale": chain[-1]["url"] if chain else _compose_url(
            scheme, host, port, "/"),
        "hote_final": current["hote"],
        "adresse_finale": current["adresse"],
        "port_final": current["port"],
        "schema_final": current["schema"],
    }


def fetch_security_txt(host: str, address: str, scheme: str, port: int) -> dict:
    data = _request_hop(host, address, scheme, port, "GET",
                        "/.well-known/security.txt", read_body=True)
    body = (data.get("corps") or b"").decode("utf-8", "replace")
    head = body.strip()[:300].lower()
    if data.get("statut") != 200 or head.startswith("<") or "<html" in head:
        return {"present": False, "statut": data.get("statut")}
    fields: dict[str, list[str]] = {}
    for line in body.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        if key in {"contact", "expires", "policy", "canonical", "preferred-languages"}:
            fields.setdefault(key, []).append(value.strip())
    if not fields.get("contact"):
        return {"present": False, "statut": data.get("statut")}
    return {
        "present": True,
        "statut": 200,
        "contact": fields.get("contact", [])[:3],
        "expires": _first(fields.get("expires", [])),
        "policy": _first(fields.get("policy", [])),
        "canonical": _first(fields.get("canonical", [])),
    }


# --------------------------------------------------------------------------
# Page HTML analysée passivement, robots.txt et sitemap
# --------------------------------------------------------------------------

def _clean_text(value, limit: int = 200):
    text = " ".join(str(value or "").split())
    return text[:limit] if text else None


def _resource_domain(value, base: str | None = None) -> str | None:
    text = str(value or "").strip()
    if not text:
        return None
    if base:
        try:
            text = urljoin(base, text)
        except ValueError:
            return None
    try:
        parsed = urlsplit(text)
    except ValueError:
        return None
    if parsed.scheme not in {"http", "https"}:
        return None
    return (parsed.hostname or "").lower() or None


class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.titre: list[str] = []
        self.metas: dict[str, str] = {}
        self.langue = None
        self.charset = None
        self.canonique = None
        self.base = None
        self.refresh = None
        self.scripts = 0
        self.scripts_inline = 0
        self.script_domaines: list[str] = []
        self.iframes = 0
        self.iframe_domaines: list[str] = []
        self.images = 0
        self.images_sans_alt = 0
        self.liens = 0
        self.liens_domaines: list[str] = []
        self.target_blank_sans_noopener = 0
        self.formulaires = 0
        self.actions: list[str] = []
        self.mot_de_passe = False
        self.champs_caches = 0
        self.gestionnaires_inline = 0
        self.javascript_liens = 0
        self.eval_ = False
        self.fromcharcode = False
        self.document_ecrit = False
        self.base64_long = False
        self.mots = 0
        self._dans_titre = False
        self._titre_lu = False
        self._dans_script = False
        self._dans_style = False

    def handle_starttag(self, tag, attrs):
        values = {name.lower(): (value or "") for name, value in attrs}
        tag = tag.lower()
        if tag == "html":
            self.langue = values.get("lang") or None
        elif tag == "title":
            if not self._titre_lu:
                self._dans_titre = True
        elif tag == "base":
            self.base = values.get("href") or None
        elif tag == "meta":
            if values.get("charset"):
                self.charset = values.get("charset")
            kind = (values.get("name") or values.get("property") or "").lower()
            content = values.get("content") or ""
            if (values.get("http-equiv") or "").lower() == "refresh":
                self.refresh = content
            elif kind and content:
                self.metas.setdefault(kind, content)
        elif tag == "link":
            if "canonical" in (values.get("rel") or "").lower():
                self.canonique = values.get("href") or None
        elif tag == "script":
            self.scripts += 1
            source = values.get("src")
            if source:
                domain = _resource_domain(source, self.base)
                if domain:
                    self.script_domaines.append(domain)
            else:
                self.scripts_inline += 1
                self._dans_script = True
        elif tag == "style":
            self._dans_style = True
        elif tag == "iframe":
            self.iframes += 1
            domain = _resource_domain(values.get("src"), self.base)
            if domain:
                self.iframe_domaines.append(domain)
        elif tag == "img":
            self.images += 1
            if "alt" not in values:
                self.images_sans_alt += 1
        elif tag == "a":
            self.liens += 1
            href = values.get("href") or ""
            if href.strip().lower().startswith("javascript:"):
                self.javascript_liens += 1
            if values.get("target", "").lower() == "_blank":
                rel = values.get("rel", "").lower()
                if "noopener" not in rel and "noreferrer" not in rel:
                    self.target_blank_sans_noopener += 1
            domain = _resource_domain(href, self.base)
            if domain:
                self.liens_domaines.append(domain)
        elif tag == "form":
            self.formulaires += 1
            action = _clean_text(values.get("action"), 120)
            method = (values.get("method") or "get").lower()
            if action:
                self.actions.append(f"{method.upper()} {action}")
        elif tag == "input":
            kind = (values.get("type") or "text").lower()
            if kind == "password":
                self.mot_de_passe = True
            elif kind == "hidden":
                self.champs_caches += 1
        for name in values:
            if name.startswith("on"):
                self.gestionnaires_inline += 1

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag == "title":
            if self._dans_titre:
                self._titre_lu = True
            self._dans_titre = False
        elif tag == "script":
            self._dans_script = False
        elif tag == "style":
            self._dans_style = False

    def handle_data(self, data):
        if self._dans_titre:
            self.titre.append(data)
            return
        if self._dans_script:
            lowered = data.lower()
            if "eval(" in lowered:
                self.eval_ = True
            if "fromcharcode" in lowered:
                self.fromcharcode = True
            if "document.write" in lowered:
                self.document_ecrit = True
            if not self.base64_long and re.search(r"[A-Za-z0-9+/]{300,}={0,2}", data):
                self.base64_long = True
            return
        if self._dans_style:
            return
        if self.mots < 200_000:
            self.mots += len(data.split())


def parse_page_html(html: str, base_url: str | None = None) -> dict:
    parser = _PageParser()
    try:
        parser.feed(html)
        parser.close()
    except Exception:
        pass
    metas = parser.metas
    return {
        "titre": _clean_text(" ".join(parser.titre), 180),
        "langue": parser.langue,
        "charset": parser.charset,
        "description": _clean_text(metas.get("description"), 260),
        "generateur": _clean_text(metas.get("generator"), 120),
        "robots_meta": _clean_text(metas.get("robots"), 120),
        "canonique": _clean_text(parser.canonique, 200),
        "refresh": _clean_text(parser.refresh, 160),
        "mots": parser.mots,
        "formulaires": parser.formulaires,
        "actions": parser.actions[:5],
        "mot_de_passe": parser.mot_de_passe,
        "champs_caches": parser.champs_caches,
        "scripts": parser.scripts,
        "scripts_inline": parser.scripts_inline,
        "script_domaines": sorted(set(parser.script_domaines))[:10],
        "iframes": parser.iframes,
        "iframe_domaines": sorted(set(parser.iframe_domaines))[:10],
        "images": parser.images,
        "images_sans_alt": parser.images_sans_alt,
        "liens": parser.liens,
        "liens_domaines": sorted(set(parser.liens_domaines))[:10],
        "target_blank_sans_noopener": parser.target_blank_sans_noopener,
        "gestionnaires_inline": parser.gestionnaires_inline,
        "javascript_liens": parser.javascript_liens,
        "signaux": {
            "eval": parser.eval_,
            "fromcharcode": parser.fromcharcode,
            "document_ecrit": parser.document_ecrit,
            "base64_long": parser.base64_long,
        },
    }


def _looks_like_html(text: str) -> bool:
    head = text.strip()[:300].lower()
    return head.startswith("<") or "<html" in head


def fetch_page(host: str, address: str, scheme: str, port: int) -> dict:
    data = _request_hop(host, address, scheme, port, "GET", "/",
                        read_body=True, limit=MAX_PAGE_BYTES)
    body = data.get("corps") or b""
    text = body.decode("utf-8", "replace")
    headers = {name.lower(): value for name, value in data.get("entetes", [])}
    content_type = headers.get("content-type") or "non communiqué"
    head = text[:4000].lower()
    if data.get("statut") != 200 or ("<html" not in head and "<!doctype" not in head):
        return {"disponible": False, "statut": data.get("statut"),
                "content_type": content_type, "taille": len(body)}
    page = parse_page_html(text, _compose_url(scheme, host, port, "/"))
    page.update({"disponible": True, "statut": data.get("statut"),
                 "content_type": content_type, "taille": len(body),
                 "tls_verifie": data.get("tls_verifie")})
    return page


def _parse_robots(text: str) -> dict:
    interdits: list[str] = []
    autorises: list[str] = []
    sitemaps: list[str] = []
    agents: set[str] = set()
    groups: list[tuple[list[str], list[tuple[str, str]]]] = []
    group_agents: list[str] = []
    group_rules: list[tuple[str, str]] | None = None
    directives = 0
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        directives += 1
        if key == "user-agent" and value:
            if group_rules is not None:
                groups.append((group_agents, group_rules))
                group_agents, group_rules = [], None
            group_agents.append(value.lower())
            agents.add(value.lower())
        elif key in {"disallow", "allow"}:
            if group_agents:
                group_rules = group_rules or []
                group_rules.append((key, value))
                if value:
                    (interdits if key == "disallow" else autorises).append(value)
        elif key == "sitemap" and value:
            sitemaps.append(value)
    if group_rules is not None:
        groups.append((group_agents, group_rules))
    bloque_tout = any(
        "*" in group_agents
        and any(rule_key == "disallow" and rule_value == "/"
                for rule_key, rule_value in group_rules)
        for group_agents, group_rules in groups)
    return {
        "present": True,
        "directives": directives,
        "agents": len(agents),
        "interdits": interdits[:10],
        "autorises": autorises[:10],
        "sitemaps": sitemaps[:5],
        "bloque_tout": bloque_tout,
    }


def _parse_sitemap(text: str) -> dict:
    locations = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", text, flags=re.IGNORECASE)
    return {
        "present": True,
        "adresses": len(locations),
        "echantillon": locations[:5],
        "index": "<sitemapindex" in text.lower(),
    }


def _read_public_file(host: str, address: str, scheme: str, port: int,
                      path: str) -> tuple[dict, str]:
    data = _request_hop(host, address, scheme, port, "GET", path,
                        read_body=True, limit=MAX_PUBLIC_FILE)
    return data, (data.get("corps") or b"").decode("utf-8", "replace")


def fetch_public_files(host: str, address: str, scheme: str, port: int) -> dict:
    robots_data, robots_text = _read_public_file(host, address, scheme, port,
                                                 "/robots.txt")
    if robots_data.get("statut") == 200 and robots_text.strip() and not _looks_like_html(robots_text):
        robots = _parse_robots(robots_text)
        robots["statut"] = 200
    else:
        robots = {"present": False, "statut": robots_data.get("statut")}

    declared = []
    for link in (robots.get("sitemaps") or []):
        parsed_link = urlsplit(link)
        if (parsed_link.scheme in {"http", "https"}
                and (parsed_link.hostname or "").lower() == host.lower()):
            path = parsed_link.path or "/"
            if parsed_link.query:
                path += "?" + parsed_link.query
            declared.append(path)
    candidates = ["/sitemap.xml", "/sitemap_index.xml"]
    candidates.extend(item for item in declared[:1] if item not in candidates)

    sitemap = {"present": False}
    for path in candidates:
        sitemap_data, sitemap_text = _read_public_file(host, address, scheme, port,
                                                       path)
        lowered = sitemap_text.lower()
        if (sitemap_data.get("statut") == 200 and sitemap_text.strip()
                and ("<urlset" in lowered or "<sitemapindex" in lowered)):
            sitemap = _parse_sitemap(sitemap_text)
            sitemap["url"] = _compose_url(scheme, host, port, path)
            break
        sitemap["statut"] = sitemap_data.get("statut")
    return {"robots": robots, "sitemap": sitemap}


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

def _run_parallel(tasks: list[tuple]) -> tuple[dict, list]:
    results: dict = {}
    errors: list = []
    if not tasks:
        return results, errors
    outcomes = []
    with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(8, len(tasks))) as pool:
        futures = {
            pool.submit(function, *args): (index, key, label)
            for index, (key, label, function, args) in enumerate(tasks)
        }
        for future in concurrent.futures.as_completed(futures):
            index, key, label = futures[future]
            try:
                outcomes.append((index, key, label, None, future.result()))
            except Exception as exc:
                outcomes.append((index, key, label, exc, None))
    for index, key, label, error, value in sorted(outcomes, key=lambda item: item[0]):
        if error is not None:
            errors.append({"section": label, "message": _friendly_error(error)})
        else:
            results[key] = value
    return results, errors


def perform_lookup(address: str) -> dict:
    parsed = urlsplit(address)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise NetworkLookupError("Seules les adresses http et https peuvent être interrogées.")
    if parsed.username or parsed.password:
        raise NetworkLookupError("Une adresse contenant un identifiant ou un mot de passe n'est pas interrogée.")
    host = parsed.hostname
    if not host:
        raise NetworkLookupError("Nom d'hôte absent.")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise NetworkLookupError("Port invalide.") from exc
    try:
        ipaddress.ip_address(host)
        ascii_host = host
        is_ip = True
    except ValueError:
        ascii_host = _encode_host(host)
        is_ip = False

    result = {
        "adresse": address,
        "schema": scheme,
        "hote": ascii_host,
        "port": port,
        "horodatage": datetime.now().strftime("%d/%m/%Y %H:%M:%S"),
        "domaine": None,
        "dns": None,
        "dns_public": None,
        "dns_inverse": None,
        "ip_publique": None,
        "rdap_domaine": None,
        "rdap_ip": None,
        "geo": None,
        "shodan": None,
        "sous_domaines": None,
        "wayback": None,
        "hsts": None,
        "security_txt": None,
        "courriel_avance": None,
        "mta_sts_politique": None,
        "urlscan": None,
        "page": None,
        "fichiers_publics": None,
        "score": None,
        "ip_analyse": None,
        "http": None,
        "tls": None,
        "erreurs": [],
    }
    errors = result["erreurs"]

    if not is_ip:
        try:
            from app.core.inspection_engines import describe_url
            result["domaine"] = describe_url(address).get("domaine") or ascii_host
        except Exception:
            result["domaine"] = ascii_host

    dns = _section(errors, "DNS", resolve_host, ascii_host, port)
    result["dns"] = dns
    public_addresses = []
    if dns:
        public_addresses = [item for item in dns["toutes"] if _ip_is_public(item)]
        if not public_addresses:
            errors.append({
                "section": "Sécurité",
                "message": "l'adresse résolue est privée, locale ou réservée : "
                           "aucune connexion au site n'a été tentée.",
            })

    lookup_address = None
    if public_addresses:
        lookup_address = next((item for item in public_addresses if ":" not in item),
                              public_addresses[0])
        result["ip_analyse"] = lookup_address

    tasks: list[tuple] = [
        ("ip_publique", "IP publique", fetch_public_ip, ()),
    ]
    if result["domaine"] and not is_ip:
        domain = result["domaine"]
        tasks.extend([
            ("rdap_domaine", "Propriétaire du domaine", fetch_domain_rdap, (domain,)),
            ("dns_public", "DNS public", fetch_dns_records, (domain,)),
            ("sous_domaines", "Certificats et sous-domaines",
             fetch_certificate_names, (domain,)),
            ("wayback", "Historique du site", fetch_wayback, (domain,)),
            ("hsts", "Liste HSTS", fetch_hsts, (domain,)),
            ("courriel_avance", "Protections courriel avancées",
             fetch_email_extras, (domain,)),
            ("mta_sts_politique", "Politique MTA-STS",
             fetch_mta_sts_policy, (domain,)),
            ("urlscan", "Analyses publiques urlscan.io", fetch_urlscan, (domain,)),
        ])
    if lookup_address:
        tasks.extend([
            ("rdap_ip", "Propriétaire de l'IP", fetch_ip_rdap, (lookup_address,)),
            ("geo", "Hébergeur et localisation", fetch_geo, (lookup_address,)),
            ("shodan", "Ports et services observés", fetch_shodan, (lookup_address,)),
            ("dns_inverse", "DNS inverse", fetch_reverse_dns, (lookup_address,)),
            ("http", "Serveur web", fetch_http_headers,
             (ascii_host, lookup_address, scheme, port)),
            ("security_txt", "security.txt", fetch_security_txt,
             (ascii_host, lookup_address, scheme, port)),
        ])
        if scheme == "https":
            tasks.append(("tls", "Certificat TLS", fetch_certificate,
                          (ascii_host, lookup_address, port)))

    found, task_errors = _run_parallel(tasks)
    errors.extend(task_errors)

    result["ip_publique"] = found.get("ip_publique")
    result["dns_public"] = found.get("dns_public")
    result["dns_inverse"] = found.get("dns_inverse")
    result["sous_domaines"] = found.get("sous_domaines")
    result["wayback"] = found.get("wayback")
    result["hsts"] = found.get("hsts")
    result["shodan"] = found.get("shodan")
    result["security_txt"] = found.get("security_txt")
    result["http"] = found.get("http")
    result["tls"] = found.get("tls")
    result["geo"] = found.get("geo")
    result["courriel_avance"] = found.get("courriel_avance")
    result["mta_sts_politique"] = found.get("mta_sts_politique")
    result["urlscan"] = found.get("urlscan")
    mail_data = result.get("courriel_avance") or {}
    if result["mta_sts_politique"] is None and not mail_data.get("mta_sts"):
        errors[:] = [item for item in errors
                     if item.get("section") != "Politique MTA-STS"]

    domain_data = found.get("rdap_domaine")
    if domain_data:
        try:
            result["rdap_domaine"] = parse_domain_rdap(domain_data)
        except Exception as exc:
            errors.append({"section": "Propriétaire du domaine",
                           "message": _friendly_error(exc)})
    ip_data = found.get("rdap_ip")
    if ip_data:
        try:
            result["rdap_ip"] = parse_ip_rdap(ip_data)
        except Exception as exc:
            errors.append({"section": "Propriétaire de l'IP",
                           "message": _friendly_error(exc)})

    if isinstance(result["geo"], dict) and result["geo"].get("reverse") is None:
        result["geo"]["reverse"] = result["dns_inverse"]

    http_data = result.get("http") or {}
    if (result["tls"] is None and http_data.get("schema_final") == "https"
            and http_data.get("hote_final") and http_data.get("adresse_finale")):
        result["tls"] = _section(
            errors, "Certificat TLS", fetch_certificate,
            http_data["hote_final"], http_data["adresse_finale"],
            int(http_data.get("port_final") or 443))

    if http_data.get("hote_final") and http_data.get("adresse_finale"):
        final_args = (http_data["hote_final"], http_data["adresse_finale"],
                      http_data.get("schema_final") or scheme,
                      int(http_data.get("port_final") or port))
        found_extra, extra_errors = _run_parallel([
            ("page", "Contenu de la page", fetch_page, final_args),
            ("fichiers_publics", "Fichiers publics du site",
             fetch_public_files, final_args),
        ])
        errors.extend(extra_errors)
        result["page"] = found_extra.get("page")
        result["fichiers_publics"] = found_extra.get("fichiers_publics")

    if http_data.get("statut") is not None:
        result["score"] = security_score(result)
    return result


def _section(errors, label, function, *args):
    try:
        return function(*args)
    except Exception as exc:
        errors.append({"section": label, "message": _friendly_error(exc)})
        return None


# --------------------------------------------------------------------------
# Rapport lisible
# --------------------------------------------------------------------------

def _fmt_date(value) -> str:
    if not value:
        return "non communiqué"
    if isinstance(value, datetime):
        return value.strftime("%d/%m/%Y à %H:%M UTC")
    text = str(value).strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return parsed.strftime("%d/%m/%Y à %H:%M UTC")
    except ValueError:
        return text


def _join(values) -> str:
    return " ; ".join(str(item) for item in values) if values else "non communiqué"


def _add(lines, tag, text):
    lines.append((tag, text))
    return lines


def security_score(result: dict) -> dict:
    http_data = result.get("http") or {}
    headers = {name.lower(): value for name, value in http_data.get("entetes", [])}
    tls = result.get("tls") or {}
    dns_public = result.get("dns_public") or {}
    hsts = result.get("hsts") or {}
    mail = result.get("courriel_avance") or {}
    policy = result.get("mta_sts_politique") or {}
    has_domain = bool(result.get("domaine"))
    has_dns = bool(dns_public)
    https = (http_data.get("schema_final") or result.get("schema")) == "https"
    dmarc = dns_public.get("dmarc") or {}
    dmarc_policy = str(dmarc.get("politique") or "").lower()
    csp = headers.get("content-security-policy") or ""
    sts_mode = str(policy.get("mode") or "").lower()
    details: list[dict] = []

    def item(label: str, maximum: int, earned: int, note: str):
        details.append({"intitule": label, "max": maximum,
                        "points": earned, "note": note})

    item("HTTPS sur la destination finale", 10, 10 if https else 0,
         "chiffré" if https else "non chiffré")
    if https or tls:
        verified = bool(tls.get("verifie"))
        item("Certificat TLS vérifié", 20, 20 if verified else 0,
             "vérifié" if verified else "non vérifié")
    item("HSTS (en-tête)", 8, 8 if headers.get("strict-transport-security") else 0,
         "publié" if headers.get("strict-transport-security") else "absent")
    if has_domain and hsts:
        preloaded = str(hsts.get("statut") or "").lower() == "preloaded"
        item("HSTS préchargé (Chrome)", 4, 4 if preloaded else 0,
             "préchargé" if preloaded else "non trouvé")
    item("CSP (content-security-policy)", 10, 10 if csp else 0,
         "publiée" if csp else "absente")
    frame = bool(headers.get("x-frame-options")) or "frame-ancestors" in csp.lower()
    item("Protection anti-cadre", 5, 5 if frame else 0,
         "présente" if frame else "absente")
    item("X-Content-Type-Options", 5,
         5 if headers.get("x-content-type-options") else 0,
         "présent" if headers.get("x-content-type-options") else "absent")
    item("Referrer-Policy", 4, 4 if headers.get("referrer-policy") else 0,
         "publiée" if headers.get("referrer-policy") else "absente")
    item("Permissions-Policy", 4, 4 if headers.get("permissions-policy") else 0,
         "publiée" if headers.get("permissions-policy") else "absente")
    if has_domain and has_dns:
        item("SPF", 8, 8 if dns_public.get("spf") else 0,
             "publié" if dns_public.get("spf") else "absent")
        dmarc_points = 10 if dmarc_policy in {"reject", "quarantine"} else (
            5 if dmarc_policy == "none" else 0)
        item("DMARC", 10, dmarc_points,
             dmarc_policy or "absent")
        signed = bool(dns_public.get("dnssec"))
        item("DNSSEC", 6, 6 if signed else 0,
             "signé" if signed else "non signé")
        if mail and "mta_sts" not in (mail.get("indisponibles") or []):
            sts_points = 6 if sts_mode == "enforce" else (3 if sts_mode == "testing" else 0)
            item("MTA-STS", 6, sts_points, sts_mode or "absent")
    maximum = sum(item["max"] for item in details)
    earned = sum(item["points"] for item in details)
    note = round(100 * earned / maximum) if maximum else 0
    if note >= 80:
        level = "solide"
    elif note >= 60:
        level = "correct"
    elif note >= 40:
        level = "partiel"
    else:
        level = "faible"
    return {"note": note, "points": earned, "maximum": maximum,
            "niveau": level, "details": details}


def _summary_lines(result: dict) -> list[tuple[str, str]]:
    lines: list[tuple[str, str]] = []
    geo = result.get("geo") or {}
    tls = result.get("tls") or {}
    http_data = result.get("http") or {}
    chain = http_data.get("chaine") or []
    dns_public = result.get("dns_public") or {}
    shodan = result.get("shodan") or {}

    _add(lines, "text", f"Domaine : {result.get('domaine') or result.get('hote') or 'inconnu'}")
    _add(lines, "text", f"Adresse IP analysée : {result.get('ip_analyse') or 'aucune'}")
    provider = geo.get("org") or geo.get("isp") or "non communiqué"
    _add(lines, "text", f"Hébergeur : {provider}")
    if result.get("tls") or result.get("schema") == "https":
        if tls:
            _add(lines, "ok" if tls.get("verifie") else "danger",
                 "Certificat TLS : " + ("valide pour ce nom" if tls.get("verifie")
                                        else "NON valide ou non vérifiable"))
        else:
            _add(lines, "warning", "Certificat TLS : indisponible")
    email = []
    if dns_public.get("spf"):
        email.append("SPF")
    dmarc = dns_public.get("dmarc") or {}
    if dmarc:
        email.append("DMARC " + (dmarc.get("politique") or "sans politique"))
    _add(lines, "ok" if email else "warning",
         "Protection courriel : " + (" + ".join(email) if email else "aucune politique publiée"))
    if chain:
        _add(lines, "text", f"Destination finale : {chain[-1]['url']}")
    page = result.get("page") or {}
    if page.get("disponible") and page.get("titre"):
        _add(lines, "text", f"Titre de la page : {_short(page.get('titre'), 120)}")
    score = result.get("score") or {}
    if score:
        tag = "ok" if score.get("note", 0) >= 60 else "warning"
        _add(lines, tag, f"Configuration de sécurité : {score.get('note')}/100 — "
                         f"{score.get('niveau')} (indice local)")
    if shodan.get("disponible"):
        ports = shodan.get("ports") or []
        _add(lines, "text", "Ports déjà observés : "
             + (", ".join(str(item) for item in ports) if ports else "aucun"))
    return lines


def network_report_lines(result: dict) -> list[tuple[str, str]]:
    lines: list[tuple[str, str]] = []
    _add(lines, "heading", "RECHERCHE RÉSEAU RÉELLE")
    _add(lines, "text", f"Adresse examinée : {result.get('adresse', '')}")
    _add(lines, "muted", f"Effectuée le {result.get('horodatage', '')}.")
    _add(lines, "muted", "Sources : " + " ; ".join(SOURCES.values()) + ".")
    _add(lines, "muted", "Seuls le domaine et l'IP sont transmis aux annuaires ; "
                         "le chemin, les paramètres et l'ancre restent sur ce PC.")
    _add(lines, "muted", "Ces services ont vu le domaine ou l'IP demandés, et ton adresse IP.")
    _add(lines, "muted", "La page d'accueil est lue comme du texte : aucun script, formulaire "
                         "ou lien n'est exécuté pendant cette recherche.")
    _add(lines, "text", "")

    _add(lines, "heading", "EN BREF")
    lines.extend(_summary_lines(result))
    _add(lines, "text", "")

    dns = result.get("dns") or {}
    _add(lines, "heading", "ADRESSES IP")
    if dns:
        _add(lines, "text", f"IPv4 : {_join(dns.get('ipv4'))}")
        if dns.get("ipv6"):
            _add(lines, "text", f"IPv6 : {_join(dns.get('ipv6'))}")
        _add(lines, "text", f"Nom résolu : {dns.get('hote') or result.get('hote')}")
        _add(lines, "text", f"IP analysée en priorité : {result.get('ip_analyse') or 'aucune'}")
    else:
        _add(lines, "warning", "Résolution DNS indisponible.")
    _add(lines, "text", f"DNS inverse : {result.get('dns_inverse') or 'aucun nom publié'}")
    _add(lines, "text", f"IP publique de ta connexion : {result.get('ip_publique') or 'indisponible'}")
    _add(lines, "text", "")

    if result.get("domaine"):
        domain = result.get("rdap_domaine") or {}
        _add(lines, "heading", "NOM DE DOMAINE ET TITULAIRE")
        _add(lines, "text", f"Domaine : {result.get('domaine')}")
        _add(lines, "text", f"Nom enregistré : {domain.get('nom') or 'non communiqué'}")
        _add(lines, "text", f"Registrar : {domain.get('registrar') or 'non communiqué'}")
        _add(lines, "text", f"Titulaire : {domain.get('registrant') or 'non publié ou masqué'}")
        _add(lines, "text", f"Créé le : {_fmt_date(domain.get('enregistre'))}")
        _add(lines, "text", f"Expire le : {_fmt_date(domain.get('expire'))}")
        _add(lines, "text", f"Modifié le : {_fmt_date(domain.get('modifie'))}")
        _add(lines, "text", f"Serveurs DNS : {_join(domain.get('serveurs_dns'))}")
        _add(lines, "text", f"Statuts : {_join(domain.get('statuts'))}")
        if domain.get("emails"):
            _add(lines, "text", f"Contacts publics : {_join(domain.get('emails'))}")
        _add(lines, "muted", "Le titulaire est souvent masqué pour protéger la vie privée.")
        _add(lines, "text", "")

        dns_public = result.get("dns_public") or {}
        if dns_public:
            _add(lines, "heading", "CONFIGURATION DNS ET COURRIEL")
            signed = bool(dns_public.get("dnssec") or domain.get("dnssec"))
            _add(lines, "ok" if signed else "warning",
                 "DNSSEC : " + ("signé et validé" if signed else "non signé ou non validé"))
            nameservers = dns_public.get("ns") or domain.get("serveurs_dns") or []
            _add(lines, "text", f"Serveurs DNS : {_join(nameservers)}")
            mx = dns_public.get("mx") or []
            if not mx:
                _add(lines, "warning", "Courriel (MX) : aucun serveur publié.")
            elif any(item.get("serveur") in {".", ""} for item in mx):
                _add(lines, "text", "Courriel (MX) : aucun courriel accepté (MX nul).")
            else:
                _add(lines, "text", "Courriel (MX) : " + " ; ".join(
                    f"{item.get('priorite') if item.get('priorite') is not None else '?'} "
                    f"{item.get('serveur')}" for item in mx[:6]))
            spf = dns_public.get("spf")
            if spf:
                _add(lines, "ok", f"SPF : publié — {_short(spf)}")
            else:
                _add(lines, "warning", "SPF : aucun enregistrement publié.")
            dmarc = dns_public.get("dmarc")
            if dmarc:
                policy = (dmarc.get("politique") or "").lower()
                tag = "ok" if policy in {"reject", "quarantine"} else "warning"
                _add(lines, tag, f"DMARC : politique « {policy or 'absente'} » — {_short(dmarc.get('brut'))}")
                if policy == "none":
                    _add(lines, "muted", "Une politique « none » observe sans bloquer l'usurpation.")
            else:
                _add(lines, "warning", "DMARC : aucune politique publiée. "
                                       "Le domaine peut être usurpé dans des courriels.")
            caa = dns_public.get("caa") or []
            if caa:
                _add(lines, "text", "CAA (autorités de certificat autorisées) : " + " ; ".join(
                    f"{item.get('balise')} {item.get('valeur')}" for item in caa))
            else:
                _add(lines, "muted", "CAA : aucune restriction publiée sur les certificats.")
            soa = dns_public.get("soa") or {}
            if soa:
                _add(lines, "text", f"SOA : {soa.get('serveur') or '?'} — contact {soa.get('contact') or '?'}")
            if dns_public.get("txt"):
                _add(lines, "muted", f"TXT : {len(dns_public.get('txt'))} enregistrement(s) "
                                     "dont les jetons de vérification.")
            if dns_public.get("indisponibles"):
                _add(lines, "muted", "Types DNS sans réponse : "
                     + _join(dns_public.get("indisponibles")) + ".")
            _add(lines, "muted", "SPF et DMARC protègent le courriel ; leur absence ne prouve "
                                 "pas une fraude, leur présence ne prouve pas l'honnêteté.")
            _add(lines, "text", "")

        mail = result.get("courriel_avance") or {}
        policy = result.get("mta_sts_politique") or {}
        if mail:
            _add(lines, "heading", "PROTECTIONS COURRIEL AVANCÉES")
            missing = set(mail.get("indisponibles") or [])
            sts = mail.get("mta_sts") or {}
            if sts:
                _add(lines, "ok", "MTA-STS (enregistrement) : publié — identifiant "
                     + str(sts.get("id") or "non communiqué") + ".")
            elif "mta_sts" in missing:
                _add(lines, "warning", "MTA-STS (enregistrement) : non vérifiable, "
                                       "le DNS public n'a pas répondu.")
            else:
                _add(lines, "muted", "MTA-STS (enregistrement) : absent.")
            if policy:
                mode = str(policy.get("mode") or "").lower()
                tag = "ok" if mode == "enforce" else "warning"
                _add(lines, tag, f"Politique MTA-STS : mode « {mode} », durée "
                                  f"{policy.get('max_age') or 'non précisée'} seconde(s).")
                if policy.get("mx"):
                    _add(lines, "text", "Serveurs MX autorisés : "
                         + _join(policy.get("mx")) + ".")
                if mode == "testing":
                    _add(lines, "muted", "Mode « testing » : la politique n'est pas encore appliquée.")
            elif sts:
                _add(lines, "warning", "Enregistrement MTA-STS publié mais politique inaccessible : "
                                       "le mode annoncé n'est pas appliqué.")
            tls_rpt = mail.get("tls_rpt") or {}
            if tls_rpt:
                _add(lines, "ok", "TLS-RPT : rapports d'échec envoyés à "
                     + _join(tls_rpt.get("rapports")) + ".")
            elif "tls_rpt" in missing:
                _add(lines, "warning", "TLS-RPT : non vérifiable, le DNS public "
                                       "n'a pas répondu.")
            else:
                _add(lines, "muted", "TLS-RPT : aucun rapport d'échec TLS déclaré.")
            bimi = mail.get("bimi") or {}
            if bimi:
                details = []
                if bimi.get("logo"):
                    details.append("logo " + _short(bimi.get("logo"), 120))
                if bimi.get("autorite"):
                    details.append("autorité " + _short(bimi.get("autorite"), 120))
                _add(lines, "ok", "BIMI : déclaré" + (
                    " — " + " ; ".join(details) if details else "") + ".")
                _add(lines, "muted", "Un logo BIMI ne prouve pas qu'un message est authentique : "
                                     "il dépend aussi de DMARC et de l'autorité de certification.")
            elif "bimi" in missing:
                _add(lines, "warning", "BIMI : non vérifiable, le DNS public n'a pas répondu.")
            else:
                _add(lines, "muted", "BIMI : aucun logo de marque déclaré.")
            found = [item for item in mail.get("dkim") or [] if item.get("present")]
            tested = mail.get("selecteurs_testes") or 0
            if not mail.get("dkim_verifie"):
                _add(lines, "warning", "DKIM : non vérifiable, le DNS public n'a pas répondu.")
            elif found:
                summary = " ; ".join(
                    f"{item.get('selecteur')} ({item.get('type')}"
                    + (", clé révoquée" if item.get("revoquee") else "") + ")"
                    for item in found)
                tag = "warning" if any(item.get("revoquee") for item in found) else "ok"
                _add(lines, tag, f"DKIM : clé trouvée sur {len(found)} sélecteur(s) "
                                 f"courant(s) — {summary}.")
            else:
                _add(lines, "muted", f"DKIM : aucune clé trouvée sur les {tested} sélecteurs "
                                     "courants testés.")
            _add(lines, "muted", "Le sélecteur DKIM peut porter un nom quelconque : une absence "
                                 "sur ces sélecteurs ne prouve pas l'absence de DKIM.")
            _add(lines, "text", "")

        certs = result.get("sous_domaines") or {}
        if certs:
            _add(lines, "heading", "SOUS-DOMAINES PUBLIÉS DANS LES CERTIFICATS")
            _add(lines, "text", f"Noms distincts : {certs.get('total', 0)} — "
                                f"certificats recensés : {certs.get('emissions', 0)}")
            _add(lines, "text", f"Dernier certificat émis : {_fmt_date(certs.get('derniere'))}")
            names = certs.get("noms") or []
            for start in range(0, min(len(names), 40), 6):
                _add(lines, "muted", "  " + ", ".join(names[start:start + 6]))
            if certs.get("tronque"):
                _add(lines, "muted", f"… et {certs.get('total', 0) - len(names)} autres noms.")
            _add(lines, "muted", "Liste issue des certificats publics : un sous-domaine peut être "
                                 "ancien, abandonné ou hébergé ailleurs.")
            _add(lines, "text", "")

        history = result.get("wayback") or {}
        if history:
            _add(lines, "heading", "HISTORIQUE DU DOMAINE")
            if history.get("premiere") or history.get("derniere"):
                _add(lines, "text", f"Première copie archivée : {_fmt_date(history.get('premiere'))}")
                _add(lines, "text", f"Dernière copie archivée : {_fmt_date(history.get('derniere'))}")
            else:
                _add(lines, "warning", "Aucun instantané public trouvé : le site peut être "
                                       "neuf, exclu de l'archive ou bloquer l'archivage.")
            _add(lines, "muted", "L'archive peut être incomplète et ne prouve pas l'identité du site.")
            _add(lines, "text", "")

        scans = result.get("urlscan") or {}
        if scans:
            _add(lines, "heading", "RÉPUTATION PUBLIQUE (URLSCAN.IO)")
            total = scans.get("total") or 0
            examined = scans.get("analyses") or 0
            _add(lines, "text", f"Analyses publiques recensées : {total}"
                 + (f" — {examined} examinée(s)" if examined else ""))
            if scans.get("derniere"):
                _add(lines, "text", "Dernière analyse publique : "
                     + _fmt_date(scans.get("derniere")))
            age = scans.get("age_domaine")
            if isinstance(age, int):
                _add(lines, "text", f"Âge du domaine au dernier relevé : {age} jour(s)")
            if scans.get("pays"):
                _add(lines, "text", "Pays des analyses : " + " ; ".join(
                    f"{item['nom']} ({item['nombre']})" for item in scans["pays"]))
            if scans.get("serveurs"):
                _add(lines, "text", "Serveurs vus : " + " ; ".join(
                    f"{item['nom']} ({item['nombre']})" for item in scans["serveurs"]))
            if scans.get("adresses"):
                _add(lines, "text", f"Adresses IP distinctes : {scans.get('adresses')}")
            if scans.get("hors_domaine"):
                _add(lines, "warning", f"{scans.get('hors_domaine')} analyse(s) ont fini sur "
                                       "un autre domaine : vérifie où mène réellement le site.")
            if scans.get("titres"):
                _add(lines, "text", "Titres de page vus : "
                     + _short(_join(scans.get("titres")), 300))
            if not examined:
                _add(lines, "muted", "Aucune analyse publique trouvée : ce n'est pas un signe de "
                                     "fraude, le site peut simplement n'avoir jamais été soumis.")
            _add(lines, "muted", "Analyses envoyées par des internautes bénévoles : sans compte "
                                 "urlscan, le programme lit seulement leurs métadonnées et ne "
                                 "reprend aucun verdict.")
            _add(lines, "text", "")

    ip_data = result.get("rdap_ip") or {}
    _add(lines, "heading", "PROPRIÉTAIRE DE L'ADRESSE IP")
    if ip_data:
        _add(lines, "text", f"Réseau : {ip_data.get('nom') or 'non communiqué'}")
        _add(lines, "text", f"Plage : {ip_data.get('debut') or '?'} → {ip_data.get('fin') or '?'}")
        _add(lines, "text", f"Titulaire : {ip_data.get('titulaire') or 'non communiqué'}")
        _add(lines, "text", f"Pays déclaré : {ip_data.get('pays') or 'non communiqué'}")
        _add(lines, "text", f"Type d'allocation : {ip_data.get('type') or 'non communiqué'}")
        _add(lines, "text", f"Identifiant réseau : {ip_data.get('handle') or 'non communiqué'}")
        if ip_data.get("emails"):
            _add(lines, "text", f"Contacts publics : {_join(ip_data.get('emails'))}")
    else:
        _add(lines, "warning", "Propriétaire de l'IP indisponible.")
    _add(lines, "text", "")

    geo = result.get("geo") or {}
    _add(lines, "heading", "HÉBERGEUR ET LOCALISATION")
    if geo:
        place = " / ".join(str(item) for item in
                           (geo.get("country"), geo.get("regionName"), geo.get("city")) if item)
        _add(lines, "text", f"Lieu approximatif : {place or 'non communiqué'}")
        _add(lines, "text", f"Continent : {geo.get('continent') or 'non communiqué'}")
        _add(lines, "text", f"Fournisseur d'accès : {geo.get('isp') or 'non communiqué'}")
        _add(lines, "text", f"Organisation : {geo.get('org') or 'non communiqué'}")
        _add(lines, "text", f"Numéro de réseau (ASN) : {geo.get('as') or 'non communiqué'}")
        _add(lines, "text", f"Fuseau horaire : {geo.get('timezone') or 'non communiqué'}")
        flags = []
        if geo.get("hosting"):
            flags.append("serveur d'hébergement")
        if geo.get("proxy"):
            flags.append("proxy/VPN déclaré")
        if geo.get("mobile"):
            flags.append("réseau mobile")
        _add(lines, "text", f"Type de connexion : {_join(flags) if flags else 'standard'}")
        if geo.get("reverse"):
            _add(lines, "text", f"DNS inverse : {geo.get('reverse')}")
        _add(lines, "muted", "La localisation est approximative et peut être fausse.")
        if geo.get("chiffre") is False:
            _add(lines, "warning", "Source de secours interrogée en HTTP non chiffré : "
                                   "ces indices peuvent être altérés par le réseau.")
        else:
            _add(lines, "muted", f"Source : {geo.get('source') or 'ipwho.is (HTTPS)'}.")
    else:
        _add(lines, "warning", "Localisation indisponible.")
    _add(lines, "text", "")

    shodan = result.get("shodan") or {}
    _add(lines, "heading", "PORTS ET SERVICES OBSERVÉS")
    if shodan and shodan.get("disponible"):
        ports = shodan.get("ports") or []
        _add(lines, "text", "Ports déjà observés : "
             + (", ".join(str(item) for item in ports) if ports else "aucun"))
        if shodan.get("hostnames"):
            _add(lines, "text", "Noms associés : " + _join(shodan.get("hostnames")))
        if shodan.get("tags"):
            _add(lines, "text", "Étiquettes : " + _join(shodan.get("tags")))
        if shodan.get("vulns"):
            _add(lines, "danger", "Failles déjà signalées : " + _join(shodan.get("vulns")))
        _add(lines, "muted", "Relevé passif de Shodan, pas un scan : le programme n'a ouvert "
                             "aucun de ces ports et ne teste aucune faille.")
    elif shodan:
        _add(lines, "muted", "Aucune donnée publique pour cette adresse.")
    else:
        _add(lines, "warning", "Relevé des ports indisponible.")
    _add(lines, "text", "")

    http_data = result.get("http") or {}
    _add(lines, "heading", "SERVEUR WEB")
    if http_data:
        chain = http_data.get("chaine") or []
        if len(chain) > 1:
            _add(lines, "text", f"Redirections suivies : {len(chain) - 1}")
            for index, hop in enumerate(chain, 1):
                tag = "danger" if hop.get("tls_verifie") is False else "text"
                _add(lines, tag, f"{index}. HTTP {hop.get('statut')} — {hop.get('url')}")
            start = urlsplit(chain[0]["url"]).hostname
            end = urlsplit(chain[-1]["url"]).hostname
            if start and end and start != end:
                _add(lines, "warning", f"Le site change de domaine : « {start} » devient "
                                       f"« {end} ». Compare l'adresse finale avant de saisir "
                                       "quoi que ce soit.")
            for previous, following in zip(chain, chain[1:]):
                if (previous["url"].startswith("https://")
                        and following["url"].startswith("http://")):
                    _add(lines, "danger", "Redirection de HTTPS vers HTTP : la connexion "
                                          "finale n'est pas chiffrée.")
        elif chain:
            _add(lines, "muted", "Aucune redirection.")
        _add(lines, "text", f"Réponse HTTP : {http_data.get('statut')} {http_data.get('raison') or ''}".strip())
        headers = {name.lower(): value for name, value in http_data.get("entetes", [])}
        _add(lines, "text", f"Serveur : {headers.get('server') or 'non communiqué'}")
        _add(lines, "text", f"Type de contenu : {headers.get('content-type') or 'non communiqué'}")
        if headers.get("location"):
            _add(lines, "text", f"Redirection : {headers.get('location')}")
        present = [label for key, label in SECURITY_HEADERS if headers.get(key)]
        missing = [label for key, label in SECURITY_HEADERS if not headers.get(key)]
        _add(lines, "ok" if present else "warning",
             "En-têtes de sécurité présents : " + (_join(present) if present else "aucun"))
        if missing:
            _add(lines, "muted", "Non transmis : " + _join(missing) + ".")
        if http_data.get("tls_verifie") is False:
            _add(lines, "danger", "Connexion TLS non vérifiée : les en-têtes peuvent être falsifiés.")
        hsts = result.get("hsts") or {}
        if hsts:
            preloaded = str(hsts.get("statut") or "").lower() == "preloaded"
            _add(lines, "ok" if preloaded else "muted",
                 "HSTS préchargé (liste Chrome) : " + ("oui" if preloaded else "non trouvé"))
            if not preloaded:
                _add(lines, "muted", "L'API de préchargement peut être incomplète.")
        security = result.get("security_txt") or {}
        if security.get("present"):
            _add(lines, "ok", "security.txt : publié — contact "
                 + _join(security.get("contact")) + ".")
            if security.get("policy"):
                _add(lines, "text", f"Politique de sécurité : {_short(security.get('policy'))}")
            if security.get("expires"):
                _add(lines, "text", f"security.txt valable jusqu'au : {_short(security.get('expires'))}")
        elif security:
            _add(lines, "muted", "security.txt : absent ou illisible (ce n'est pas un signe de fraude).")
        extras = [(name, value) for name, value in http_data.get("entetes", [])
                  if name.lower() not in {key for key, _ in SECURITY_HEADERS}
                  and name.lower() not in {"server", "content-type", "location", "date"}]
        for name, value in extras[:8]:
            _add(lines, "muted", f"{name} : {value}")
    else:
        _add(lines, "warning", "En-têtes du serveur indisponibles.")
    _add(lines, "text", "")

    score = result.get("score") or {}
    if score:
        _add(lines, "heading", "SÉCURITÉ HTTP — NOTE LOCALE")
        note = score.get("note", 0)
        tag = "ok" if note >= 60 else ("warning" if note >= 40 else "danger")
        _add(lines, tag, f"Note : {note}/100 — {score.get('niveau')} "
                         f"({score.get('points')}/{score.get('maximum')} points applicables)")
        for item in score.get("details") or []:
            full = item.get("points") == item.get("max")
            _add(lines, "ok" if full else ("muted" if not item.get("points") else "warning"),
                 f"{item.get('intitule')} : {item.get('points')}/{item.get('max')} — "
                 f"{item.get('note')}")
        _add(lines, "muted", "Cette note ne mesure que des réglages techniques observés depuis "
                             "l'extérieur. Elle ne dit rien de l'honnêteté du site et peut être "
                             "imitée par un site frauduleux.")
        _add(lines, "text", "")

    page = result.get("page") or {}
    _add(lines, "heading", "CONTENU DE LA PAGE")
    if page.get("disponible"):
        _add(lines, "text", f"Titre : {_short(page.get('titre') or 'non communiqué', 160)}")
        _add(lines, "text", f"Langue déclarée : {page.get('langue') or 'non précisée'}")
        if page.get("description"):
            _add(lines, "text", f"Description : {_short(page.get('description'), 200)}")
        if page.get("generateur"):
            _add(lines, "text", f"Générateur déclaré : {page.get('generateur')}")
        _add(lines, "text", f"Mots visibles : environ {page.get('mots', 0)}")
        champs = []
        if page.get("mot_de_passe"):
            champs.append("champ de mot de passe")
        if page.get("champs_caches"):
            champs.append(f"{page.get('champs_caches')} champ(s) caché(s)")
        _add(lines, "text", f"Formulaires : {page.get('formulaires', 0)}"
             + (" — " + ", ".join(champs) if champs else ""))
        if page.get("actions"):
            _add(lines, "muted", "Destination des formulaires : "
                 + _join(page.get("actions")))
        _add(lines, "text", f"Scripts : {page.get('scripts', 0)} dont "
                            f"{page.get('scripts_inline', 0)} intégré(s)")
        if page.get("script_domaines"):
            _add(lines, "text", "Domaines des scripts : "
                 + _join(page.get("script_domaines")))
        _add(lines, "text", f"Images : {page.get('images', 0)}"
             + (f" — {page.get('images_sans_alt')} sans description"
                if page.get("images_sans_alt") else ""))
        _add(lines, "text", f"Liens : {page.get('liens', 0)} — "
                            f"iframes : {page.get('iframes', 0)}")
        if page.get("liens_domaines"):
            _add(lines, "text", "Domaines liés : " + _join(page.get("liens_domaines")))
        signals = []
        if page.get("javascript_liens"):
            signals.append(f"{page.get('javascript_liens')} lien(s) javascript:")
        if page.get("gestionnaires_inline"):
            signals.append(f"{page.get('gestionnaires_inline')} gestionnaire(s) "
                           "d'événement intégré(s)")
        marks = page.get("signaux") or {}
        if marks.get("eval"):
            signals.append("eval()")
        if marks.get("fromcharcode"):
            signals.append("String.fromCharCode")
        if marks.get("document_ecrit"):
            signals.append("document.write")
        if marks.get("base64_long"):
            signals.append("long bloc base64")
        if page.get("refresh"):
            signals.append("rafraîchissement automatique")
        if signals:
            _add(lines, "warning", "À regarder : " + _join(signals) + ".")
        if page.get("target_blank_sans_noopener"):
            _add(lines, "muted", f"{page.get('target_blank_sans_noopener')} lien(s) ouvert(s) "
                                 "dans un nouvel onglet sans protection noopener.")
        _add(lines, "muted", "Page lue sans exécuter aucun script, sans remplir aucun formulaire "
                             "et sans ouvrir aucun lien. Ces indices ne disent pas si la page "
                             "est honnête.")
    elif page:
        _add(lines, "muted", f"Page non analysée (réponse {page.get('statut')} ou contenu "
                             "qui n'est pas du HTML).")
    else:
        _add(lines, "warning", "Contenu de la page indisponible.")
    _add(lines, "text", "")

    files = result.get("fichiers_publics") or {}
    _add(lines, "heading", "FICHIERS PUBLICS")
    if files:
        robots = files.get("robots") or {}
        if robots.get("present"):
            _add(lines, "text", f"robots.txt : publié — {robots.get('directives', 0)} "
                                f"directive(s), {robots.get('agents', 0)} groupe(s) d'agent(s)")
            if robots.get("bloque_tout"):
                _add(lines, "warning", "robots.txt demande de ne pas explorer tout le site.")
            if robots.get("sitemaps"):
                _add(lines, "text", "Sitemaps déclarés : "
                     + _join(robots.get("sitemaps")))
            if robots.get("interdits"):
                _add(lines, "muted", "Chemins interdits : "
                     + _short(_join(robots.get("interdits")), 240))
        else:
            _add(lines, "muted", "robots.txt : absent (réponse "
                 + str(robots.get("statut") or "inconnue")
                 + "). Ce n'est pas un signe de fraude.")
        sitemap = files.get("sitemap") or {}
        if sitemap.get("present"):
            kind = "index de sitemaps" if sitemap.get("index") else "liste d'adresses"
            _add(lines, "text", f"sitemap.xml : publié — {kind}, "
                                f"{sitemap.get('adresses', 0)} adresse(s)")
            if sitemap.get("echantillon"):
                _add(lines, "muted", "  " + _short(" ; ".join(sitemap.get("echantillon")), 240))
        else:
            _add(lines, "muted", "sitemap.xml : absent ou illisible.")
        _add(lines, "muted", "robots.txt et sitemap.xml sont déclaratifs : ils peuvent être "
                             "incomplets, obsolètes ou imités.")
    else:
        _add(lines, "warning", "Fichiers publics indisponibles.")
    _add(lines, "text", "")

    if result.get("schema") == "https" or result.get("tls"):
        tls = result.get("tls") or {}
        _add(lines, "heading", "CERTIFICAT TLS")
        if result.get("schema") != "https":
            _add(lines, "muted", "Certificat du site final, atteint après redirection HTTPS.")
        if tls:
            if tls.get("verifie"):
                _add(lines, "ok", "Certificat vérifié pour ce nom d'hôte.")
            else:
                _add(lines, "danger",
                     "Certificat NON valide ou non vérifiable : " + (tls.get("erreur") or "raison inconnue"))
            _add(lines, "text", f"Délivré à : {tls.get('sujet') or 'non communiqué'}")
            _add(lines, "text", f"Délivré par : {tls.get('emetteur') or 'non communiqué'}")
            _add(lines, "text", f"Valide du {_fmt_date(tls.get('debut'))} au {_fmt_date(tls.get('fin'))}")
            days = tls.get("jours_restants")
            if isinstance(days, int):
                tag = "ok" if days > 15 else "warning"
                _add(lines, tag, f"Jours restants : {days}")
            if tls.get("sans"):
                _add(lines, "text", "Noms couverts : " + _short(_join(tls.get("sans")), 300))
            if tls.get("version_tls"):
                _add(lines, "text", f"Protocole : {tls.get('version_tls')} — chiffrement : "
                                    f"{tls.get('chiffrement') or 'non communiqué'}")
            chain = tls.get("chaine") or []
            if chain:
                _add(lines, "text", f"Chaîne de confiance : {len(chain)} certificat(s)")
                for index, item in enumerate(chain[:5], 1):
                    role = ("feuille" if index == 1 else
                            "racine" if index == len(chain) else "intermédiaire")
                    _add(lines, "muted", f"{index}. {role} : {item.get('sujet') or '?'} "
                                         f"— émis par {item.get('emetteur') or '?'}")
        else:
            _add(lines, "warning", "Certificat indisponible.")
        _add(lines, "text", "")

    _add(lines, "heading", "CE QUE CETTE RECHERCHE NE PROUVE PAS")
    _add(lines, "warning",
         "Un certificat valide, un propriétaire identifié et un serveur localisé "
         "ne prouvent pas que le site est honnête. Un site frauduleux peut "
         "utiliser un vrai certificat et un hébergement banal.")
    _add(lines, "warning",
         "Une liste de sous-domaines, un historique d'archive ou un fichier "
         "security.txt peuvent être imités ou anciens : ils ne garantissent pas "
         "l'identité de l'exploitant.")
    _add(lines, "warning",
         "Les ports affichés proviennent d'un relevé passif et incomplet ; "
         "SPF/DMARC absents ne prouvent pas une fraude, présents ne prouvent pas "
         "l'honnêteté.")
    _add(lines, "warning",
         "Le contenu de la page, ses formulaires et ses scripts peuvent être copiés "
         "à l'identique : ils ne prouvent pas qui exploite réellement le site.")
    _add(lines, "warning",
         "La note de sécurité locale et les analyses publiques urlscan sont des "
         "indices de configuration, pas des garanties : un site frauduleux peut "
         "obtenir une bonne note ou ne jamais avoir été analysé.")
    _add(lines, "warning",
         "Ne saisis jamais de mot de passe, de numéro de carte ou de code reçu "
         "par SMS sur un lien douteux, même si ces informations semblent correctes.")
    if result.get("erreurs"):
        _add(lines, "text", "")
        _add(lines, "heading", "INFORMATIONS INDISPONIBLES")
        for error in result["erreurs"]:
            _add(lines, "warning", f"{error['section']} : {error['message']}")
    return lines


def network_report_text(result: dict) -> str:
    return "\n".join(text for _tag, text in network_report_lines(result))
