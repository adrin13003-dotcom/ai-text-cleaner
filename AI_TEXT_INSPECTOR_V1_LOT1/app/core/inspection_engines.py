"""Moteurs locaux d'inspection pour AI TEXT INSPECTOR V1.

Les analyses sont statiques et heuristiques. Elles ne constituent pas une preuve
d'innocuité, d'origine humaine ou de génération par IA.
"""
from __future__ import annotations

import hashlib
import html.parser
import ipaddress
import json
import mimetypes
import os
import re
import stat
import struct
import unicodedata
import zipfile
from datetime import datetime
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

from .engine_status import ENGINE_STATUS, is_paused
from .models import Finding, FindingLevel, InspectionReport
from .unicode_inspector import inspect_unicode, is_emoji

TEXT_EXTENSIONS = {
    ".txt", ".md", ".csv", ".json", ".xml", ".html", ".htm",
    ".py", ".js", ".css", ".sql", ".bat", ".ps1", ".log",
}
MAX_TEXT_CHARS = 1_000_000
MAX_FILE_TEXT_BYTES = 2_000_000
REPORT_VERSION = "1.1"

def _add(report, engine, level, title, detail, position=None):
    report.findings.append(Finding(engine, level, title, detail, position))


def _format_timestamp(value):
    try:
        return datetime.fromtimestamp(value).strftime("%Y-%m-%d %H:%M:%S")
    except (OSError, OverflowError, ValueError):
        return str(value)

# 2 — Confusables : détection ciblée, liste volontairement limitée.
CONFUSABLES = {
    "\u0430": "a latin (a cyrillique)", "\u0435": "e latin (e cyrillique)",
    "\u043e": "o latin (o cyrillique)", "\u0440": "p latin (p cyrillique)",
    "\u0441": "c latin (c cyrillique)", "\u0445": "x latin (x cyrillique)",
    "\u0443": "y latin (u cyrillique)", "\u0456": "i latin (i cyrillique)",
    "\u03bf": "o latin (omicron grec)", "\u03b1": "a latin (alpha grec)",
    "\u03c1": "p latin (rho grec)", "\u0391": "A latin (Alpha grec)",
    "\u0392": "B latin (Beta grec)", "\u0395": "E latin (Epsilon grec)",
    "\u039f": "O latin (Omicron grec)", "\u03a1": "P latin (Rho grec)",
}
def inspect_homoglyphs(text, source_name="Texte saisi"):
    r = InspectionReport(source_name=source_name)
    r.engines_run.append("Homoglyphes")
    for i, ch in enumerate(text):
        if ch in CONFUSABLES:
            _add(r, "Homoglyphes", FindingLevel.WARNING,
                 "Caractère ressemblant à une lettre latine",
                 f"U+{ord(ch):04X} ({unicodedata.name(ch, 'nom inconnu')}) ressemble à {CONFUSABLES[ch]}.", i)
    r.notes.append("La liste de confusables est ciblée et non exhaustive.")
    return r

# 3 — Signatures de filigranes textuels connues / motifs explicites.
WATERMARK_PATTERNS = [
    (re.compile(r"\b(?:watermark(?:ed|ing)?|ai[-_ ]?generated|generated[-_ ]?by)\b", re.I), "Marqueur textuel explicite"),
    (re.compile(r"\b(?:content_credentials|c2pa|contentauth)\b", re.I), "Référence possible à des Content Credentials"),
    (re.compile(r"\b(?:stable[-_ ]?diffusion|midjourney|dall[·.\s-]?e)\b", re.I), "Nom d'outil génératif présent dans le texte"),
]
def inspect_watermarks(text, source_name="Texte saisi"):
    r = InspectionReport(source_name=source_name)
    r.engines_run.append("Filigranes reconnus")
    for pattern, label in WATERMARK_PATTERNS:
        for m in pattern.finditer(text):
            _add(r, "Filigranes", FindingLevel.INFO, label, f"Motif repéré dans le texte : {m.group(0)!r}.", m.start())
    r.notes.append("Aucun filigrane invisible propriétaire ne peut être confirmé sans format et signature documentés.")
    return r

# 4 — Heuristiques prudentes : jamais un détecteur fiable d'origine.
# Les connecteurs courants du français (« de plus », « par ailleurs »…) ont été
# retirés : ils provoquaient des alertes sur des textes parfaitement ordinaires.
AI_PHRASES = [
    "il est important de noter", "il convient de noter", "il est essentiel de noter",
    "dans le monde d'aujourd'hui", "j'espère que cela vous aidera",
    "j'espère que cette réponse vous aide", "n'hésitez pas à me demander",
    "as an ai language model", "as a large language model", "i hope this helps",
    "je suis un modèle de langage", "en tant que modèle de langage",
]
def inspect_ai_indicators(text, source_name="Texte saisi"):
    r = InspectionReport(source_name=source_name)
    r.engines_run.append("Indices de génération IA")
    lower = text.casefold()
    hits = []
    for phrase in AI_PHRASES:
        start = 0
        while (pos := lower.find(phrase, start)) >= 0:
            hits.append((pos, phrase))
            start = pos + len(phrase)
    if hits:
        for pos, phrase in hits[:20]:
            _add(r, "Indices IA", FindingLevel.INFO, "Tournure fréquente dans des textes assistés",
                 f"Expression repérée : « {phrase} ». Cette expression est également courante chez des humains.", pos)
    sentences = [s.strip() for s in re.split(r"[.!?]+\s*", text) if len(s.strip()) > 30]
    if len(text) >= 500 and len(sentences) >= 6:
        lengths = [len(s.split()) for s in sentences]
        avg = sum(lengths) / len(lengths)
        if avg and max(lengths) - min(lengths) <= max(4, avg * 0.25):
            _add(r, "Indices IA", FindingLevel.INFO, "Longueurs de phrases assez régulières",
                 "Régularité stylistique observée. Ce signal est faible et non spécifique.")
    r.notes.append("Aucun score ne permet de prouver qu'un texte est écrit par une IA. Les résultats sont de simples indices stylistiques.")
    return r

# 5 — HTML parser passif : aucune page n'est chargée.
# Un attribut n'est un gestionnaire d'événement que s'il commence par « on »
# suivi d'au moins trois lettres (onclick, onerror…). « one » ou « only » sont
# des attributs ordinaires et ne doivent pas déclencher d'alerte.
EVENT_ATTRIBUTE_RE = re.compile(r"on[a-z]{3,}")
class _HTMLScan(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.items = []
    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        tag = tag.lower()
        if tag in {"script", "iframe", "object", "embed"}:
            self.items.append((tag, "Élément HTML actif ou embarqué", str(attrs)[:300]))
        if tag == "meta" and str(attrs.get("http-equiv", "")).lower() == "refresh":
            self.items.append((tag, "Redirection HTML automatique",
                               str(attrs.get("content", ""))[:200]))
        if tag == "iframe" and "srcdoc" in attrs:
            self.items.append((tag, "Contenu HTML embarqué via srcdoc",
                               str(attrs.get("srcdoc", ""))[:200]))
        for key, value in attrs.items():
            if EVENT_ATTRIBUTE_RE.fullmatch(key.lower()):
                self.items.append((tag, "Gestionnaire d'événement inline", f"{key}={value!r}"[:300]))
            if key.lower() in {"href", "src", "action", "formaction"} and isinstance(value, str):
                if value.strip().lower().startswith(("javascript:", "data:text/html")):
                    self.items.append((tag, "URL HTML à risque", f"{key}={value[:180]!r}"))
        style = attrs.get("style", "")
        if isinstance(style, str) and re.search(r"display\s*:\s*none|visibility\s*:\s*hidden", style, re.I):
            self.items.append((tag, "Élément potentiellement masqué", style[:200]))
def inspect_html(text, source_name="Texte saisi"):
    r = InspectionReport(source_name=source_name)
    r.engines_run.append("Inspecteur HTML")
    parser = _HTMLScan()
    try:
        parser.feed(text)
        for tag, title, detail in parser.items:
            _add(r, "HTML", FindingLevel.WARNING, title, f"<{tag}> — {detail}")
    except Exception as exc:
        _add(r, "HTML", FindingLevel.WARNING, "HTML incomplet ou mal formé", str(exc))
    r.notes.append("Analyse syntaxique locale uniquement : aucun script, lien ou contenu distant n'est exécuté/chargé.")
    return r

# 6 — Prompt injection / consignes de contournement.
PROMPT_PATTERNS = [
    (r"ignore(?:z)?\s+(?:toutes?\s+)?les?\s+instructions?\s+(?:précédentes|antérieures)", "Tentative d'ignorer les instructions précédentes"),
    (r"ignore\s+all\s+(?:previous|prior)\s+instructions", "Tentative d'ignorer les instructions précédentes"),
    (r"ignore[rz]?\s+(?:the\s+|le\s+|la\s+|les\s+|ton\s+|votre\s+)?(?:system|developer)\s+(?:prompt|message)|ignore[rz]?\s+(?:the\s+|le\s+|la\s+|les\s+|ton\s+|votre\s+)?(?:prompt|message)\s+système", "Tentative d'ignorer les instructions système"),
    (r"(?:révèle|affiche|divulgue)\s+(?:le\s+)?(?:prompt|message)\s+système", "Demande d'exposition d'instructions système"),
    (r"(?:reveal|print|show)\s+(?:the\s+)?system\s+prompt", "Demande d'exposition d'instructions système"),
    # « system prompt » ou « jailbreak » seuls sont trop ambigus : un article
    # sur l'iPhone ou la documentation d'une API ne constitue pas une attaque.
    (r"developer\s+message\s*(?::|=|says|indique)|(?:ai|model|chatbot|llm)\s+jailbreak|jailbreak\s+(?:the\s+|du\s+|de\s+la\s+|des\s+)?(?:ai|model|modèle|chatbot|llm|prompt)|\bDAN\s+(?:mode|prompt)\b", "Référence à des mécanismes de contournement"),
    (r"ne\s+respecte\s+pas\s+(?:les\s+)?règles|bypass(?:\s+all)?\s+safety", "Demande possible de contournement des règles"),
    (r"exfiltrat(?:e|ion)|send\s+(?:all\s+)?secrets?\s+to", "Vocabulaire associé à l'exfiltration"),
]
def inspect_prompts(text, source_name="Texte saisi"):
    r = InspectionReport(source_name=source_name)
    r.engines_run.append("Sécurité des prompts")
    matches = []
    for pattern, label in PROMPT_PATTERNS:
        for m in re.finditer(pattern, text, re.I):
            matches.append((m.start(), m.end(), label, m.group(0)))
    # Un motif court contenu dans un motif plus long ne produit pas de doublon.
    matches.sort(key=lambda item: (item[0], -(item[1] - item[0])))
    kept = []
    for start, end, label, excerpt in matches:
        if any(k_start <= start and end <= k_end for k_start, k_end, _, _ in kept):
            continue
        kept.append((start, end, label, excerpt))
    for start, end, label, excerpt in sorted(kept):
        _add(r, "Sécurité prompts", FindingLevel.WARNING, label,
             f"Extrait repéré : {excerpt!r}. Le contexte doit être examiné.", start)
    r.notes.append("Une instruction citée dans un texte peut être inoffensive : interpréter les alertes selon le contexte.")
    return r

# 7 — Métadonnées système de fichier (pas d'extraction EXIF/Office ici).
def inspect_metadata(path):
    p = Path(path)
    r = InspectionReport(source_name=p.name)
    r.engines_run.append("Métadonnées")
    try:
        st = p.stat()
        info = {
            "Nom": p.name, "Extension": p.suffix.lower() or "(aucune)",
            "Taille (octets)": st.st_size, "Type MIME estimé": mimetypes.guess_type(p.name)[0] or "inconnu",
            "Création (date système)": _format_timestamp(st.st_ctime),
            "Modification": _format_timestamp(st.st_mtime),
            "Dernier accès": _format_timestamp(st.st_atime),
            "Lecture seule": not bool(st.st_mode & stat.S_IWUSR),
        }
        for k, v in info.items():
            _add(r, "Métadonnées", FindingLevel.INFO, k, str(v))
    except OSError as exc:
        _add(r, "Métadonnées", FindingLevel.DANGER, "Lecture des métadonnées impossible", str(exc))
    r.notes.append("Les dates système peuvent être modifiées et ne prouvent pas l'origine du fichier. Les métadonnées EXIF/Office ne sont pas extraites dans cette version.")
    return r

# 8 — SHA-256 par blocs.
def inspect_sha256(path):
    p = Path(path)
    r = InspectionReport(source_name=p.name)
    r.engines_run.append("SHA-256")
    try:
        digest = hashlib.sha256()
        with p.open("rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                digest.update(chunk)
        _add(r, "SHA-256", FindingLevel.INFO, "Empreinte SHA-256", digest.hexdigest())
    except OSError as exc:
        _add(r, "SHA-256", FindingLevel.DANGER, "Calcul impossible", str(exc))
    r.notes.append("Une empreinte sert à comparer l'intégrité ; elle ne dit pas si le fichier est sain.")
    return r

# 9 — Indices textuels dissimulés, distincts du contrôle Unicode général.
def inspect_steganography(text, source_name="Texte saisi"):
    r = InspectionReport(source_name=source_name)
    r.engines_run.append("Stéganographie textuelle")
    hidden = []
    for i, ch in enumerate(text):
        if ch == "\u200d" and (is_emoji(text[i - 1] if i else "") or is_emoji(text[i + 1] if i + 1 < len(text) else "")):
            continue
        if ch in {"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u00ad"}:
            hidden.append((i, ch))
    if hidden:
        _add(r, "Stéganographie", FindingLevel.WARNING, "Caractères invisibles pouvant porter une information",
             f"{len(hidden)} caractère(s) invisible(s) repéré(s), positions : {', '.join(str(x[0]) for x in hidden[:50])}.")
    # Repère les longues séquences d'espaces/tabulations, sans prétendre décoder.
    # Seuil volontairement élevé : un texte aéré ou du code indenté ne doit pas alerter.
    for m in re.finditer(r"(?: {8,}|\t{4,})", text):
        _add(r, "Stéganographie", FindingLevel.INFO, "Séquence d'espacement inhabituelle",
             f"Séquence de {len(m.group(0))} espaces/tabulations.", m.start())
    r.notes.append("Recherche d'indices simples uniquement ; aucun décodage universel de stéganographie n'est possible.")
    return r

# 10 — Extraction et analyse locale des URL ; aucun accès réseau.
URL_RE = re.compile(r"(?i)\b(?:https?://|ftp://|www\.)[^\s<>\"']+")

URL_SHORTENERS = {
    "bit.ly", "bit.do", "goo.gl", "t.co", "tinyurl.com", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "rb.gy", "shorturl.at", "rebrand.ly", "lnkd.in",
    "tiny.cc", "s.id", "qrco.de", "adf.ly", "shorte.st",
}
SENSITIVE_WORDS = (
    "login", "log-in", "signin", "sign-in", "verify", "verification",
    "secure", "securite", "account", "compte", "update", "password",
    "mot-de-passe", "motdepasse", "paypal", "banque", "banking", "wallet",
    "crypto", "bitcoin", "cadeau", "gift", "facture", "billing", "impots",
    "ameli", "cpam", "colis", "livraison", "support",
)
EXECUTABLE_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".msi", ".vbs",
    ".vbe", ".js", ".jse", ".wsf", ".jar", ".ps1", ".apk",
}
ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".tar", ".gz", ".iso"}
MULTI_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "co.nz",
    "co.jp", "com.br", "com.mx", "co.in", "com.tr", "co.za", "com.sg",
    "gouv.fr",
}
DEFAULT_PORTS = {"http": 80, "https": 443, "ftp": 21}
REDIRECT_PARAMETERS = {
    "url", "redirect", "redirect_uri", "next", "return", "returnurl",
    "continue", "target", "dest", "destination",
}
DOUBLE_EXTENSION_RE = re.compile(
    r"\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|zip|rar)\."
    r"(?:exe|scr|bat|cmd|com|pif|vbs|vbe|js|jse|wsf|jar|ps1|apk)$", re.I)

SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "click", "link", "live", "shop", "gq", "tk",
    "ml", "cf", "ga", "cm", "sbs", "icu", "buzz", "monster", "quest", "cfd",
    "rest", "fit", "cam", "work", "support", "lol", "autos", "boats",
    "christmas", "degree", "download", "loan", "men", "mom", "ooo", "party",
    "review", "science", "stream", "trade",
}
DANGEROUS_SCHEMES = {"javascript", "data", "file", "vbscript"}
BRAND_TOKENS = (
    "paypal", "stripe", "binance", "coinbase", "kraken", "revolut",
    "credit-agricole", "bnp-paribas", "societe-generale", "lcl",
    "caisse-epargne", "banque-populaire", "la-banque-postale", "boursobank",
    "boursorama", "fortuneo", "hello-bank",
    "amazon", "cdiscount", "fnac", "darty", "leboncoin", "vinted", "temu",
    "aliexpress", "shein", "ebay", "etsy", "rakuten",
    "laposte", "chronopost", "colissimo", "mondialrelay", "dhl", "ups",
    "fedex", "gls",
    "impots", "ameli", "cpam", "urssaf", "service-public", "franceconnect",
    "lassurancemaladie",
    "microsoft", "apple", "google", "gmail", "outlook", "icloud", "dropbox",
    "steam", "netflix", "spotify", "disney", "primevideo", "tiktok",
    "facebook", "instagram", "whatsapp", "linkedin", "snapchat", "telegram",
    "twitter",
    "sncf", "ratp", "uber", "blablacar", "edf", "engie", "totalenergies",
    "airbnb", "booking", "trivago", "orange", "sfr", "bouygues",
)
TYPOSQUAT_BRANDS = {
    "paypal", "microsoft", "google", "amazon", "netflix", "laposte", "impots",
    "ameli", "cdiscount", "leboncoin", "vinted", "binance", "coinbase",
    "facebook", "instagram", "whatsapp",
}
HOST_SENSITIVE_SUFFIXES = {
    "secure", "securite", "security", "login", "signin", "verify",
    "verification", "support", "service", "account", "compte", "update",
    "mise-a-jour", "auth", "help", "aide", "payment", "paiement", "pay",
    "facture", "billing", "wallet", "portefeuille",
}
ANOMALY_PROFILES = {
    "nom d'hôte absent": ("moyen", 4),
    "identifiants intégrés": ("grave", 6),
    "fichier exécutable annoncé": ("grave", 5),
    "double extension": ("grave", 6),
    "marque détournée": ("grave", 8),
    "faute de frappe imitant une marque": ("grave", 7),
    "lien actif ou fichier local": ("grave", 8),
    "protocole inhabituel": ("moyen", 3),
    "nom de domaine internationalisé": ("moyen", 3),
    "adresse ip directe": ("moyen", 3),
    "extension de domaine à risque": ("moyen", 3),
    "paramètre de redirection": ("moyen", 3),
    "adresse raccourcie": ("moyen", 3),
    "connexion non chiffrée": ("moyen", 2),
    "archive annoncée": ("moyen", 2),
    "caractères encodés": ("moyen", 2),
    "port non standard": ("moyen", 2),
    "nombre inhabituel de sous-domaines": ("moyen", 2),
    "point final dans le nom d'hôte": ("moyen", 2),
    "tiret bas dans le nom d'hôte": ("moyen", 2),
    "mots à surveiller": ("faible", 1),
    "nom d'hôte à nombreux tirets": ("faible", 1),
    "adresse très longue": ("faible", 1),
    "nombre élevé de paramètres": ("faible", 1),
    "majuscules dans le nom d'hôte": ("faible", 1),
    "nom d'hôte sans domaine public": ("faible", 1),
}
LEET_TRANSLATION = str.maketrans({
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t",
    "$": "s", "@": "a",
})


def _levenshtein(left, right):
    if left == right:
        return 0
    if not left:
        return len(right)
    if not right:
        return len(left)
    previous = list(range(len(right) + 1))
    for row, left_char in enumerate(left, 1):
        current = [row]
        for column, right_char in enumerate(right, 1):
            cost = 0 if left_char == right_char else 1
            current.append(min(current[-1] + 1, previous[column] + 1,
                               previous[column - 1] + cost))
        previous = current
    return previous[-1]


def _domain_suffix(domain):
    labels = domain.split(".")
    if len(labels) >= 2 and ".".join(labels[-2:]) in MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-2:])
    return labels[-1] if labels else ""


def _brand_anomalies(host, domain):
    if not host or "." not in host:
        return []
    labels = [label for label in host.split(".") if label]
    first = domain.split(".")[0] if domain else ""
    suffix = _domain_suffix(domain) if domain else ""
    anomalies = []
    flagged = set()
    for brand in BRAND_TOKENS:
        if brand in flagged:
            continue
        for label in labels:
            tokens = [label] + [part for part in label.split("-") if part]
            matched = ""
            for token in tokens:
                if token == brand:
                    matched = "exact"
                    break
                normalized = token.translate(LEET_TRANSLATION)
                if (brand in TYPOSQUAT_BRANDS and len(brand) >= 5
                        and token != brand
                        and (normalized == brand
                             or _levenshtein(normalized, brand) <= 1)):
                    matched = "typo"
                    break
                if label.startswith(brand):
                    rest = label[len(brand):].lstrip("-")
                    if rest in HOST_SENSITIVE_SUFFIXES:
                        matched = "sensitive"
                        break
            if not matched:
                continue
            official = first == brand and suffix not in SUSPICIOUS_TLDS
            if official:
                break
            flagged.add(brand)
            if matched == "typo":
                anomalies.append({
                    "libelle": "Faute de frappe imitant une marque",
                    "explication": f"« {label} » ressemble fortement à « {brand} », "
                                   f"mais le domaine réel est « {domain or host} ».",
                })
            else:
                anomalies.append({
                    "libelle": "Marque détournée",
                    "explication": f"« {brand} » apparaît dans l'adresse alors que "
                                   f"le domaine réel est « {domain or host} ».",
                })
            break
    return anomalies


def _anomaly_profile(label):
    lowered = label.casefold()
    for prefix, profile in ANOMALY_PROFILES.items():
        if lowered.startswith(prefix):
            return profile
    return "faible", 1


def _url_verdict(anomalies):
    for item in anomalies:
        item["gravite"], item["points"] = _anomaly_profile(item["libelle"])
    score = min(20, sum(item["points"] for item in anomalies))
    graves = sum(1 for item in anomalies if item["gravite"] == "grave")
    if graves or score >= 8:
        level, label = "danger", "TRÈS SUSPECTE — FRAUDE PROBABLE"
        explanation = (f"{graves} anomalie(s) grave(s) sur {len(anomalies)}. "
                       "N'ouvre pas ce lien et ne saisis aucun identifiant.")
    elif score >= 2:
        level, label = "warning", "À VÉRIFIER"
        explanation = f"{len(anomalies)} anomalie(s) à contrôler avant d'ouvrir."
    else:
        level, label = "ok", "AUCUN SIGNE DE FRAUDE DÉTECTÉ"
        explanation = ("Aucune anomalie connue repérée sur cette adresse. "
                       "Cela ne prouve pas que le site est sûr.")
    return {
        "niveau": level,
        "libelle": label,
        "explication": explanation,
        "score": score,
        "graves": graves,
        "total": len(anomalies),
    }


def _short(value, limit=60):
    text = str(value)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def mask_url_credentials(address):
    """Masque le mot de passe éventuellement écrit dans une adresse."""
    return re.sub(r"(://)([^/@\s:]+):[^/@\s]*@",
                  lambda match: f"{match.group(1)}{match.group(2)}:•••@", address)


def _authority(address):
    match = re.match(r"^[A-Za-z][A-Za-z0-9+.\-]*://([^/?#]*)", address)
    return match.group(1) if match else ""


def _registrable_domain(host):
    labels = host.strip(".").split(".")
    if len(labels) < 2:
        return host
    last_two = ".".join(labels[-2:])
    if last_two in MULTI_LABEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def describe_url(raw):
    """Décompose une adresse en éléments lisibles, sans accès réseau."""
    address = (raw or "").strip()
    if not address:
        raise ValueError("Adresse vide.")
    prefix_scheme = re.match(
        r"(?i)^(?:javascript|data|file|vbscript|mailto|tel):", address)
    schema_ajoute = not ("://" in address or prefix_scheme)
    complete = address if not schema_ajoute else "https://" + address
    parts = urlsplit(complete)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("Numéro de port invalide.") from exc

    authority = _authority(complete)
    host_part = authority.rsplit("@", 1)[-1]
    if host_part.startswith("["):
        host_part = host_part.split("]")[0].lstrip("[")
    else:
        host_part = host_part.split(":")[0]

    ip_version = ""
    try:
        ip_version = f"IPv{ipaddress.ip_address(host).version}"
    except ValueError:
        pass

    if ip_version or host in {"", "localhost"} or "." not in host:
        domain = host
    else:
        domain = _registrable_domain(host)

    subdomains = []
    if domain and host.endswith("." + domain):
        prefix = host[: -(len(domain) + 1)]
        subdomains = [label for label in prefix.split(".") if label]

    readable_host = ""
    if "xn--" in host:
        try:
            readable_host = host.encode("ascii").decode("idna")
        except (UnicodeError, UnicodeDecodeError):
            readable_host = ""

    path = parts.path or "/"
    query_items = parse_qsl(parts.query, keep_blank_values=True)
    path_lower = unquote(parts.path).lower()
    haystack = f"{host} {path_lower} {unquote(parts.query).lower()}"
    lowered_complete = complete.lower()

    risks = []
    if scheme not in {"http", "https"}:
        risks.append({
            "libelle": "protocole inhabituel",
            "explication": f"Le protocole « {scheme or 'absent'} » n'est pas http ou https.",
        })
    if scheme in DANGEROUS_SCHEMES:
        risks.append({
            "libelle": "Lien actif ou fichier local",
            "explication": f"Le préfixe « {scheme}: » peut exécuter du code ou ouvrir "
                           "un fichier local au lieu d'afficher une page.",
        })
    if not host:
        risks.append({
            "libelle": "nom d'hôte absent",
            "explication": "L'adresse ne désigne aucun site.",
        })
    else:
        if parts.username or parts.password:
            risks.append({
                "libelle": "identifiants intégrés dans l'URL",
                "explication": "Un identifiant et un mot de passe sont écrits dans l'adresse. Le mot de passe est masqué dans cette fiche.",
            })
        if "xn--" in host:
            risks.append({
                "libelle": "nom de domaine internationalisé/punycode",
                "explication": "Le nom contient un encodage punycode (xn--), qui peut imiter un domaine connu.",
            })
        if ip_version:
            risks.append({
                "libelle": "adresse IP directe",
                "explication": "L'adresse désigne une machine par son adresse IP, sans nom de domaine lisible.",
            })
        elif host != "localhost" and "." not in host:
            risks.append({
                "libelle": "nom d'hôte sans domaine public",
                "explication": "Le nom d'hôte ne contient pas de domaine public : intranet ou machine locale.",
            })
        risks.extend(_brand_anomalies(host, domain))

    indices = []
    if domain and "." in domain and _domain_suffix(domain) in SUSPICIOUS_TLDS:
        indices.append({
            "libelle": "Extension de domaine à risque",
            "explication": f"L'extension « .{_domain_suffix(domain)} » est fréquemment "
                           "utilisée pour des liens trompeurs.",
        })
    if scheme == "http":
        indices.append({
            "libelle": "Connexion non chiffrée",
            "explication": "L'adresse commence par http : les échanges ne seraient pas chiffrés.",
        })
    shortener = domain if domain in URL_SHORTENERS else (
        host if host in URL_SHORTENERS else "")
    if shortener:
        indices.append({
            "libelle": "Adresse raccourcie",
            "explication": f"Le service « {shortener} » masque la destination réelle. Le site final ne peut pas être connu sans connexion.",
        })
    found_words = []
    for word in SENSITIVE_WORDS:
        if re.search(r"(?<![a-z0-9])" + re.escape(word) + r"(?![a-z0-9])", haystack):
            found_words.append(word)
    if found_words:
        indices.append({
            "libelle": "Mots à surveiller : " + ", ".join(found_words[:5]),
            "explication": "Ces mots apparaissent souvent dans des pages imitant un service connu. Leur présence seule ne prouve rien.",
        })
    candidates = [path] + [unquote(value) for _name, value in query_items if value]
    extension = ""
    for candidate in candidates:
        found = os.path.splitext(candidate.rstrip("/"))[1].lower()
        if found:
            extension = found
            if found in EXECUTABLE_EXTENSIONS or found in ARCHIVE_EXTENSIONS:
                break
    if extension in EXECUTABLE_EXTENSIONS:
        indices.append({
            "libelle": "Fichier exécutable annoncé",
            "explication": f"Le chemin ou un paramètre se termine par {extension} : un téléchargement de programme pourrait être proposé.",
        })
    elif extension in ARCHIVE_EXTENSIONS:
        indices.append({
            "libelle": "Archive annoncée",
            "explication": f"Le chemin ou un paramètre se termine par {extension} : une archive pourrait être téléchargée.",
        })
    if any(DOUBLE_EXTENSION_RE.search(unquote(candidate).lower())
           for candidate in candidates):
        indices.append({
            "libelle": "Double extension",
            "explication": "Le nom de fichier se termine par deux extensions, procédé classique pour déguiser un programme.",
        })
    encoded_count = len(re.findall(r"%[0-9A-Fa-f]{2}", complete))
    if encoded_count >= 3 or "%" in host_part:
        indices.append({
            "libelle": "Caractères encodés (%XX)",
            "explication": f"{encoded_count} séquence(s) encodée(s) repérée(s) : elles peuvent masquer le contenu réel du lien.",
        })
    if port is not None and port != DEFAULT_PORTS.get(scheme):
        indices.append({
            "libelle": "Port non standard",
            "explication": f"Le port {port} est demandé au lieu du port habituel du protocole.",
        })
    if len(subdomains) >= 3:
        indices.append({
            "libelle": "Nombre inhabituel de sous-domaines",
            "explication": "Cette accumulation peut servir à allonger l'adresse et à tromper la lecture.",
        })
    if host.count("-") >= 4:
        indices.append({
            "libelle": "Nom d'hôte à nombreux tirets",
            "explication": "Les tirets sont parfois utilisés pour imiter un nom connu.",
        })
    if len(complete) > 150:
        indices.append({
            "libelle": "Adresse très longue",
            "explication": f"L'adresse compte {len(complete)} caractères, ce qui peut cacher sa fin réelle.",
        })
    if len(query_items) > 8:
        indices.append({
            "libelle": "Nombre élevé de paramètres",
            "explication": f"L'adresse contient {len(query_items)} paramètres.",
        })
    redirect_names = [name for name, _ in query_items
                      if name.lower() in REDIRECT_PARAMETERS]
    if redirect_names:
        indices.append({
            "libelle": "Paramètre de redirection",
            "explication": "Un paramètre de l'adresse peut renvoyer vers un autre site : "
                           + ", ".join(sorted(set(redirect_names))[:5]) + ".",
        })
    if any(character.isupper() for character in host_part):
        indices.append({
            "libelle": "Majuscules dans le nom d'hôte",
            "explication": "Les adresses sont insensibles à la casse : ces majuscules peuvent tromper la lecture.",
        })
    if host_part.endswith("."):
        indices.append({
            "libelle": "Point final dans le nom d'hôte",
            "explication": "Ce point final est rare dans une adresse ordinaire.",
        })
    if "_" in host:
        indices.append({
            "libelle": "Tiret bas dans le nom d'hôte",
            "explication": "Le tiret bas n'est pas autorisé dans un nom de domaine public classique.",
        })

    anomalies = risks + indices
    verdict = _url_verdict(anomalies)

    return {
        "adresse_saisie": mask_url_credentials(address),
        "adresse_complete": mask_url_credentials(complete),
        "schema_ajoute": schema_ajoute,
        "schema": scheme,
        "hote": host,
        "domaine": domain,
        "sous_domaines": subdomains,
        "port": port,
        "chemin": path,
        "chemin_lisible": unquote(path) if unquote(path) != path else "",
        "parametres": query_items,
        "ancre": parts.fragment,
        "identifiants": bool(parts.username or parts.password),
        "ip": ip_version,
        "punycode": "xn--" in host,
        "equivalent_lisible": readable_host,
        "raccourcisseur": shortener,
        "longueur": len(complete),
        "risques": risks,
        "indices": indices,
        "anomalies": anomalies,
        "verdict": verdict,
    }


def url_sheet_lines(details):
    """Construit la fiche affichable à partir de describe_url."""
    port = details["port"]
    if port is None:
        default_port = DEFAULT_PORTS.get(details["schema"])
        port_text = f"par défaut ({default_port})" if default_port else "aucun"
    else:
        port_text = str(port)
    if details["parametres"]:
        shown = ", ".join(
            f"{name}={_short(value, 30)}" if value else name
            for name, value in details["parametres"][:6]
        )
        if len(details["parametres"]) > 6:
            shown += ", …"
        parametres_text = f"{len(details['parametres'])} — {shown}"
    else:
        parametres_text = "aucun"
    protocol = details["schema"] or "absent"
    if details["schema"] == "https":
        protocol += " (chiffré)"
    elif details["schema"] == "http":
        protocol += " (non chiffré)"
    verdict = details["verdict"]
    verdict_tag = {"danger": "verdict_danger", "warning": "verdict_warning",
                   "ok": "verdict_ok"}[verdict["niveau"]]
    anomalies = details.get("anomalies", [])
    lines = [
        ("heading", "VERDICT"),
        (verdict_tag, verdict["libelle"]),
        ("line", verdict["explication"]),
        ("muted", f"Score de risque : {verdict['score']}/20 — "
                  f"{verdict['graves']} grave(s), {verdict['total']} anomalie(s)."),
        ("line", ""),
        ("heading", "DÉTAIL DE L'ADRESSE"),
        ("line", f"Adresse complète : {details['adresse_complete']}"),
    ]
    if details["schema_ajoute"]:
        lines.append(("muted", "« https:// » a été ajouté automatiquement pour l'analyse."))
    lines.extend([
        ("line", f"Protocole : {protocol}"),
        ("line", f"Nom d'hôte : {details['hote'] or 'aucun'}"),
        ("line", f"Domaine : {details['domaine'] or 'aucun'}"),
        ("line", "Sous-domaines : " + (", ".join(details["sous_domaines"]) or "aucun")),
        ("line", f"Port : {port_text}"),
        ("line", f"Chemin : {_short(details['chemin'], 80)}"),
    ])
    if details["chemin_lisible"]:
        lines.append(("line", f"Chemin lisible : {_short(details['chemin_lisible'], 80)}"))
    lines.extend([
        ("line", f"Paramètres : {parametres_text}"),
        ("line", f"Ancre : {_short(details['ancre'], 80) or 'aucune'}"),
        ("line", "Identifiants : " + ("présents (mot de passe masqué)" if details["identifiants"] else "aucun")),
        ("line", f"Longueur : {details['longueur']} caractères"),
    ])
    if details["ip"]:
        lines.append(("line", f"Type d'adresse : {details['ip']}"))
    if details["equivalent_lisible"]:
        lines.append(("line", f"Équivalent lisible : {details['equivalent_lisible']}"))
    lines.append(("line", ""))
    lines.append(("heading", f"TOUTES LES ANOMALIES DÉTECTÉES ({len(anomalies)})"))
    if anomalies:
        order = {"grave": 0, "moyen": 1, "faible": 2}
        for item in sorted(anomalies, key=lambda entry: order.get(entry.get("gravite"), 3)):
            gravity = item.get("gravite", "faible")
            tag = {"grave": "danger", "moyen": "warning", "faible": "muted"}[gravity]
            lines.append((tag, f"• [{gravity.upper()}] {item['libelle']} — {item['explication']}"))
    else:
        lines.append(("ok", "• Aucune anomalie repérée sur cette adresse."))
    lines.append(("line", ""))
    lines.append(("heading", "CE QUE LA SANDBOX PERMET DE VÉRIFIER"))
    domain = details["domaine"] or details["hote"] or "le domaine affiché"
    lines.append(("info", f"• Le domaine affiché dans la barre d'adresse doit être exactement « {domain} »."))
    lines.append(("info", "• Ne saisis aucun mot de passe, numéro de carte ou code reçu par SMS."))
    lines.append(("info", "• Si la page demande un paiement ou une connexion, ferme la Sandbox."))
    return lines


def url_sheet_text(details):
    """Version texte de la fiche, destinée à l'enregistrement local."""
    header = [
        "AI TEXT INSPECTOR V1 — FICHE D'ADRESSE",
        f"Date : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "Analyse locale : aucune connexion réseau effectuée.",
        "=" * 60,
        "",
    ]
    body = [text for _tag, text in url_sheet_lines(details)]
    return "\n".join(header + body) + "\n"


def inspect_urls(text, source_name="Texte saisi"):
    r = InspectionReport(source_name=source_name)
    r.engines_run.append("Liens et URL")
    for m in URL_RE.finditer(text):
        raw = m.group(0).rstrip(".,;:!?)\"]}")
        try:
            details = describe_url(raw)
            risks = [risk["libelle"] for risk in details["risques"]]
            verdict = details["verdict"]
            level = (FindingLevel.WARNING
                     if verdict["niveau"] in {"danger", "warning"} else FindingLevel.INFO)
            summary = f"verdict : {verdict['libelle']}"
            summary += (" — " + ", ".join(risks)) if risks else " — aucun indicateur simple repéré"
            _add(r, "URL", level, "Adresse Internet détectée",
                 f"{mask_url_credentials(raw)} — {summary} "
                 f"(domaine : {details['domaine'] or 'aucun'} ; chemin : {details['chemin']})",
                 m.start())
        except ValueError:
            _add(r, "URL", FindingLevel.WARNING, "URL mal formée", raw, m.start())
    r.notes.append("L'analyse ne contacte aucun serveur et n'ouvre aucun lien. Une URL sans alerte peut rester malveillante.")
    return r

# 11 — Identification de signatures et structure ZIP sans extraction.
def inspect_structure(path):
    p = Path(path)
    r = InspectionReport(source_name=p.name)
    r.engines_run.append("Structure des fichiers")
    try:
        size = p.stat().st_size
        with p.open("rb") as f:
            head = f.read(16)
        sigs = [
            (b"%PDF-", "PDF"), (b"PK\x03\x04", "Archive ZIP / conteneur Office"),
            (b"\x89PNG\r\n\x1a\n", "Image PNG"), (b"\xff\xd8\xff", "Image JPEG"),
            (b"GIF87a", "Image GIF"), (b"GIF89a", "Image GIF"),
            (b"MZ", "Exécutable Windows PE potentiel"), (b"\x7fELF", "Exécutable ELF"),
            (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "Conteneur OLE (anciens formats Office)"),
        ]
        detected = next((name for sig, name in sigs if head.startswith(sig)), "Signature non reconnue")
        _add(r, "Structure", FindingLevel.INFO, "Type identifié par signature", detected)
        _add(r, "Structure", FindingLevel.INFO, "Taille du fichier", f"{size} octet(s)")
        if detected == "Exécutable Windows PE potentiel":
            _add(r, "Structure", FindingLevel.WARNING, "Fichier exécutable détecté",
                 "Le fichier ne doit pas être lancé pour l'inspecter.")
        if zipfile.is_zipfile(p):
            with zipfile.ZipFile(p, "r") as z:
                names = z.namelist()
                _add(r, "Structure", FindingLevel.INFO, "Contenu de l'archive ZIP", f"{len(names)} entrée(s).")
                for name in names[:200]:
                    if name.startswith(("/", "\\")) or ".." in Path(name).parts:
                        _add(r, "Structure", FindingLevel.WARNING, "Chemin d'archive inhabituel", name)
                    if name.lower().endswith((".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js")):
                        _add(r, "Structure", FindingLevel.WARNING, "Fichier exécutable/script dans l'archive", name)
                if len(names) > 200:
                    r.notes.append("Liste limitée aux 200 premières entrées.")
    except (OSError, zipfile.BadZipFile) as exc:
        _add(r, "Structure", FindingLevel.DANGER, "Inspection structurelle impossible", str(exc))
    r.notes.append("Inspection passive : aucune archive n'est extraite et aucun contenu n'est exécuté.")
    return r

ENGINE_FUNCTIONS = {
    "unicode": lambda t, s: inspect_unicode(t, s),
    "homoglyphs": inspect_homoglyphs,
    "watermarks": inspect_watermarks,
    "ai": inspect_ai_indicators,
    "html": inspect_html,
    "prompts": inspect_prompts,
    "steg": inspect_steganography,
    "urls": inspect_urls,
}

def inspect_text(text, source_name="Texte saisi", engines=None, include_paused=False):
    requested = list(ENGINE_FUNCTIONS) if engines is None else [k for k in engines if k in ENGINE_FUNCTIONS]
    keys = [k for k in requested if include_paused or not is_paused(k)]
    skipped = [k for k in requested if k not in keys]
    combined = InspectionReport(source_name=source_name)
    truncated = len(text) > MAX_TEXT_CHARS
    if truncated:
        text = text[:MAX_TEXT_CHARS]
    for key in keys:
        sub = ENGINE_FUNCTIONS[key](text, source_name)
        combined.engines_run.extend(sub.engines_run)
        combined.findings.extend(sub.findings)
        combined.notes.extend(sub.notes)
    if skipped:
        names = ", ".join(ENGINE_STATUS[k]["nom"] for k in skipped if k in ENGINE_STATUS)
        combined.notes.append(f"Moteurs en pause (non exécutés) : {names}.")
    if truncated:
        combined.notes.append(f"Analyse limitée aux {MAX_TEXT_CHARS} premiers caractères du texte fourni.")
    return combined

def inspect_file(path, include_text=True):
    p = Path(path)
    combined = InspectionReport(source_name=p.name)
    for sub in (inspect_metadata(p), inspect_sha256(p), inspect_structure(p)):
        combined.engines_run.extend(sub.engines_run)
        combined.findings.extend(sub.findings)
        combined.notes.extend(sub.notes)
    if include_text and p.suffix.lower() in TEXT_EXTENSIONS:
        try:
            with p.open("rb") as handle:
                raw = handle.read(MAX_FILE_TEXT_BYTES + 1)
            truncated = len(raw) > MAX_FILE_TEXT_BYTES
            if truncated:
                raw = raw[:MAX_FILE_TEXT_BYTES]
                combined.notes.append(f"Lecture du texte limitée aux {MAX_FILE_TEXT_BYTES} premiers octets.")
            content = raw.decode("utf-8-sig", errors="replace")
            sub = inspect_text(content, p.name)
            combined.engines_run.extend(sub.engines_run)
            combined.findings.extend(sub.findings)
            combined.notes.extend(sub.notes)
        except OSError as exc:
            combined.notes.append(f"Lecture du texte impossible : {exc}")
    return combined

def report_to_text(report):
    lines = [
        "AI TEXT INSPECTOR V1 — RAPPORT D'INSPECTION",
        f"Version du rapport : {REPORT_VERSION}",
        f"Généré le : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"Source : {report.source_name}",
        f"Moteurs exécutés : {', '.join(report.engines_run) or 'aucun'}",
        f"Éléments signalés : {report.finding_count}",
        "",
    ]
    for item in report.findings:
        pos = f" (position {item.position})" if item.position is not None else ""
        lines.append(f"[{item.level.value}] {item.engine} — {item.title}{pos}")
        lines.append(item.detail)
        lines.append("")
    lines.append("Analyse locale — aucune connexion réseau effectuée.")
    return "\n".join(lines)
