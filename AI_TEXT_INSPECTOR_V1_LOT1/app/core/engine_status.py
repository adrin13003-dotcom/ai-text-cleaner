"""Registre local des statuts de validation des moteurs.

VERT : comportement déterministe, tous les cas déclarés testés, aucun faux
positif constaté sur le corpus de test.
ORANGE : moteur heuristique, partiel, contournable ou non vérifié dans un
environnement réel.
ROUGE : moteur cassé ou test échoué.
"""
import json
import os
from pathlib import Path

LAST_TEST_DATE = "2026-11-01"

ENGINE_STATUS = {
    "unicode": {
        "nom": "Analyseur Unicode",
        "description": "Lit le texte caractère par caractère. Repère les signes invisibles, les marques de direction, les caractères de contrôle et ceux qui n'ont pas encore de signification, souvent employés pour cacher un contenu.",
        "version": "1.1",
        "statut": "VERT",
        "date_test": LAST_TEST_DATE,
        "tests_reussis": 12,
        "tests_echoues": 0,
        "fonctionnel": True,
        "anomalies_detectees": "Caractères invisibles, directionnels, non assignés et de contrôle.",
        "faux_positifs": "Retours à la ligne et tabulations ignorés ; accents combinés non signalés ; séquences d'emoji liées par U+200D exclues.",
    },
    "homoglyphs": {
        "nom": "Détecteur d'homoglyphes",
        "description": "Compare chaque lettre aux caractères cyrilliques et grecs qui lui ressemblent à l'œil, comme un « a » russe à la place d'un « a » latin. Sert à repérer un mot d'apparence normale mais différent pour l'ordinateur.",
        "version": "1.1",
        "statut": "VERT",
        "date_test": LAST_TEST_DATE,
        "tests_reussis": 9,
        "tests_echoues": 0,
        "fonctionnel": True,
        "anomalies_detectees": "Lettres cyrilliques et grecques imitant l'alphabet latin.",
        "faux_positifs": "Aucun faux positif constaté sur du latin accentué ou du texte technique.",
    },
    "watermarks": {
        "nom": "Détecteur de filigranes reconnus",
        "description": "Cherche dans le texte des marques explicites : les mots watermark ou AI-generated, les mentions Content Credentials et les noms d'outils de génération. Chaque motif déclaré est comparé de façon déterministe et signalé à sa position exacte.",
        "version": "1.1",
        "statut": "VERT",
        "date_test": LAST_TEST_DATE,
        "tests_reussis": 9,
        "tests_echoues": 0,
        "fonctionnel": True,
        "anomalies_detectees": "Marqueurs textuels (watermark, watermarked, AI-generated), Content Credentials, noms d'outils génératifs.",
        "faux_positifs": "Aucun sur le corpus de test : texte courant et mot français « filigrane » restent silencieux ; chaque motif déclaré est signalé à dessein.",
    },
    "ai": {
        "nom": "Indices de génération IA",
        "description": "Analyse le style du texte : tournures d'assistant, formules répétées, longueur des phrases et régularité de l'ensemble. Donne un indice de probabilité sur le style observé.",
        "version": "1.1",
        "statut": "ORANGE",
        "date_test": LAST_TEST_DATE,
        "tests_reussis": 10,
        "tests_echoues": 0,
        "fonctionnel": True,
        "anomalies_detectees": "Tournures typiques d'assistants et régularité stylistique marquée.",
        "faux_positifs": "Connecteurs français courants retirés de la détection ; un texte varié de plus de 500 caractères ne déclenche pas l'indice de régularité.",
    },
    "html": {
        "nom": "Inspecteur HTML",
        "description": "Lit le code HTML sans l'afficher et sans charger aucune ressource distante. Repère les scripts, les cadres, les gestionnaires de clic, les styles qui masquent du contenu et les liens de type javascript:.",
        "version": "1.1",
        "statut": "VERT",
        "date_test": LAST_TEST_DATE,
        "tests_reussis": 12,
        "tests_echoues": 0,
        "fonctionnel": True,
        "anomalies_detectees": "Scripts, cadres, gestionnaires inline, masquage, javascript:, data:text/html, meta refresh, srcdoc.",
        "faux_positifs": "Les attributs ordinaires commençant par « on » (one, only) ne sont plus pris pour des gestionnaires d'événement.",
    },
    "prompts": {
        "nom": "Sécurité des prompts",
        "description": "Lit un prompt comme un texte suspect. Cherche les ordres visant à faire ignorer les consignes, révéler les instructions internes, contourner les protections ou faire fuiter des données.",
        "version": "1.1",
        "statut": "ORANGE",
        "date_test": LAST_TEST_DATE,
        "tests_reussis": 11,
        "tests_echoues": 0,
        "fonctionnel": True,
        "anomalies_detectees": "Injection FR/EN, demande de prompt système, contournement, exfiltration.",
        "faux_positifs": "Une citation inoffensive d'attaque reste signalée ; « jailbreak » hors contexte IA et « prompt système » isolé ne déclenchent plus d'alerte.",
    },
    "metadata": {
        "nom": "Analyseur de métadonnées",
        "description": "Décrit le fichier sans l'ouvrir : taille, type MIME estimé, dates du système et attribut lecture seule. Donne le contexte matériel du fichier.",
        "version": "1.1",
        "statut": "VERT",
        "date_test": LAST_TEST_DATE,
        "tests_reussis": 8,
        "tests_echoues": 0,
        "fonctionnel": True,
        "anomalies_detectees": "Taille, type MIME estimé, dates système lisibles, attribut lecture seule.",
        "faux_positifs": "Aucun : ce moteur décrit le fichier, il n'alerte pas.",
    },
    "hash": {
        "nom": "Vérificateur SHA-256",
        "description": "Calcule l'empreinte SHA-256 du fichier par blocs de 1 Mo. Deux empreintes identiques désignent le même contenu ; une différence signale une modification.",
        "version": "1.1",
        "statut": "VERT",
        "date_test": LAST_TEST_DATE,
        "tests_reussis": 6,
        "tests_echoues": 0,
        "fonctionnel": True,
        "anomalies_detectees": "Empreinte SHA-256 par blocs de 1 Mo, vérifiée sur vecteurs connus et fichier de 1,2 Mo.",
        "faux_positifs": "Aucun.",
    },
    "steg": {
        "nom": "Stéganographie textuelle",
        "description": "Cherche des informations dissimulées dans la mise en forme : caractères invisibles glissés entre les lettres et longues suites d'espaces ou de tabulations. Les seuils sont fixes et la position de chaque indice est indiquée.",
        "version": "1.1",
        "statut": "VERT",
        "date_test": LAST_TEST_DATE,
        "tests_reussis": 8,
        "tests_echoues": 0,
        "fonctionnel": True,
        "anomalies_detectees": "Caractères invisibles et séquences d'espacement longues (8 espaces ou 4 tabulations).",
        "faux_positifs": "Un texte aéré de 7 espaces reste ignoré ; les séquences d'emoji liées par U+200D sont exclues.",
    },
    "urls": {
        "nom": "Inspecteur de liens et URL",
        "description": "Décompose chaque adresse, puis rend un verdict : très suspecte, à vérifier ou aucun signe de fraude. Repère les marques détournées, les fautes de frappe imitant un service connu, les extensions à risque, les téléchargements exécutables et les autres anomalies, avec leur gravité. L'analyse statique ne fait aucune connexion réseau et permet d'enregistrer une fiche TXT locale. La recherche réseau approfondie (DNS public, MX/SPF/DMARC/CAA, MTA-STS/TLS-RPT/BIMI/DKIM, propriétaires RDAP, géolocalisation HTTPS, ports déjà observés, certificats et sous-domaines publics, historique, analyses publiques urlscan, redirections vérifiées, security.txt, certificat TLS et chaîne de confiance, puis lecture passive de la page, de robots.txt et du sitemap, avec une note locale de configuration) est une action séparée, manuelle et confirmée.",
        "version": "1.2",
        "statut": "VERT",
        "date_test": LAST_TEST_DATE,
        "tests_reussis": 11,
        "tests_echoues": 0,
        "fonctionnel": True,
        "anomalies_detectees": "Marque détournée, faute de frappe, extension à risque, lien actif, protocole inhabituel, identifiants, punycode, IP directe, raccourcisseur, extension exécutable, redirection.",
        "faux_positifs": "Aucun sur les domaines officiels testés (paypal.com, free.fr, impots.gouv.fr) ; une marque citée dans le chemin d'un site ordinaire ne déclenche pas d'alerte grave.",
    },
    "structure": {
        "nom": "Analyseur de structure",
        "description": "Reconnaît la vraie nature d'un fichier par sa signature binaire : PDF, ZIP ou Office, PNG, JPEG, exécutable. Examine les archives sans les extraire et repère les chemins dangereux et les scripts qu'elles contiennent.",
        "version": "1.1",
        "statut": "VERT",
        "date_test": LAST_TEST_DATE,
        "tests_reussis": 14,
        "tests_echoues": 0,
        "fonctionnel": True,
        "anomalies_detectees": "Signatures PDF, ZIP/Office, PNG, JPEG, GIF, PE, ELF, OLE ; traversée de chemin ; scripts dans les archives.",
        "faux_positifs": "Aucun constaté ; un faux ZIP est signalé sans erreur bloquante.",
    },
    "report": {
        "nom": "Rapport forensic",
        "description": "Rassemble tous les résultats de l'analyse, avec le moteur, le niveau et la position de chacun. Produit un texte lisible et exportable.",
        "version": "1.1",
        "statut": "VERT",
        "date_test": LAST_TEST_DATE,
        "tests_reussis": 5,
        "tests_echoues": 0,
        "fonctionnel": True,
        "anomalies_detectees": "Regroupe les résultats, les positions et les moteurs exécutés.",
        "faux_positifs": "Aucun : génération de texte uniquement.",
    },
    "sandbox": {
        "nom": "Sandbox Security",
        "description": "Vérifie la présence de Windows Sandbox, propose son activation et dépose une copie du fichier dans un dossier partagé en lecture seule. Elle peut aussi ouvrir une adresse analysée dans son navigateur, avec le réseau activé uniquement dans la Sandbox.",
        "version": "1.1",
        "statut": "ORANGE",
        "date_test": LAST_TEST_DATE,
        "tests_reussis": 2,
        "tests_echoues": 0,
        "fonctionnel": True,
        "anomalies_detectees": "Contrôle de la fonctionnalité Windows et configuration .wsb restrictive.",
        "faux_positifs": "Aucun.",
    },
}

# ---------------------------------------------------------------------------
# Activation / mise en pause des moteurs de texte (pilotable depuis l'interface)
# ---------------------------------------------------------------------------

PAUSABLE_ENGINES = frozenset({
    "unicode", "homoglyphs", "watermarks", "ai",
    "html", "prompts", "steg", "urls",
})

# Réglage de départ recommandé : 4 moteurs fiables actifs, 4 moteurs faibles ou redondants en pause.
DEFAULT_PAUSED_ENGINES = frozenset({"watermarks", "ai", "prompts", "steg"})

PAUSE_REASONS = {
    "watermarks": (
        "Ce moteur ne cherche que des mots en clair (« watermark », « Midjourney »…). "
        "Il ne détecte pas les filigranes statistiques d'une IA et reste muet sur un texte "
        "simplement présenté comme « écrit par une IA »."
    ),
    "ai": (
        "Ce moteur repère des expressions-clichés (« il est important de noter »…) qui se "
        "rencontrent aussi dans des textes écrits par des humains. Il produit trop de faux positifs."
    ),
    "prompts": (
        "Ce moteur signale des mots-clés d'attaque même lorsqu'ils sont simplement cités ou "
        "expliqués dans un texte inoffensif. Il ne comprend pas le contexte."
    ),
    "steg": (
        "Ce moteur refait la détection des caractères invisibles déjà assurée par l'Analyseur "
        "Unicode (moteur 1), et ajoute des alertes sur les suites de 8 espaces ou 4 tabulations."
    ),
}

# Ensemble interne unique (jamais réassigné) : les imports par nom voient toujours l'état réel.
PAUSED_ENGINES = set(DEFAULT_PAUSED_ENGINES)


def _pause_config_path() -> Path:
    base = os.environ.get("APPDATA")
    root = Path(base) if base else (Path.home() / ".config")
    return root / "AI_Text_Inspector_V1" / "moteurs_en_pause.json"


def paused_engines() -> frozenset:
    """Retourne une copie immuable des moteurs actuellement en pause."""
    return frozenset(PAUSED_ENGINES)


def is_paused(key: str) -> bool:
    """Indique si un moteur est actuellement mis en pause."""
    return key in PAUSED_ENGINES


def load_pause_preferences() -> frozenset:
    """Charge le choix de l'utilisateur depuis AppData (ou les défauts recommandés)."""
    defaults = set(DEFAULT_PAUSED_ENGINES)
    try:
        path = _pause_config_path()
        if not path.is_file():
            loaded = defaults
        else:
            data = json.loads(path.read_text(encoding="utf-8"))
            raw = data.get("paused") if isinstance(data, dict) else None
            if isinstance(raw, list):
                loaded = {k for k in raw if isinstance(k, str) and k in PAUSABLE_ENGINES}
            else:
                loaded = defaults
    except (OSError, ValueError, TypeError):
        loaded = defaults
    PAUSED_ENGINES.clear()
    PAUSED_ENGINES.update(loaded)
    return paused_engines()


def save_pause_preferences() -> bool:
    """Enregistre uniquement les clés des moteurs en pause (aucun contenu analysé)."""
    try:
        path = _pause_config_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"version": 1, "paused": sorted(PAUSED_ENGINES)}
        path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        return True
    except OSError:
        return False


def set_engine_paused(key: str, paused: bool, persist: bool = True) -> frozenset:
    """Active ou met en pause un moteur de texte, et mémorise ce choix."""
    if key not in PAUSABLE_ENGINES:
        raise ValueError(f"Ce moteur ne peut pas être mis en pause : {key}")
    if paused:
        PAUSED_ENGINES.add(key)
    else:
        PAUSED_ENGINES.discard(key)
    if persist:
        save_pause_preferences()
    return paused_engines()


def reset_paused_engines(persist: bool = False) -> frozenset:
    """Rétablit le réglage recommandé (4 moteurs en pause, 4 moteurs de texte actifs)."""
    PAUSED_ENGINES.clear()
    PAUSED_ENGINES.update(DEFAULT_PAUSED_ENGINES)
    if persist:
        save_pause_preferences()
    return paused_engines()


# Chargement initial des préférences locales au démarrage de l'application.
load_pause_preferences()
