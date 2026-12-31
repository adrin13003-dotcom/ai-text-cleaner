import unicodedata
from .models import Finding, FindingLevel, InspectionReport
SUSPICIOUS_CATEGORIES = {"Cf", "Cc", "Cs", "Co", "Cn"}
KNOWN_INVISIBLE = {
    "\u00ad": "trait d'union conditionnel", "\u034f": "combining grapheme joiner",
    "\u061c": "Arabic Letter Mark", "\u115f": "Hangul choseong filler",
    "\u1160": "Hangul jungseong filler", "\u17b4": "Khmer vowel inherent Aq",
    "\u17b5": "Khmer vowel inherent Aa", "\u180e": "Mongolian vowel separator",
    "\u200b": "espace sans chasse (zero-width space)", "\u200c": "zero-width non-joiner",
    "\u200d": "zero-width joiner", "\u200e": "marque gauche-à-droite",
    "\u200f": "marque droite-à-gauche", "\u202a": "début de surcharge gauche-à-droite",
    "\u202b": "début de surcharge droite-à-gauche", "\u202c": "fin de formatage directionnel",
    "\u202d": "début de formatage gauche-à-droite", "\u202e": "début de formatage droite-à-gauche",
    "\u2060": "word joiner", "\u2066": "isolate gauche-à-droite",
    "\u2067": "isolate droite-à-gauche", "\u2068": "first strong isolate",
    "\u2069": "fin d'isolate", "\ufeff": "BOM / zero-width no-break space",
}
def is_emoji(char):
    if not char:
        return False
    cp = ord(char)
    return (0x1F000 <= cp <= 0x1FAFF or 0x2600 <= cp <= 0x27BF
            or 0x2B00 <= cp <= 0x2BFF or 0xFE00 <= cp <= 0xFE0F
            or 0x1F1E6 <= cp <= 0x1F1FF)
def inspect_unicode(text, source_name="Texte saisi"):
    report = InspectionReport(source_name=source_name)
    report.engines_run.append("Analyseur Unicode")
    for index, char in enumerate(text):
        # U+200D entre deux emoji est un liant légitime, pas une anomalie.
        if char == "\u200d":
            previous = text[index - 1] if index > 0 else ""
            following = text[index + 1] if index + 1 < len(text) else ""
            if is_emoji(previous) or is_emoji(following):
                continue
        # Les retours à la ligne et tabulations ordinaires ne sont pas des anomalies.
        if char in "\t\n\r":
            continue
        category = unicodedata.category(char)
        name = KNOWN_INVISIBLE.get(char)
        if name:
            report.findings.append(Finding("Unicode", FindingLevel.WARNING,
                f"Caractère invisible ou de formatage : {name}",
                f"U+{ord(char):04X} — {unicodedata.name(char, 'NOM INCONNU')} — position {index}.", index))
        elif category in SUSPICIOUS_CATEGORIES:
            level = FindingLevel.INFO if char in "\t\r\n" else FindingLevel.WARNING
            report.findings.append(Finding("Unicode", level,
                f"Caractère de catégorie Unicode {category}",
                f"U+{ord(char):04X} — {unicodedata.name(char, 'NOM INCONNU')} — position {index}.", index))
    report.notes.append("Analyse limitée aux caractères Unicode présents dans le texte fourni. L'absence de détection ne garantit pas qu'un contenu est sûr.")
    return report
