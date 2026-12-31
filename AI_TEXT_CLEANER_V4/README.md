# ai-text-cleaner
Nettoyeur d’invisible et de caractères parasites dans du texte, avec interface graphique Tkinter.
# AI Text Cleaner V4

Interface Windows en Python/Tkinter pour analyser et nettoyer les caracteres Unicode invisibles, les controles parasites et certains espaces speciaux dans du texte.

## Fonctionnalites

- Analyse instantanee du texte saisi
- Apercu colore des caracteres suspects
- Nettoyage du texte avec option ZWJ/ZWNJ
- Surveillance facultative du presse-papiers
- Ouverture et enregistrement de fichiers TXT
- Copie du texte nettoye

## Installation

1. Installez Python 3 avec Tkinter.
2. Telechargez ce depot.
3. Dans Windows, lancez `AI_TEXT_CLEANER_V4\Lancer_AI_Text_Cleaner_V4.bat`.

Le script peut aussi etre lance directement :

```bat
py -3 AI_TEXT_CLEANER_V4\AI_Text_Cleaner_V4.py
```

## Avertissement

Les caracteres invisibles, les marqueurs de direction et les caracteres de controle peuvent faire partie d'un formatage linguistique important. Par defaut, ZWJ/ZWNJ sont conserves pour les emojis composes et certains ecritures comme l'arabe ou le persan.
