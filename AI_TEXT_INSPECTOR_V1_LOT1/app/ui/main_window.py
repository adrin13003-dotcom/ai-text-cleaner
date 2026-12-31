"""Interface principale de AI TEXT INSPECTOR V1.

Les douze familles d'inspection sont raccordées. Chaque moteur reste présenté
avec son statut de validation réel.
"""
from __future__ import annotations

import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from datetime import datetime
from pathlib import Path
import os
import re
import subprocess
import threading

from app.core.file_io import read_text_file, write_text_file
from app.core.unicode_inspector import inspect_unicode
from app.core.inspection_engines import (
    describe_url, mask_url_credentials, inspect_text, inspect_file,
    report_to_text, url_sheet_lines, url_sheet_text, ENGINE_FUNCTIONS,
)
from app.core.engine_status import (
    DEFAULT_PAUSED_ENGINES, ENGINE_STATUS, LAST_TEST_DATE, PAUSABLE_ENGINES,
    PAUSE_REASONS, is_paused, reset_paused_engines, set_engine_paused,
)
from app.core.network_lookup import (
    perform_lookup, network_report_lines, network_report_text, SOURCES as NETWORK_SOURCES,
)

# Le gestionnaire Sandbox peut être placé dans app/core/ ou à la racine du projet.
# Si le module est absent, l'application reste utilisable et la page l'indique clairement.
try:
    from app.core.sandbox_manager import (
        check_sandbox_status,
        request_sandbox_activation,
        open_file_in_sandbox,
        open_url_in_sandbox,
    )
except ImportError:
    try:
        from sandbox_manager import (
            check_sandbox_status,
            request_sandbox_activation,
            open_file_in_sandbox,
            open_url_in_sandbox,
        )
    except ImportError:
        check_sandbox_status = None
        request_sandbox_activation = None
        open_file_in_sandbox = None
        open_url_in_sandbox = None

MAX_UI_TEXT = 1_000_000
MAX_EDITOR_FILE = 5_000_000

BG = "#171a21"
SIDEBAR = "#1d222c"
PANEL = "#222733"
PANEL_DARK = "#11151c"
FG = "#e8eaf0"
MUTED = "#aab2c0"
ACCENT = "#4c8bf5"
BORDER = "#343c4b"
GREEN = "#65c995"
AMBER = "#ffc66d"


class InspectorWindow:
    """Fenêtre principale avec navigation par modules."""

    MODULES = [
        ("Vue générale", "dashboard"),
        ("Validation des moteurs", "validation"),
        ("Analyse de texte", "text"),
        ("1. Analyseur Unicode", "unicode"),
        ("2. Homoglyphes", "homoglyphs"),
        ("3. Filigranes reconnus", "watermarks"),
        ("4. Indices de génération IA", "ai"),
        ("5. Inspecteur HTML", "html"),
        ("6. Sécurité des prompts", "prompts"),
        ("7. Métadonnées", "metadata"),
        ("8. Intégrité SHA-256", "hash"),
        ("9. Stéganographie textuelle", "steg"),
        ("10. Liens et URL", "urls"),
        ("11. Structure des fichiers", "structure"),
        ("12. Rapport forensic", "report"),
        ("Inspection de fichiers", "files"),
        ("Sandbox Security", "sandbox"),
        ("Paramètres", "settings"),
    ]

    MODULE_INFO = {
        "homoglyphs": ("Détecteur d'homoglyphes", "Repère les caractères qui se ressemblent visuellement mais sont différents informatiquement.", "Raccordé — moteur disponible"),
        "watermarks": ("Détecteur de filigranes reconnus", "Recherche les signatures numériques de filigranes reconnues.", "Raccordé — moteur disponible"),
        "ai": ("Analyse des indices de génération par IA", "Analyse les indices pouvant suggérer qu'un texte a été généré par une intelligence artificielle.", "Raccordé — moteur disponible"),
        "html": ("Inspecteur HTML", "Examine le code HTML pour repérer les éléments potentiellement dangereux ou dissimulés.", "Raccordé — moteur disponible"),
        "prompts": ("Analyseur de sécurité des prompts", "Détecte les instructions suspectes visant à manipuler une intelligence artificielle.", "Raccordé — moteur disponible"),
        "metadata": ("Analyseur de métadonnées", "Examine les informations techniques et l'historique disponible d'un fichier.", "Raccordé — moteur disponible"),
        "hash": ("Vérificateur d'intégrité SHA-256", "Calcule l'empreinte numérique d'un fichier pour vérifier son intégrité.", "Raccordé — moteur disponible"),
        "steg": ("Analyseur de stéganographie textuelle", "Recherche des informations potentiellement dissimulées dans un texte.", "Raccordé — moteur disponible"),
        "urls": ("Inspecteur de liens et URL", "Analyse les adresses Internet pour repérer les liens suspects.", "Raccordé — moteur disponible"),
        "structure": ("Analyseur de structure", "Vérifie la structure interne d'un fichier pour détecter les anomalies.", "Raccordé — moteur disponible"),
        "report": ("Générateur de rapport forensic", "Regroupe les résultats des analyses dans un rapport détaillé.", "Raccordé — moteur disponible"),
        "files": ("Inspection de fichiers", "Formats prévus : TXT, PDF, DOCX, ODT, RTF, CSV, JSON, XML, HTML, XLSX, PPTX, archives, images, audio, vidéo et fichiers techniques.", "Prise en charge progressive"),
        "sandbox": ("Sandbox Security", "Contrôle de la fonctionnalité Windows Sandbox, activation facultative et dépôt d'une copie de fichier en lecture seule.", "Contrôle raccordé"),
        "settings": ("Paramètres", "Confidentialité locale, presse-papiers facultatif désactivé par défaut, règles locales et préférences d'analyse.", "Local par défaut — recherche Internet manuelle uniquement"),
    }

    def __init__(self, root: tk.Tk):
        self.root = root
        self.current_path: Path | None = None
        self.current_text = ""
        self.last_report = None
        self.network_result = None
        self.network_sheet = None
        self.network_window = None
        self.network_text = None
        self.active_page = "dashboard"
        self.root.title("AI TEXT INSPECTOR V1")
        self.root.geometry("1320x850")
        self.root.minsize(1050, 680)
        self.root.configure(bg=BG)
        self._configure_styles()
        self._build_shell()
        self.show_page("dashboard")
        self._bind_shortcuts()

    def _configure_styles(self):
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("Inspector.TCombobox", fieldbackground=PANEL_DARK,
                        background=PANEL, foreground=FG)

    def _build_shell(self):
        header = tk.Frame(self.root, bg=BG, padx=20, pady=13)
        header.pack(fill="x")
        tk.Label(header, text="AI TEXT INSPECTOR", bg=BG, fg=FG,
                 font=("Segoe UI", 19, "bold")).pack(side="left")
        tk.Label(header, text="V1  •  INSPECTION FORENSIC LOCALE",
                 bg=BG, fg="#7fb0ff", font=("Segoe UI", 9, "bold")).pack(
                     side="left", padx=15, pady=(7, 0))
        tk.Label(header, text="LOCAL PAR DÉFAUT", bg="#20372f", fg=GREEN,
                 padx=10, pady=5, font=("Segoe UI", 8, "bold")).pack(side="right")

        shell = tk.Frame(self.root, bg=BG)
        shell.pack(fill="both", expand=True, padx=16, pady=(0, 12))

        self.sidebar = tk.Frame(shell, bg=SIDEBAR, width=245)
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)
        tk.Label(self.sidebar, text="NAVIGATION", bg=SIDEBAR, fg=MUTED,
                 font=("Segoe UI", 8, "bold"), padx=15, pady=15).pack(anchor="w")

        nav = tk.Frame(self.sidebar, bg=SIDEBAR)
        nav.pack(fill="both", expand=True, padx=8)
        self.nav_buttons = {}
        for label, key in self.MODULES:
            btn = tk.Button(nav, text=label, anchor="w", command=lambda k=key: self.show_page(k),
                            bg=SIDEBAR, fg=FG, activebackground="#303848",
                            activeforeground="white", relief="flat", bd=0,
                            padx=12, pady=7, font=("Segoe UI", 9), cursor="hand2")
            btn.pack(fill="x", pady=1)
            self.nav_buttons[key] = btn
        self._refresh_nav_buttons()

        self.main_area = tk.Frame(shell, bg=BG)
        self.main_area.pack(side="left", fill="both", expand=True, padx=(14, 0))

        self.status = tk.StringVar(
            value="Prêt — traitement local par défaut ; la recherche Internet reste manuelle.")
        statusbar = tk.Frame(self.root, bg=SIDEBAR, padx=18, pady=8)
        statusbar.pack(fill="x", side="bottom")
        tk.Label(statusbar, textvariable=self.status, bg=SIDEBAR, fg=MUTED,
                 anchor="w", font=("Segoe UI", 8)).pack(side="left")
        tk.Label(statusbar, text="Aucun historique automatique",
                 bg=SIDEBAR, fg=MUTED, font=("Segoe UI", 8)).pack(side="right")

    def _refresh_nav_buttons(self):
        current = getattr(self, "active_page", None)
        for label, key in self.MODULES:
            btn = self.nav_buttons.get(key)
            if btn is None:
                continue
            paused = is_paused(key)
            text = f"{label}  [PAUSE]" if paused else label
            if key == current:
                btn.configure(text=text, bg="#2c3d59", fg="white")
            elif paused:
                btn.configure(text=text, bg=SIDEBAR, fg="#8b95a8")
            else:
                btn.configure(text=text, bg=SIDEBAR, fg=FG)

    def _toggle_engine_pause(self, key, refresh_key=None):
        if key not in PAUSABLE_ENGINES:
            return
        new_paused = not is_paused(key)
        set_engine_paused(key, new_paused, persist=True)
        self._refresh_nav_buttons()
        nom = ENGINE_STATUS.get(key, {}).get("nom", key)
        etat = "mis en pause" if new_paused else "activé"
        self.status.set(f"{nom} {etat} — réglage mémorisé dans les préférences locales.")
        target = refresh_key if refresh_key is not None else self.active_page
        self.show_page(target)

    def _reset_default_paused(self):
        reset_paused_engines(persist=True)
        self._refresh_nav_buttons()
        self.status.set("Réglage recommandé rétabli : 4 moteurs de texte actifs, 4 moteurs en pause.")
        self.show_page("settings")

    def _text_engines_summary(self):
        short = {
            "unicode": "Unicode", "homoglyphs": "Homoglyphes",
            "watermarks": "Filigranes", "ai": "Indices IA", "html": "HTML",
            "prompts": "Prompts", "steg": "Stégano", "urls": "Liens et URL",
        }
        order = ("unicode", "homoglyphs", "watermarks", "ai",
                 "html", "prompts", "steg", "urls")
        actifs = [short[k] for k in order if not is_paused(k)]
        pauses = [short[k] for k in order if is_paused(k)]
        return (", ".join(actifs) if actifs else "aucun",
                ", ".join(pauses) if pauses else "aucun")

    def _clear_main(self):
        try:
            self.main_area.unbind_all("<MouseWheel>")
        except tk.TclError:
            pass
        for child in self.main_area.winfo_children():
            child.destroy()

    def _scrollable_page(self):
        canvas = tk.Canvas(self.main_area, bg=BG, highlightthickness=0, bd=0)
        scroll = ttk.Scrollbar(self.main_area, orient="vertical", command=canvas.yview)
        inner = tk.Frame(canvas, bg=BG)
        window = canvas.create_window((0, 0), window=inner, anchor="nw")
        inner.bind("<Configure>", lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(window, width=e.width))
        canvas.configure(yscrollcommand=scroll.set)
        canvas.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

        def on_wheel(event):
            if canvas.winfo_exists():
                canvas.yview_scroll(int(-event.delta / 120) * 3, "units")

        canvas.bind_all("<MouseWheel>", on_wheel)
        return inner

    def _page_heading(self, title, subtitle="", parent=None):
        target = parent if parent is not None else self.main_area
        tk.Label(target, text=title, bg=BG, fg=FG,
                 font=("Segoe UI", 18, "bold")).pack(anchor="w", pady=(8, 2))
        if subtitle:
            tk.Label(target, text=subtitle, bg=BG, fg=MUTED,
                     font=("Segoe UI", 9), wraplength=950, justify="left").pack(anchor="w", pady=(0, 14))

    def _card(self, parent, title, body, status=None, status_color=AMBER):
        card = tk.Frame(parent, bg=PANEL, padx=15, pady=13,
                        highlightthickness=1, highlightbackground=BORDER)
        tk.Label(card, text=title, bg=PANEL, fg=FG,
                 font=("Segoe UI", 10, "bold")).pack(anchor="w")
        body_label = tk.Label(card, text=body, bg=PANEL, fg=MUTED,
                              font=("Segoe UI", 9), justify="left", wraplength=440)
        body_label.pack(anchor="w", pady=(7, 8))
        if status:
            tk.Label(card, text=status, bg=PANEL, fg=status_color,
                     font=("Segoe UI", 8, "bold")).pack(anchor="w")
        card.bind("<Configure>",
                  lambda e: body_label.configure(wraplength=max(150, e.width - 34)))
        return card

    def show_page(self, key):
        if getattr(self, "editor", None) is not None and self.editor.winfo_exists():
            self.current_text = self.editor.get("1.0", "end-1c")
        self.active_page = key
        self._clear_main()
        self._refresh_nav_buttons()

        if key in PAUSABLE_ENGINES and is_paused(key):
            self._show_paused_engine_page(key)
            return

        if key == "dashboard":
            self._show_dashboard()
        elif key == "validation":
            self._show_validation_page()
        elif key == "text":
            self._show_text_workspace()
        elif key == "unicode":
            self._show_unicode_page()
        elif key == "sandbox":
            self._show_sandbox_page()
        elif key == "urls":
            self._show_url_page()
        elif key in self.MODULE_INFO:
            self._show_module_page(key)

    def _find_button(self, parent, label):
        for child in parent.winfo_children():
            if isinstance(child, tk.Button) and child.cget("text") == label:
                return child
            found = self._find_button(child, label)
            if found is not None:
                return found
        return None

    def _show_paused_engine_page(self, key):
        label = next((lbl for lbl, k in self.MODULES if k == key),
                     ENGINE_STATUS.get(key, {}).get("nom", key))
        data = ENGINE_STATUS.get(key, {})
        self._page_heading(
            f"{label} — EN PAUSE",
            "Ce moteur est mis en pause : il est neutralisé dans toutes les analyses de l'application.")
        raison = PAUSE_REASONS.get(key, "Ce moteur a été mis en pause dans les réglages.")
        self._card(
            self.main_area,
            "Moteur en pause (non exécuté)",
            f"{raison}\n\nTant qu'il est en pause, ce moteur ne tourne ni dans « Analyser tout », "
            "ni lors de l'inspection de fichiers, ni seul. Tu peux le réactiver à tout moment.",
            "EN PAUSE — clique sur « Activer ce moteur » pour le remettre en service",
            status_color=AMBER,
        ).pack(fill="x", pady=5)

        actions = tk.Frame(self.main_area, bg=BG)
        actions.pack(fill="x", pady=12)
        activate_btn = self._button(
            actions, "Activer ce moteur",
            lambda k=key: self._toggle_engine_pause(k), primary=True)
        activate_btn.pack(side="left", padx=(0, 8))
        self._button(
            actions, "Ouvrir l'analyse de texte (moteurs actifs)",
            lambda: self.show_page("text")).pack(side="left")

        if data:
            total = data["tests_reussis"] + data["tests_echoues"]
            info = (f"Statut de test d'origine conservé pour information : {data['statut']} — "
                    f"{data['tests_reussis']}/{total} tests réussis — dernier test : {data['date_test']}. "
                    "Le code du moteur est conservé intact ; la mise en pause est réversible.")
            tk.Label(self.main_area, text=info, bg=BG, fg=MUTED,
                     font=("Segoe UI", 9), wraplength=950, justify="left").pack(anchor="w", pady=(4, 8))

    def _status_counts(self):
        counts = {"VERT": 0, "ORANGE": 0, "ROUGE": 0}
        for data in ENGINE_STATUS.values():
            counts[data["statut"]] = counts.get(data["statut"], 0) + 1
        return counts

    def _operational_count(self):
        return sum(1 for key, data in ENGINE_STATUS.items()
                   if key != "sandbox" and data.get("fonctionnel"))

    def _show_dashboard(self):
        body = self._scrollable_page()
        non_sandbox = [k for k in ENGINE_STATUS if k != "sandbox"]
        paused_total = sum(1 for k in non_sandbox if is_paused(k))
        active_total = len(non_sandbox) - paused_total
        self._page_heading(
            "Tableau de bord",
            "Inspection 100 % locale — seuls les moteurs actifs sont utilisés ; les moteurs en pause sont neutralisés.",
            parent=body)
        summary = tk.Frame(body, bg=BG)
        summary.pack(fill="x", pady=(0, 14))
        for title, text, status, color in [
            ("Moteurs actifs",
             "Les moteurs faibles, bruyants ou redondants démarrent en pause. Tu peux les activer ou les remettre en pause à tout moment.",
             f"{active_total} modules actifs · {paused_total} en pause (neutralisés)",
             GREEN),
            ("Inspection locale", "Les traitements sont conçus pour rester sur ce PC.", "Aucun envoi automatique", AMBER),
            ("Sécurité", "Les fichiers exécutables ne sont jamais lancés pendant l'analyse statique.", "Aucun lancement automatique", AMBER),
        ]:
            self._card(summary, title, text, status, status_color=color).pack(
                side="left", fill="both", expand=True, padx=(0, 9))
        buttons = tk.Frame(body, bg=BG)
        buttons.pack(fill="x", pady=(0, 12))
        self._button(buttons, "Voir le tableau de validation détaillé",
                     lambda: self.show_page("validation"), primary=True).pack(side="left", padx=(0, 8))
        self._button(buttons, "Gérer l'activation / la pause des moteurs",
                     lambda: self.show_page("settings")).pack(side="left")

        tk.Label(body, text="MOTEURS D'INSPECTION — CE QUE FAIT CHAQUE MOTEUR",
                 bg=BG, fg=FG, font=("Segoe UI", 12, "bold")).pack(anchor="w", pady=(6, 4))
        tk.Label(body, text="Clique sur une fiche pour ouvrir le moteur (et l'activer s'il est en pause).",
                 bg=BG, fg=MUTED, font=("Segoe UI", 9)).pack(anchor="w", pady=(0, 10))

        grid = tk.Frame(body, bg=BG)
        grid.pack(fill="both", expand=True)
        entries = [
            ("1 · Unicode", "unicode"),
            ("2 · Homoglyphes", "homoglyphs"),
            ("3 · Filigranes", "watermarks"),
            ("4 · Indices IA", "ai"),
            ("5 · HTML", "html"),
            ("6 · Sécurité des prompts", "prompts"),
            ("7 · Métadonnées", "metadata"),
            ("8 · SHA-256", "hash"),
            ("9 · Stéganographie", "steg"),
            ("10 · Liens et URL", "urls"),
            ("11 · Structure", "structure"),
            ("12 · Rapport forensic", "report"),
        ]
        for i, (title, target) in enumerate(entries):
            r, c = divmod(i, 3)
            data = ENGINE_STATUS.get(target, {})
            paused = is_paused(target)
            cell = tk.Frame(grid, bg=PANEL, padx=16, pady=14, cursor="hand2",
                            highlightthickness=1, highlightbackground=BORDER)
            cell.grid(row=r, column=c, sticky="nsew", padx=6, pady=6)
            tk.Label(cell, text=f"{title} [PAUSE]" if paused else title,
                     bg=PANEL, fg=MUTED if paused else "#ffffff",
                     font=("Segoe UI", 12, "bold")).pack(anchor="w")
            description = tk.Label(cell, text=data.get("description", ""), bg=PANEL,
                                   fg=MUTED if paused else "#ffffff",
                                   font=("Segoe UI", 11), justify="left", anchor="w",
                                   wraplength=310)
            description.pack(anchor="w", fill="x", pady=(8, 10))
            cell.bind("<Configure>",
                      lambda e, label=description: label.configure(
                          wraplength=max(180, e.width - 36)))
            if paused:
                state_label, state_color = "EN PAUSE — NE S'EXÉCUTE PAS", AMBER
            else:
                state_label = {"VERT": "ACTIF — VALIDÉ", "ORANGE": "ACTIF — NON VALIDÉ",
                               "ROUGE": "ACTIF — À CORRIGER"}.get(data.get("statut"), "ACTIF")
                state_color = {"VERT": GREEN, "ORANGE": AMBER, "ROUGE": "#ff7777"}.get(
                    data.get("statut"), MUTED)
            tk.Label(cell, text=state_label, bg=PANEL, fg=state_color,
                     font=("Segoe UI", 9, "bold")).pack(anchor="w")
            for widget in (cell, *cell.winfo_children()):
                widget.bind("<Button-1>", lambda _e, k=target: self.show_page(k))
        for c in range(3):
            grid.grid_columnconfigure(c, weight=1, uniform="engine")

    def _show_text_workspace(self):
        actifs, pauses = self._text_engines_summary()
        self._page_heading(
            "Analyse de texte",
            f"Moteurs actifs : {actifs}.\nMoteurs en pause (ignorés) : {pauses}. "
            "Pour changer cela, ouvre la page d'un moteur ou va dans Paramètres.")
        toolbar = tk.Frame(self.main_area, bg=PANEL, padx=10, pady=9)
        toolbar.pack(fill="x", pady=(0, 10))
        actions = [
            ("Ouvrir", self.open_file), ("Enregistrer", self.save_file),
            ("Copier", self.copy_text), ("Coller", self.paste_text),
            ("Effacer", self.clear_text), ("Analyser tout", self.analyze), ("Exporter rapport", self._export_report),
        ]
        for label, command in actions:
            self._button(toolbar, label, command, primary=(label == "Analyser tout")).pack(side="left", padx=3)

        panes = tk.PanedWindow(self.main_area, orient="horizontal", bg=BG,
                               sashwidth=6, bd=0, relief="flat")
        panes.pack(fill="both", expand=True)
        left = tk.Frame(panes, bg=PANEL)
        right = tk.Frame(panes, bg=PANEL)
        panes.add(left, minsize=330, stretch="always")
        panes.add(right, minsize=300, stretch="always")
        tk.Label(left, text="TEXTE À INSPECTER", bg=PANEL, fg=MUTED,
                 font=("Segoe UI", 9, "bold"), padx=12, pady=10).pack(anchor="w")
        self.editor = tk.Text(left, wrap="word", undo=True, bg=PANEL_DARK, fg=FG,
                              insertbackground=FG, selectbackground="#345b91",
                              relief="flat", bd=0, padx=14, pady=12,
                              font=("Consolas", 10))
        self.editor.pack(fill="both", expand=True, padx=9, pady=(0, 9))
        if self.current_text:
            self.editor.insert("1.0", self.current_text)
        tk.Label(right, text="RÉSULTATS", bg=PANEL, fg=MUTED,
                 font=("Segoe UI", 9, "bold"), padx=12, pady=10).pack(anchor="w")
        self.results = tk.Text(right, wrap="word", state="disabled", bg=PANEL_DARK,
                               fg=FG, relief="flat", bd=0, padx=14, pady=12,
                               font=("Segoe UI", 11), spacing2=3, spacing3=7)
        self.results.pack(fill="both", expand=True, padx=9, pady=(0, 9))
        self._configure_result_tags()
        self.results.configure(state="normal")
        self.results.insert("end", "Aucune analyse effectuée.\n\n")
        self.results.insert("end", f"Moteurs actifs : {actifs}.\n")
        self.results.insert("end", f"Moteurs en pause (ignorés) : {pauses}.\n")
        self.results.insert("end", "Les moteurs actifs sont exécutés localement, sans connexion réseau.")
        self.results.configure(state="disabled")

    def _configure_result_tags(self):
        self.results.tag_configure("danger", foreground="#ff7777")
        self.results.tag_configure("warning", foreground=AMBER)
        self.results.tag_configure("info", foreground="#8fbaff")
        self.results.tag_configure("heading", foreground="#ffffff",
                                   font=("Segoe UI", 13, "bold"))

    def _show_unicode_page(self):
        self._page_heading("1. Analyseur Unicode", "Détecte les caractères invisibles et spéciaux présents dans un texte.")
        data = ENGINE_STATUS["unicode"]
        total = data["tests_reussis"] + data["tests_echoues"]
        self._card(self.main_area, "État du moteur",
                   "Le module app.core.unicode_inspector est appelé par le bouton d'analyse.",
                   f"{data['statut']} — {data['tests_reussis']}/{total} tests réussis — "
                   f"dernier test : {data['date_test']}").pack(fill="x", pady=5)
        self._button(self.main_area, "Ouvrir l'espace d'analyse", lambda: self.show_page("text"), primary=True).pack(anchor="w", pady=12)

    def _show_sandbox_page(self):
        title, description, state = self.MODULE_INFO["sandbox"]
        self._page_heading(title, description)
        self._card(
            self.main_area,
            "Périmètre actuel",
            "Cette page contrôle l'état de la fonctionnalité Windows Sandbox, peut demander "
            "son activation et peut déposer une copie d'un fichier dans un dossier partagé "
            "en lecture seule.",
            "Contrôle de la fonctionnalité raccordé",
        ).pack(fill="x", pady=5)

        self.sandbox_status_var = tk.StringVar(value="Vérification de l'état de Windows Sandbox…")
        self.sandbox_detail_var = tk.StringVar(value="Aucune vérification effectuée.")
        status_panel = tk.Frame(
            self.main_area, bg=PANEL, padx=16, pady=15,
            highlightthickness=1, highlightbackground=BORDER,
        )
        status_panel.pack(fill="x", pady=(12, 8))
        tk.Label(status_panel, text="ÉTAT DE LA FONCTIONNALITÉ WINDOWS",
                 bg=PANEL, fg=MUTED, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        self.sandbox_status_label = tk.Label(
            status_panel, textvariable=self.sandbox_status_var,
            bg=PANEL, fg=AMBER, font=("Segoe UI", 14, "bold"),
        )
        self.sandbox_status_label.pack(anchor="w", pady=(9, 5))
        tk.Label(status_panel, textvariable=self.sandbox_detail_var,
                 bg=PANEL, fg=MUTED, font=("Segoe UI", 9),
                 wraplength=900, justify="left").pack(anchor="w")

        actions = tk.Frame(self.main_area, bg=BG)
        actions.pack(fill="x", pady=8)
        self._button(actions, "Ouvrir / installer Windows Sandbox",
                     self._open_or_install_sandbox, primary=True).pack(side="left", padx=(0, 8))
        self._button(actions, "Envoyer un fichier en Sandbox",
                     self._send_file_to_sandbox, primary=True).pack(side="left", padx=(0, 8))
        self._button(actions, "Vérifier à nouveau", self._refresh_sandbox_status).pack(side="left")

        warning = (
            "FONCTIONNEMENT DE LA SANDBOX : le bouton d'ouverture lance l'environnement "
            "Windows Sandbox standard. Si la fonctionnalité est désactivée, l'application peut "
            "demander son activation avec l'autorisation administrateur Windows (UAC). Un "
            "redémarrage peut être nécessaire. Le transfert de fichier place une COPIE dans un "
            "dossier temporaire dédié, monté en lecture seule ; le réseau, le presse-papiers, les "
            "imprimantes, l'audio, la vidéo et le GPU virtuel sont désactivés. Aucun fichier n'est "
            "ouvert ni exécuté automatiquement."
        )
        tk.Label(self.main_area, text=warning, bg="#3b2d20", fg="#ffd59a",
                 padx=14, pady=12, wraplength=930, justify="left",
                 font=("Segoe UI", 9, "bold")).pack(fill="x", pady=12)
        self._refresh_sandbox_status()

    def _refresh_sandbox_status(self):
        if check_sandbox_status is None:
            self.sandbox_status_var.set("Gestionnaire Sandbox introuvable")
            self.sandbox_detail_var.set(
                "Place sandbox_manager.py dans app/core/ ou à la racine du projet, "
                "puis relance l'application. Aucun contrôle n'a été effectué."
            )
            self.sandbox_status_label.configure(fg="#ff7777")
            self.status.set("Sandbox : gestionnaire introuvable.")
            return
        try:
            result = check_sandbox_status()
            self.sandbox_detail_var.set(result.message)
            if result.enabled:
                self.sandbox_status_var.set("FONCTIONNALITÉ ACTIVÉE")
                self.sandbox_status_label.configure(fg=GREEN)
                self.status.set("Sandbox : fonctionnalité Windows activée.")
            elif not result.supported_os:
                self.sandbox_status_var.set("SYSTÈME NON PRIS EN CHARGE")
                self.sandbox_status_label.configure(fg="#ff7777")
                self.status.set("Sandbox : système non pris en charge.")
            elif result.feature_state.lower() == "disabled":
                self.sandbox_status_var.set("FONCTIONNALITÉ DÉSACTIVÉE")
                self.sandbox_status_label.configure(fg=AMBER)
                self.status.set("Sandbox : fonctionnalité désactivée.")
            else:
                self.sandbox_status_var.set("ÉTAT INCONNU — À VÉRIFIER")
                self.sandbox_status_label.configure(fg="#ff7777")
                self.status.set("Sandbox : état non confirmé par Windows.")
        except Exception as exc:
            self.sandbox_status_var.set("ERREUR DE VÉRIFICATION")
            self.sandbox_detail_var.set(f"La vérification a échoué : {exc}")
            self.sandbox_status_label.configure(fg="#ff7777")
            self.status.set("Sandbox : échec de la vérification.")

    def _send_file_to_sandbox(self):
        """Copie un fichier choisi dans un dossier hôte en lecture seule pour Sandbox."""
        if open_file_in_sandbox is None:
            messagebox.showerror(
                "Gestionnaire Sandbox introuvable",
                "Le module app/core/sandbox_manager.py n'est pas disponible. Aucun fichier n'a été transmis.",
            )
            return
        chosen = filedialog.askopenfilename(
            title="Choisir un fichier à inspecter dans Windows Sandbox",
            filetypes=[("Tous les fichiers", "*.*")],
        )
        if not chosen:
            return
        confirmed = messagebox.askyesno(
            "Transférer une copie dans Windows Sandbox",
            "Une COPIE du fichier sera placée dans un dossier temporaire et partagée en lecture seule. "
            "Le réseau et le presse-papiers seront désactivés dans la Sandbox.\n\n"
            "Le fichier ne sera pas ouvert ni exécuté automatiquement.\n\nContinuer ?",
            icon="warning",
        )
        if not confirmed:
            return
        ok, detail = open_file_in_sandbox(chosen)
        if ok:
            self.status.set("Sandbox : copie transmise en lecture seule — aucun lancement automatique.")
            messagebox.showinfo("Windows Sandbox", detail)
        else:
            self.status.set("Sandbox : transfert non effectué.")
            messagebox.showerror("Transfert impossible", detail)
        self._refresh_sandbox_status()

    def _open_or_install_sandbox(self):
        """Ouvre Windows Sandbox si elle est active, sinon demande son activation."""
        if check_sandbox_status is None:
            messagebox.showerror(
                "Gestionnaire Sandbox introuvable",
                "Le module sandbox_manager.py est introuvable. Vérifie son emplacement : "
                "app/core/ ou racine du projet.",
            )
            return

        try:
            status = check_sandbox_status()
        except Exception as exc:
            messagebox.showerror(
                "Vérification impossible",
                f"Impossible de vérifier Windows Sandbox : {exc}",
            )
            self._refresh_sandbox_status()
            return

        if not status.supported_os:
            messagebox.showerror("Windows non pris en charge", status.message)
            self._refresh_sandbox_status()
            return

        if not status.enabled:
            if status.feature_state.lower() == "disabled":
                answer = messagebox.askyesno(
                    "Installer Windows Sandbox",
                    "Windows Sandbox n'est pas activée.\n\n"
                    "Souhaites-tu demander à Windows de l'installer maintenant ? "
                    "Windows affichera une demande d'autorisation administrateur (UAC).\n\n"
                    "Un redémarrage sera probablement nécessaire. Le logiciel ne pourra "
                    "ouvrir la Sandbox qu'après l'installation et, si demandé, le redémarrage.",
                    icon="warning",
                )
                if answer:
                    self._activate_sandbox()
            else:
                messagebox.showwarning(
                    "État de Windows Sandbox non confirmé",
                    f"Windows n'a pas confirmé que la fonctionnalité est activée.\n\n"
                    f"{status.message}\n\nAucune commande de lancement n'a été exécutée.",
                )
            self._refresh_sandbox_status()
            return

        # La fonctionnalité est déclarée activée : on lance uniquement le bac à sable vide.
        windows_dir = Path(os.environ.get("WINDIR", r"C:\Windows"))
        executable = windows_dir / "System32" / "WindowsSandbox.exe"
        try:
            if executable.is_file():
                subprocess.Popen([str(executable)], close_fds=True)
            else:
                # Windows peut résoudre l'exécutable via le chemin système.
                subprocess.Popen(["WindowsSandbox.exe"], close_fds=True)
            self.status.set("Windows Sandbox : demande d'ouverture envoyée.")
            self.sandbox_detail_var.set(
                "Windows Sandbox a reçu la demande d'ouverture. Le démarrage peut prendre "
                "quelques instants. Aucun fichier ni aucune URL n'a été transmis."
            )
        except FileNotFoundError:
            messagebox.showerror(
                "Programme Windows Sandbox introuvable",
                "Windows indique que la fonctionnalité est activée, mais WindowsSandbox.exe "
                "est introuvable. Si tu viens de l'installer, redémarre Windows puis réessaie. "
                "Sinon, il faudra réparer l'installation de la fonctionnalité Windows Sandbox.",
            )
        except OSError as exc:
            messagebox.showerror(
                "Ouverture impossible",
                f"Windows n'a pas pu démarrer Windows Sandbox : {exc}",
            )
        self._refresh_sandbox_status()

    def _activate_sandbox(self):
        if request_sandbox_activation is None:
            messagebox.showerror(
                "Gestionnaire introuvable",
                "Le module sandbox_manager.py n'a pas été trouvé. Aucune demande d'activation n'a été envoyée.",
            )
            return
        confirmed = messagebox.askyesno(
            "Autorisation Windows requise",
            "Cette action va demander à Windows l'autorisation administrateur (UAC) "
            "pour activer la fonctionnalité Windows Sandbox. Aucun fichier ne sera lancé.\n\n"
            "Souhaites-tu continuer ?",
            icon="warning",
        )
        if not confirmed:
            return
        try:
            started, message = request_sandbox_activation()
            if started:
                messagebox.showinfo("Demande transmise à Windows", message)
                self.sandbox_status_var.set("ACTIVATION DEMANDÉE — NON CONFIRMÉE")
                self.sandbox_detail_var.set(
                    "La demande UAC a été lancée. Cela ne confirme pas que l'activation est terminée. "
                    "Accepte la demande Windows, attends la fin, redémarre si Windows le demande, "
                    "puis clique sur « Vérifier à nouveau »."
                )
                self.sandbox_status_label.configure(fg=AMBER)
                self.status.set("Sandbox : demande d'activation transmise, résultat à confirmer.")
            else:
                messagebox.showerror("Activation non confirmée", message)
                self.sandbox_detail_var.set(message)
                self.sandbox_status_var.set("ACTIVATION NON CONFIRMÉE")
                self.sandbox_status_label.configure(fg="#ff7777")
        except Exception as exc:
            messagebox.showerror("Erreur", f"La demande d'activation a échoué : {exc}")

    def _show_url_page(self):
        data = ENGINE_STATUS["urls"]
        total = data["tests_reussis"] + data["tests_echoues"]
        self._page_heading(
            "10. Liens et URL",
            "Colle une adresse Internet : le moteur rend un verdict et liste toutes les "
            "anomalies sans contacter de serveur. Tu peux ensuite lancer une recherche "
            "approfondie sur Internet (adresses IP, domaine et titulaire, DNS et courriel, "
            "protections MTA-STS/DKIM/BIMI, sous-domaines, historique, analyses publiques, "
            "ports observés, serveur web, en-têtes, page, robots.txt, sitemap et certificat), "
            "après confirmation. L'ouverture dans Windows Sandbox reste elle aussi manuelle.",
        )
        self._card(
            self.main_area, "État du moteur", data["description"],
            f"{data['statut']} — {data['tests_reussis']}/{total} tests réussis — "
            f"dernier test : {data['date_test']}").pack(fill="x", pady=(0, 10))

        box = tk.Frame(self.main_area, bg=PANEL, padx=16, pady=14,
                       highlightthickness=1, highlightbackground=BORDER)
        box.pack(fill="x", pady=(0, 8))
        tk.Label(box, text="QUELLE ADRESSE VEUT-TU EXAMINER ?", bg=PANEL, fg="#ffffff",
                 font=("Segoe UI", 11, "bold")).pack(anchor="w")
        tk.Label(box, text="Exemple : https://www.exemple.fr/page — appuie sur Entrée ou sur le bouton.",
                 bg=PANEL, fg=MUTED, font=("Segoe UI", 9)).pack(anchor="w", pady=(4, 9))
        row = tk.Frame(box, bg=PANEL)
        row.pack(fill="x")
        self.url_entry = tk.Entry(row, bg=PANEL_DARK, fg="#ffffff", insertbackground="white",
                                  relief="flat", bd=0, font=("Segoe UI", 11))
        self.url_entry.pack(side="left", fill="x", expand=True, ipady=9, padx=(0, 10))
        self.url_entry.bind("<Return>", lambda _e: self._analyze_url_field())
        analyse_button = self._button(row, "Analyser cette adresse", self._analyze_url_field, primary=True)
        analyse_button.configure(font=("Segoe UI", 9, "bold"), padx=16)
        analyse_button.pack(side="right")
        self.url_analysed = None
        self.sandbox_button = self._button(row, "Ouvrir dans Windows Sandbox",
                                           self._open_url_in_sandbox)
        self.sandbox_button.configure(font=("Segoe UI", 9, "bold"), padx=12,
                                      state="disabled")
        self.sandbox_button.pack(side="right", padx=(0, 8))

        tools = tk.Frame(self.main_area, bg=BG)
        tools.pack(fill="x", pady=(0, 8))
        self.url_save_button = self._button(tools, "Enregistrer la fiche (.txt)",
                                            self._save_url_sheet)
        self.url_save_button.configure(font=("Segoe UI", 9, "bold"), state="disabled")
        self.url_save_button.pack(side="left")
        self.url_copy_button = self._button(tools, "Copier la fiche",
                                            self._copy_url_sheet)
        self.url_copy_button.configure(font=("Segoe UI", 9, "bold"), state="disabled")
        self.url_copy_button.pack(side="left", padx=(8, 0))
        tk.Label(tools, text="Fiche TXT locale — aucun envoi réseau.",
                 bg=BG, fg=MUTED, font=("Segoe UI", 9)).pack(side="left", padx=(12, 0))
        self.network_button = self._button(
            tools, "Recherche complète sur Internet", self._start_network_lookup)
        self.network_button.configure(font=("Segoe UI", 9, "bold"), padx=14,
                                      state="disabled")
        self.network_button.pack(side="right")

        tk.Label(self.main_area,
                 text="Le verdict repose sur des règles vérifiables et reste hors ligne. "
                      "Un résultat sans anomalie ne prouve pas que le site est sûr. "
                      "La recherche Internet complète est une action séparée : elle "
                      "vérifie le DNS, le courriel, les certificats, les ports déjà "
                      "observés, l'historique et les redirections, uniquement après ta "
                      "confirmation, et envoie l'adresse à des annuaires publics.",
                 bg="#3b2d20", fg="#ffd59a", padx=14, pady=8, wraplength=900,
                 justify="left").pack(fill="x", pady=(0, 8))

        self.url_result = tk.Text(self.main_area, wrap="word", state="disabled", bg=PANEL_DARK,
                                  fg=FG, relief="flat", bd=0, padx=14, pady=12,
                                  font=("Segoe UI", 11), spacing2=3, spacing3=7)
        self.url_result.pack(fill="both", expand=True)
        self.url_result.tag_configure("danger", foreground="#ff7777")
        self.url_result.tag_configure("warning", foreground=AMBER)
        self.url_result.tag_configure("info", foreground="#8fbaff")
        self.url_result.tag_configure("ok", foreground=GREEN)
        self.url_result.tag_configure("muted", foreground=MUTED)
        self.url_result.tag_configure("heading", foreground="#ffffff",
                                      font=("Segoe UI", 13, "bold"))
        self.url_result.tag_configure("verdict_danger", foreground="#ff7777",
                                      font=("Segoe UI", 16, "bold"))
        self.url_result.tag_configure("verdict_warning", foreground=AMBER,
                                      font=("Segoe UI", 16, "bold"))
        self.url_result.tag_configure("verdict_ok", foreground=GREEN,
                                      font=("Segoe UI", 16, "bold"))
        self.url_details = None
        self.url_sheet = None
        self._set_url_result("Colle une adresse ci-dessus pour l'examiner.")

    def _set_url_result(self, message):
        self.url_result.configure(state="normal")
        self.url_result.delete("1.0", "end")
        self.url_result.insert("end", message + "\n", "info")
        self.url_result.configure(state="disabled")

    def _analyze_url_field(self):
        raw = self.url_entry.get().strip()
        if not raw:
            messagebox.showinfo("Adresse vide",
                                "Colle une adresse, par exemple https://www.exemple.fr/page.")
            return
        if "://" in raw or re.match(r"(?i)^[a-z][a-z0-9+.\-]*:", raw):
            target = raw
        else:
            target = "https://" + raw
        try:
            details = describe_url(target)
        except ValueError as exc:
            messagebox.showerror("Adresse mal formée", str(exc))
            self.url_result.configure(state="normal")
            self.url_result.delete("1.0", "end")
            self.url_result.insert("end", f"Adresse non reconnue : {exc}\n", "warning")
            self.url_result.configure(state="disabled")
            self.url_details = None
            self.url_sheet = None
            self.url_analysed = None
            self.sandbox_button.configure(state="disabled")
            self.network_button.configure(state="disabled", text="Recherche complète sur Internet")
            self.url_save_button.configure(state="disabled")
            self.url_copy_button.configure(state="disabled")
            self.status.set("Adresse non reconnue.")
            return
        self.url_result.configure(state="normal")
        self.url_result.delete("1.0", "end")
        self.url_result.insert("end", f"Adresse examinée : {mask_url_credentials(target)}\n", "heading")
        if details["schema_ajoute"]:
            self.url_result.insert("end",
                                   "« https:// » a été ajouté automatiquement pour l'analyse.\n")
        self.url_result.insert("end", "\n")
        for tag, text in url_sheet_lines(details):
            self.url_result.insert("end", text + "\n", tag)
        self.url_result.see("1.0")
        self.url_result.configure(state="disabled")
        self.url_details = details
        self.url_sheet = url_sheet_text(details)
        sandbox_ready = details["schema"] in {"http", "https"} and bool(details["hote"])
        self.url_analysed = target if sandbox_ready else None
        self.sandbox_button.configure(state="normal" if sandbox_ready else "disabled")
        can_search = bool(sandbox_ready and not details.get("identifiants"))
        self.network_button.configure(state="normal" if can_search else "disabled",
                                      text="Recherche complète sur Internet")
        self.url_save_button.configure(state="normal")
        self.url_copy_button.configure(state="normal")
        verdict = details["verdict"]
        self.status.set(
            f"Verdict : {verdict['libelle']} — {len(details['anomalies'])} anomalie(s), "
            f"{verdict['graves']} grave(s).")
        if not sandbox_ready:
            self.status.set(
                f"Verdict : {verdict['libelle']} — ouverture Sandbox impossible pour ce type d'adresse.")

    def _save_url_sheet(self):
        sheet = getattr(self, "url_sheet", None)
        details = getattr(self, "url_details", None) or {}
        if not sheet:
            messagebox.showinfo("Aucune fiche",
                                "Analyse d'abord une adresse, puis enregistre sa fiche.")
            return
        domain = re.sub(r"[^A-Za-z0-9._-]+", "_", details.get("domaine") or "adresse")
        stamp = datetime.now().strftime("%Y%m%d-%H%M")
        documents = Path.home() / "Documents"
        initial_dir = documents if documents.is_dir() else Path.home()
        path = filedialog.asksaveasfilename(
            title="Enregistrer la fiche de l'adresse",
            initialdir=str(initial_dir),
            initialfile=f"FICHE_URL_{domain}_{stamp}.txt",
            defaultextension=".txt",
            filetypes=[("Fichier texte", "*.txt")])
        if not path:
            self.status.set("Enregistrement de la fiche annulé.")
            return
        try:
            write_text_file(path, sheet)
        except OSError as exc:
            messagebox.showerror("Enregistrement impossible", str(exc))
            return
        messagebox.showinfo("Fiche enregistrée", f"Fiche enregistrée :\n{path}")
        self.status.set(f"Fiche enregistrée : {Path(path).name}")

    def _copy_url_sheet(self):
        sheet = getattr(self, "url_sheet", None)
        if not sheet:
            messagebox.showinfo("Aucune fiche",
                                "Analyse d'abord une adresse, puis copie sa fiche.")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(sheet)
        self.status.set("Fiche copiée dans le presse-papiers.")

    def _start_network_lookup(self):
        target = getattr(self, "url_analysed", None)
        details = getattr(self, "url_details", None) or {}
        if not target:
            messagebox.showinfo(
                "Aucune adresse analysée",
                "Analyse d'abord une adresse, puis lance la recherche sur Internet.")
            return
        if details.get("identifiants"):
            messagebox.showwarning(
                "Identifiants dans l'adresse",
                "Retire l'identifiant ou le mot de passe de l'adresse avant "
                "toute recherche réseau.")
            return
        verdict = details.get("verdict") or {}
        sources = "\n".join(f"• {text}" for text in NETWORK_SOURCES.values())
        warning = ""
        if verdict.get("niveau") == "danger":
            warning = (f"\nATTENTION : le verdict statique est « {verdict.get('libelle')} ».\n"
                       "La recherche ne rend pas ce lien plus sûr.\n")
        message = (
            "Cette recherche sort sur Internet. Le programme va interroger :\n\n"
            f"{sources}\n\n"
            "Elle vérifie le DNS complet, le courriel (SPF/DMARC, MTA-STS, TLS-RPT, BIMI, "
            "DKIM), les certificats publics, les ports déjà observés, l'historique du site, "
            "les analyses publiques urlscan, les redirections, security.txt et le certificat "
            "TLS, puis elle lit la page d'accueil, robots.txt et sitemap.xml sans exécuter "
            "aucun script. Compte environ 10 secondes.\n\n"
            f"Adresse analysée : {mask_url_credentials(target)}\n"
            "Seuls le domaine et l'IP sont transmis aux annuaires ; le chemin, "
            "les paramètres et l'ancre restent sur ce PC.\n"
            f"{warning}\n"
            "Ces services verront l'adresse demandée et ton adresse IP. "
            "Aucune requête n'est faite sans ton accord.\n\n"
            "Continuer ?")
        if not messagebox.askyesno("Recherche sur Internet", message, icon="warning"):
            self.status.set("Recherche réseau annulée.")
            return
        self.network_button.configure(state="disabled", text="Recherche en cours…")
        self.status.set("Recherche réseau en cours — environ 10 secondes…")

        def worker():
            try:
                result = perform_lookup(target)
                error = None
            except Exception as exc:
                result, error = None, str(exc)
            try:
                self.root.after(0, self._network_lookup_done, result, error)
            except (RuntimeError, tk.TclError):
                pass

        threading.Thread(target=worker, daemon=True).start()

    def _network_lookup_done(self, result, error):
        button = getattr(self, "network_button", None)
        try:
            if button is not None and button.winfo_exists():
                details = getattr(self, "url_details", None) or {}
                can_search = bool(getattr(self, "url_analysed", None)
                                  and not details.get("identifiants"))
                button.configure(state="normal" if can_search else "disabled",
                                 text="Recherche complète sur Internet")
        except tk.TclError:
            pass
        if error:
            messagebox.showerror("Recherche impossible", error)
            self.status.set(f"Recherche réseau impossible — {error}")
            return
        self.network_result = result
        self.network_sheet = network_report_text(result)
        missing = len(result.get("erreurs", []))
        self.status.set(
            "Recherche réseau terminée." if not missing else
            f"Recherche réseau terminée — {missing} information(s) indisponible(s).")
        self._show_network_report(result)

    def _show_network_report(self, result):
        previous = getattr(self, "network_window", None)
        try:
            if previous is not None and previous.winfo_exists():
                previous.destroy()
        except tk.TclError:
            pass
        window = tk.Toplevel(self.root)
        window.title("Recherche réseau — "
                     + (result.get("domaine") or result.get("hote") or "adresse"))
        window.geometry("1080x880")
        window.configure(bg=BG)
        window.transient(self.root)
        window.lift()
        header = tk.Frame(window, bg=BG, padx=18, pady=13)
        header.pack(fill="x")
        tk.Label(header, text="RECHERCHE RÉSEAU RÉELLE", bg=BG, fg="#ffffff",
                 font=("Segoe UI", 17, "bold")).pack(anchor="w")
        tk.Label(header, text=(
            "Résultat obtenu après ta confirmation. Les services interrogés ont vu "
            "l'adresse et ton IP. La page a été lue comme du texte, sans exécuter de script. "
            "Aucune donnée n'est conservée par le programme."),
            bg=BG, fg=MUTED, font=("Segoe UI", 9), wraplength=980,
            justify="left").pack(anchor="w", pady=(3, 0))
        body = tk.Frame(window, bg=PANEL_DARK)
        body.pack(fill="both", expand=True, padx=18, pady=(0, 8))
        text = tk.Text(body, wrap="word", state="disabled", bg=PANEL_DARK, fg=FG,
                       relief="flat", bd=0, padx=16, pady=14,
                       font=("Segoe UI", 10), spacing2=3, spacing3=6)
        scroll = tk.Scrollbar(body, command=text.yview, bg=PANEL, troughcolor=PANEL_DARK,
                              activebackground=BORDER, relief="flat", bd=0)
        text.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        text.pack(side="left", fill="both", expand=True)
        text.tag_configure("heading", foreground="#ffffff",
                           font=("Segoe UI", 13, "bold"))
        text.tag_configure("text", foreground=FG)
        text.tag_configure("muted", foreground=MUTED)
        text.tag_configure("ok", foreground=GREEN)
        text.tag_configure("warning", foreground=AMBER)
        text.tag_configure("danger", foreground="#ff7777")
        text.configure(state="normal")
        for tag, line in network_report_lines(result):
            if line == "RECHERCHE RÉSEAU RÉELLE":
                continue
            text.insert("end", line + "\n", tag)
        text.see("1.0")
        text.configure(state="disabled")
        footer = tk.Frame(window, bg=BG, padx=18, pady=12)
        footer.pack(fill="x")
        save = self._button(footer, "Enregistrer le rapport (.txt)",
                            self._save_network_report, primary=True)
        save.configure(font=("Segoe UI", 9, "bold"))
        save.pack(side="left")
        copy = self._button(footer, "Copier le rapport", self._copy_network_report)
        copy.configure(font=("Segoe UI", 9, "bold"))
        copy.pack(side="left", padx=(8, 0))
        close = self._button(footer, "Fermer", window.destroy)
        close.configure(font=("Segoe UI", 9, "bold"))
        close.pack(side="right")
        tk.Label(footer, text="Rapport TXT local — aucune donnée conservée.",
                 bg=BG, fg=MUTED, font=("Segoe UI", 9)).pack(side="left", padx=(12, 0))
        self.network_window = window
        self.network_text = text

    def _save_network_report(self):
        sheet = getattr(self, "network_sheet", None)
        result = getattr(self, "network_result", None) or {}
        if not sheet:
            messagebox.showinfo("Aucun rapport",
                                "Lance d'abord une recherche sur Internet.")
            return
        domain = re.sub(r"[^A-Za-z0-9._-]+", "_",
                        result.get("domaine") or result.get("hote") or "adresse")
        stamp = datetime.now().strftime("%Y%m%d-%H%M")
        documents = Path.home() / "Documents"
        initial_dir = documents if documents.is_dir() else Path.home()
        path = filedialog.asksaveasfilename(
            title="Enregistrer le rapport de recherche réseau",
            initialdir=str(initial_dir),
            initialfile=f"RECHERCHE_RESEAU_{domain}_{stamp}.txt",
            defaultextension=".txt",
            filetypes=[("Fichier texte", "*.txt")])
        if not path:
            self.status.set("Enregistrement du rapport annulé.")
            return
        try:
            write_text_file(path, sheet)
        except OSError as exc:
            messagebox.showerror("Enregistrement impossible", str(exc))
            return
        messagebox.showinfo("Rapport enregistré", f"Rapport enregistré :\n{path}")
        self.status.set(f"Rapport réseau enregistré : {Path(path).name}")

    def _copy_network_report(self):
        sheet = getattr(self, "network_sheet", None)
        if not sheet:
            messagebox.showinfo("Aucun rapport",
                                "Lance d'abord une recherche sur Internet.")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(sheet)
        self.status.set("Rapport réseau copié dans le presse-papiers.")

    def _open_url_in_sandbox(self):
        target = getattr(self, "url_analysed", None)
        if not target:
            messagebox.showinfo("Aucune adresse analysée",
                                "Analyse d'abord une adresse, puis clique sur ce bouton.")
            return
        if open_url_in_sandbox is None:
            messagebox.showerror("Sandbox indisponible",
                                 "Le module Sandbox est absent de cette installation.")
            return
        details = getattr(self, "url_details", None) or {}
        verdict = details.get("verdict") or {}
        if details.get("identifiants"):
            messagebox.showwarning(
                "Mot de passe dans l'adresse",
                "L'adresse contient un identifiant ou un mot de passe. "
                "Retire-le avant toute ouverture : la Sandbox protège le PC, "
                "pas les comptes.")
            return
        warning = ""
        if verdict.get("niveau") == "danger":
            warning = ("\nCe lien est TRÈS SUSPECT : des anomalies graves ont été "
                       "détectées. Ne saisis aucun identifiant et ferme la page "
                       "au moindre doute.\n")
        confirmed = messagebox.askyesno(
            "Ouvrir dans Windows Sandbox",
            f"Adresse : {mask_url_credentials(target)}\n"
            f"Verdict : {verdict.get('libelle', 'non disponible')} — "
            f"{verdict.get('total', 0)} anomalie(s).\n"
            f"{warning}\n"
            "La Sandbox va démarrer et ouvrir cette page dans son navigateur.\n"
            "Le réseau y sera activé, car une page ne peut pas se charger sans lui.\n\n"
            "- L'application elle-même ne contacte aucun serveur.\n"
            "- La Sandbox protège le PC, pas les comptes : ne saisis aucun mot de passe.\n"
            "- Rien ne s'ouvre sans ce clic et cette confirmation.\n\n"
            "Continuer ?")
        if not confirmed:
            self.status.set("Ouverture en Sandbox annulée.")
            return
        started, message = open_url_in_sandbox(target)
        if started:
            messagebox.showinfo("Sandbox", message)
            self.status.set("Sandbox : ouverture demandée — résultat non vérifié automatiquement.")
        else:
            messagebox.showerror("Sandbox indisponible", message)
            self.status.set("Sandbox : ouverture impossible.")

    def _show_module_page(self, key):
        title, description, fallback_state = self.MODULE_INFO[key]
        self._page_heading(title, description)
        data = ENGINE_STATUS.get(key)
        if data:
            total = data["tests_reussis"] + data["tests_echoues"]
            state = (f"{data['statut']} — {data['tests_reussis']}/{total} tests réussis — "
                     f"dernier test : {data['date_test']}")
        else:
            state = fallback_state
        self._card(self.main_area, "État du moteur", description, state).pack(fill="x", pady=5)
        if key == "files":
            self._button(self.main_area, "Choisir un fichier à inspecter",
                         self._inspect_selected_file, primary=True).pack(anchor="w", pady=12)
            tk.Label(self.main_area, text="Cette version inspecte les métadonnées système, l'empreinte SHA-256, les signatures de fichiers et le contenu textuel des formats pris en charge.",
                     bg=PANEL, fg=MUTED, padx=14, pady=14, wraplength=900,
                     justify="left").pack(fill="x", pady=8)
        elif key == "settings":
            tk.Label(self.main_area, text="Traitement local par défaut. La recherche Internet n'est lancée que par le bouton dédié de la page Liens et URL, après confirmation. Aucun historique automatique. Aucun fichier n'est exécuté pendant l'inspection.",
                     bg=PANEL, fg=FG, padx=14, pady=14, wraplength=950,
                     justify="left").pack(fill="x", pady=(8, 14))

            tk.Label(self.main_area, text="ACTIVATION / MISE EN PAUSE DES MOTEURS DE TEXTE",
                     bg=BG, fg=FG, font=("Segoe UI", 11, "bold")).pack(anchor="w", pady=(4, 4))
            tk.Label(self.main_area,
                     text="Un moteur en pause n'est jamais exécuté (ni « Analyser tout », ni inspection de fichiers, ni analyse seule). Ton choix est mémorisé au prochain démarrage.",
                     bg=BG, fg=MUTED, font=("Segoe UI", 9), wraplength=950,
                     justify="left").pack(anchor="w", pady=(0, 8))

            panel = tk.Frame(self.main_area, bg=PANEL, padx=14, pady=12,
                             highlightthickness=1, highlightbackground=BORDER)
            panel.pack(fill="x", pady=(0, 12))
            pausable_order = ("unicode", "homoglyphs", "watermarks", "ai",
                              "html", "prompts", "steg", "urls")
            for k in pausable_order:
                row = tk.Frame(panel, bg=PANEL)
                row.pack(fill="x", pady=4)
                lbl = next((l for l, mk in self.MODULES if mk == k), k)
                paused = is_paused(k)
                tk.Label(row, text=lbl, bg=PANEL, fg=FG,
                         font=("Segoe UI", 9, "bold"), width=32, anchor="w").pack(side="left")
                tk.Label(row, text="EN PAUSE" if paused else "ACTIF",
                         bg=PANEL, fg=AMBER if paused else GREEN,
                         font=("Segoe UI", 9, "bold"), width=12, anchor="w").pack(side="left")
                self._button(
                    row, "Activer" if paused else "Mettre en pause",
                    lambda mk=k: self._toggle_engine_pause(mk, refresh_key="settings"),
                    primary=paused).pack(side="left")

            self._button(self.main_area, "Rétablir les moteurs recommandés",
                         self._reset_default_paused).pack(anchor="w", pady=(2, 6))
            tk.Label(self.main_area,
                     text="Réglage recommandé : Unicode, Homoglyphes, HTML et Liens/URL actifs ; Filigranes, Indices IA, Prompts et Stéganographie en pause. Préférences enregistrées hors du dossier de l'application (%APPDATA%\\AI_Text_Inspector_V1).",
                     bg=BG, fg=MUTED, font=("Segoe UI", 8), wraplength=950,
                     justify="left").pack(anchor="w")
        elif key == "report":
            self._button(self.main_area, "Exporter le dernier rapport",
                         self._export_report, primary=True).pack(anchor="w", pady=12)
        elif key in {"metadata", "hash", "structure"}:
            self._button(self.main_area, "Choisir un fichier à analyser",
                         self._inspect_selected_file).pack(anchor="w", pady=12)
        else:
            actions = tk.Frame(self.main_area, bg=BG)
            actions.pack(fill="x", pady=12)
            self._button(actions, "Analyser le texte actuel",
                         lambda k=key: self._run_single_engine(k), primary=True).pack(side="left", padx=(0, 8))
            if key in PAUSABLE_ENGINES:
                self._button(actions, "Mettre ce moteur en pause",
                             lambda k=key: self._toggle_engine_pause(k)).pack(side="left")

    def _show_validation_page(self):
        counts = self._status_counts()
        self._page_heading(
            "Validation des moteurs",
            "Chaque moteur possède un dossier de tests avec des fichiers normaux, piégés et "
            "malformés. Le statut ci-dessous reflète les tests réellement exécutés.",
        )
        summary = tk.Frame(self.main_area, bg=BG)
        summary.pack(fill="x", pady=(0, 10))
        paused_count = sum(1 for k in ENGINE_STATUS if is_paused(k))
        for label, value, color in [
            ("MOTEURS TESTÉS", f"{self._operational_count()}/12", GREEN),
            ("EN PAUSE", paused_count, AMBER),
            ("VALIDÉS", counts["VERT"], GREEN),
            ("NON VALIDÉS", counts["ORANGE"], AMBER),
            ("À CORRIGER", counts["ROUGE"], "#ff7777"),
            ("DERNIER TEST", LAST_TEST_DATE, FG),
        ]:
            box = tk.Frame(summary, bg=PANEL, padx=16, pady=10,
                           highlightthickness=1, highlightbackground=BORDER)
            box.pack(side="left", fill="x", expand=True, padx=(0, 8))
            tk.Label(box, text=label, bg=PANEL, fg=MUTED,
                     font=("Segoe UI", 8, "bold")).pack(anchor="w")
            tk.Label(box, text=str(value), bg=PANEL, fg=color,
                     font=("Segoe UI", 16, "bold")).pack(anchor="w", pady=(3, 0))

        style = ttk.Style()
        style.configure("Validation.Treeview", background=PANEL_DARK,
                        fieldbackground=PANEL_DARK, foreground=FG,
                        rowheight=27, borderwidth=0)
        style.configure("Validation.Treeview.Heading", background=PANEL,
                        foreground=FG, font=("Segoe UI", 8, "bold"))
        style.map("Validation.Treeview",
                  background=[("selected", "#2c3d59")],
                  foreground=[("selected", "white")])

        table = ttk.Treeview(self.main_area,
                             columns=("teste", "version", "validation", "date", "tests"),
                             show="tree headings", style="Validation.Treeview", height=13)
        table.heading("#0", text="Moteur")
        table.column("#0", width=240, anchor="w")
        for col, title, width in [
            ("teste", "Testé", 85), ("version", "Version", 70),
            ("validation", "Validation", 120), ("date", "Dernier test", 110),
            ("tests", "Tests", 90),
        ]:
            table.heading(col, text=title)
            table.column(col, width=width, anchor="w")
        table.tag_configure("VERT", foreground=GREEN)
        table.tag_configure("ORANGE", foreground=AMBER)
        table.tag_configure("ROUGE", foreground="#ff7777")
        table.tag_configure("PAUSE", foreground=AMBER)
        for key, data in ENGINE_STATUS.items():
            total = data["tests_reussis"] + data["tests_echoues"]
            if is_paused(key):
                table.insert("", "end", iid=key, text=data["nom"],
                             values=("EN PAUSE", data["version"], "NEUTRALISÉ",
                                     data["date_test"], "non exécuté"),
                             tags=("PAUSE",))
                continue
            teste = "PARTIEL" if key == "sandbox" else ("OUI" if data.get("fonctionnel") else "NON")
            validation = "VALIDÉ" if data["statut"] == "VERT" else "NON VALIDÉ"
            table.insert("", "end", iid=key, text=data["nom"],
                         values=(teste, data["version"], validation, data["date_test"],
                                 f"{data['tests_reussis']}/{total}" if total else "à exécuter"),
                         tags=(data["statut"],))
        table.pack(fill="both", expand=True)
        table.bind("<<TreeviewSelect>>", lambda _e: self._show_engine_detail(table))

        self.validation_detail = tk.Label(
            self.main_area,
            text="Sélectionne un moteur pour afficher ses anomalies détectées et ses faux positifs.",
            bg=PANEL, fg=FG, padx=14, pady=10, wraplength=1020,
            justify="left", anchor="w", font=("Segoe UI", 9))
        self.validation_detail.pack(fill="x", pady=(8, 0))
        tk.Label(self.main_area,
                 text="TESTÉ = le moteur a été exécuté sur ses fichiers de test et a produit les "
                      "résultats attendus. VALIDÉ = le comportement est déterministe et fiable sur "
                      "tous les cas déclarés. NON VALIDÉ = le moteur fonctionne, mais reste "
                      "heuristique, partiel ou contournable. Sandbox : contrôle testé, isolation "
                      "non testée, donc non validée.",
                 bg=BG, fg=MUTED, font=("Segoe UI", 8),
                 wraplength=1020, justify="left").pack(anchor="w", pady=(6, 0))

    def _show_engine_detail(self, table):
        selection = table.selection()
        if not selection or not hasattr(self, "validation_detail"):
            return
        data = ENGINE_STATUS.get(selection[0])
        if not data:
            return
        tested = "partiel" if selection[0] == "sandbox" else ("oui" if data.get("fonctionnel") else "non")
        validated = "oui" if data["statut"] == "VERT" else "non"
        prefix = ""
        if is_paused(selection[0]):
            prefix = (f"ÉTAT ACTUEL : EN PAUSE (neutralisé) — ouvre la page « {data['nom']} » "
                      "et clique sur « Activer ce moteur » pour le réutiliser.\n")
        self.validation_detail.configure(
            text=f"{prefix}{data['nom']} — testé : {tested} — validé : {validated}\n"
                 f"Anomalies détectées : {data['anomalies_detectees']}\n"
                 f"Faux positifs : {data['faux_positifs']}")

    def _get_current_text(self):
        if hasattr(self, "editor") and self.editor.winfo_exists():
            return self.editor.get("1.0", "end-1c")
        return self.current_text

    def _display_report(self, report):
        self.last_report = report
        if not hasattr(self, "results") or not self.results.winfo_exists():
            self.show_page("text")
        self.results.configure(state="normal")
        self.results.delete("1.0", "end")
        self.results.insert("end", f"Source : {report.source_name}\n")
        self.results.insert("end", f"Moteurs exécutés : {', '.join(report.engines_run) or 'aucun'}\n")
        for note in report.notes:
            if note.startswith("Moteurs en pause"):
                self.results.insert("end", f"{note}\n", "info")
        self.results.insert("end", f"Éléments signalés : {report.finding_count}\n\n", "heading")
        if not report.findings:
            self.results.insert("end", "Aucun indicateur détecté par les moteurs exécutés.\n\n", "info")
        for item in report.findings:
            tag = "danger" if item.level.value == "Danger" else ("warning" if item.level.value == "Avertissement" else "info")
            pos = f" — position {item.position}" if item.position is not None else ""
            self.results.insert("end", f"[{item.level.value}] {item.engine} — {item.title}{pos}\n", tag)
            self.results.insert("end", f"{item.detail}\n\n")
        self.results.configure(state="disabled")
        self.status.set(f"Inspection terminée — {report.finding_count} élément(s) signalé(s).")

    def _text_allowed(self, text):
        if len(text) <= MAX_UI_TEXT:
            return True
        messagebox.showwarning(
            "Texte trop long",
            f"L'analyse directe est limitée à {MAX_UI_TEXT} caractères. "
            "Découpe le texte en plusieurs parties, ou utilise l'inspection de fichiers.",
        )
        return False

    def _run_single_engine(self, key):
        if is_paused(key):
            nom = ENGINE_STATUS.get(key, {}).get("nom", key)
            self.status.set(f"{nom} est en pause : exécution neutralisée.")
            return
        text = self._get_current_text()
        if not text:
            messagebox.showinfo("Aucun texte", "Ouvre l'espace Analyse de texte et saisis ou colle un contenu à inspecter.")
            return
        if not self._text_allowed(text):
            return
        try:
            report = inspect_text(text, self.current_path.name if self.current_path else "Texte saisi", [key])
            self.show_page("text")
            self._display_report(report)
        except Exception as exc:
            messagebox.showerror("Erreur d'analyse", str(exc))

    def _inspect_selected_file(self):
        path = filedialog.askopenfilename(title="Choisir un fichier à inspecter",
                                          filetypes=[("Tous les fichiers", "*.*")])
        if not path:
            return
        try:
            report = inspect_file(path)
            self.current_path = Path(path)
            self.show_page("text")
            self._display_report(report)
        except Exception as exc:
            messagebox.showerror("Erreur d'inspection", str(exc))

    def _export_report(self):
        if self.last_report is None:
            messagebox.showinfo("Aucun rapport", "Lance d'abord une inspection.")
            return
        path = filedialog.asksaveasfilename(title="Exporter le rapport",
                                            defaultextension=".txt",
                                            filetypes=[("Rapport texte", "*.txt")])
        if not path:
            return
        try:
            Path(path).write_text(report_to_text(self.last_report), encoding="utf-8")
            self.status.set(f"Rapport exporté : {Path(path).name}")
        except OSError as exc:
            messagebox.showerror("Export impossible", str(exc))

    def _button(self, parent, label, command, primary=False):
        return tk.Button(parent, text=label, command=command,
                         bg=ACCENT if primary else "#303848", fg="white",
                         activebackground="#376fc7" if primary else "#414d60",
                         activeforeground="white", relief="flat", bd=0,
                         padx=12, pady=7, font=("Segoe UI", 8, "bold"),
                         cursor="hand2")

    def _bind_shortcuts(self):
        self.root.bind("<Control-o>", lambda _e: self.open_file())
        self.root.bind("<Control-s>", lambda _e: self.save_file())
        self.root.bind("<Control-Return>", lambda _e: self.analyze())
        self.root.bind("<Control-a>", self.select_all)

    def select_all(self, _event=None):
        if hasattr(self, "editor") and self.editor.winfo_exists():
            self.editor.tag_add("sel", "1.0", "end-1c")
        return "break"

    def open_file(self):
        path = filedialog.askopenfilename(
            title="Ouvrir un fichier texte",
            filetypes=[("Fichiers texte", "*.txt *.md *.csv *.json *.xml *.html *.py *.js *.css *.sql *.bat *.ps1 *.log"),
                       ("Tous les fichiers", "*.*")]
        )
        if not path:
            return
        try:
            size = Path(path).stat().st_size
            if size > MAX_EDITOR_FILE:
                messagebox.showwarning(
                    "Fichier trop volumineux",
                    f"L'ouverture dans l'éditeur est limitée à {MAX_EDITOR_FILE} octets. "
                    "Utilise « Inspection de fichiers » pour une analyse sans chargement complet.",
                )
                return
            content = read_text_file(path)
            self.show_page("text")
            self.editor.delete("1.0", "end")
            self.editor.insert("1.0", content)
            self.current_text = content
            self.current_path = Path(path)
            self.status.set(f"Fichier local ouvert : {self.current_path.name}")
        except Exception as exc:
            messagebox.showerror("Erreur d'ouverture", str(exc))

    def save_file(self):
        if not hasattr(self, "editor") or not self.editor.winfo_exists():
            self.show_page("text")
        path = self.current_path
        if path is None:
            chosen = filedialog.asksaveasfilename(
                title="Enregistrer le texte", defaultextension=".txt",
                filetypes=[("Texte", "*.txt"), ("Tous les fichiers", "*.*")]
            )
            if not chosen:
                return
            path = Path(chosen)
        try:
            write_text_file(path, self.editor.get("1.0", "end-1c"))
            self.current_path = path
            self.status.set(f"Enregistré localement : {path.name}")
        except Exception as exc:
            messagebox.showerror("Erreur d'enregistrement", str(exc))

    def copy_text(self):
        if not hasattr(self, "editor") or not self.editor.winfo_exists():
            if not self.current_text:
                return
            self.root.clipboard_clear()
            self.root.clipboard_append(self.current_text)
            self.status.set("Texte copié dans le presse-papiers Windows.")
            return
        try:
            selected = self.editor.get("sel.first", "sel.last")
        except tk.TclError:
            selected = self.editor.get("1.0", "end-1c")
        self.root.clipboard_clear()
        self.root.clipboard_append(selected)
        self.status.set("Texte copié dans le presse-papiers Windows.")

    def paste_text(self):
        if not hasattr(self, "editor") or not self.editor.winfo_exists():
            self.show_page("text")
        try:
            self.editor.insert("insert", self.root.clipboard_get())
        except tk.TclError:
            self.status.set("Le presse-papiers est vide ou inaccessible.")

    def clear_text(self):
        if not hasattr(self, "editor") or not self.editor.winfo_exists():
            self.current_text = ""
            return
        if messagebox.askyesno("Confirmation", "Effacer le texte de la zone de travail ?"):
            self.editor.delete("1.0", "end")
            self.current_text = ""
            self.current_path = None
            self.status.set("Zone de travail effacée.")

    def analyze(self):
        if not hasattr(self, "editor") or not self.editor.winfo_exists():
            self.show_page("text")
        source_text = self.editor.get("1.0", "end-1c")
        if not source_text.strip():
            messagebox.showinfo("Aucun texte", "Saisis ou colle un texte avant de lancer l'analyse.")
            return
        if not self._text_allowed(source_text):
            return
        try:
            report = inspect_text(source_text, self.current_path.name if self.current_path else "Texte saisi")
            self._display_report(report)
        except Exception as exc:
            messagebox.showerror("Erreur d'analyse", str(exc))
            self.status.set("L'analyse a échoué — consulter le message d'erreur.")

    def run(self):
        self.root.mainloop()


def run():
    root = tk.Tk()
    InspectorWindow(root).run()
