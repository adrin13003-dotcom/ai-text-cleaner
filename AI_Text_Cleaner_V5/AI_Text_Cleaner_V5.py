# -*- coding: utf-8 -*-
"""AI TEXT CLEANER V5 — analyse et nettoyage Unicode, 100 % local.

Python 3 + Tkinter uniquement. Aucun accès réseau et aucune dépendance externe.
Le texte source n'est jamais modifié tant que l'utilisateur ne lance pas un nettoyage.
"""

import os
import sys
import unicodedata
from collections import Counter
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

APP_TITLE = "AI TEXT CLEANER V5"
POLL_MS = 700
ANALYZE_DELAY_MS = 220

# Caractères de format/invisibles connus. Les autres caractères Unicode Cf
# sont également détectés par kind_of(), même s'ils ne figurent pas ici.
HIDDEN_CHARS = {
    "\u200b": "Espace sans chasse (ZERO WIDTH SPACE)",
    "\u200c": "Séparateur sans chasse (ZERO WIDTH NON-JOINER)",
    "\u200d": "Jointure sans chasse (ZERO WIDTH JOINER)",
    "\u2060": "Séparateur de mots invisible (WORD JOINER)",
    "\ufeff": "Marque BOM / espace sans chasse",
    "\u00ad": "Trait d'union conditionnel (SOFT HYPHEN)",
    "\u034f": "Combinateur invisible (COMBINING GRAPHEME JOINER)",
    "\u061c": "Marque de direction arabe (ALM)",
    "\u200e": "Marque gauche-à-droite (LRM)", "\u200f": "Marque droite-à-gauche (RLM)",
    "\u202a": "Début de séquence gauche-à-droite (LRE)",
    "\u202b": "Début de séquence droite-à-gauche (RLE)",
    "\u202c": "Fin de séquence directionnelle (PDF)",
    "\u202d": "Forçage gauche-à-droite (LRO)", "\u202e": "Forçage droite-à-gauche (RLO)",
    "\u2066": "Isolation gauche-à-droite (LRI)", "\u2067": "Isolation droite-à-gauche (RLI)",
    "\u2068": "Première isolation forte (FSI)", "\u2069": "Fin d'isolation (PDI)",
    "\u180e": "Séparateur de voyelles mongol (MVS)",
}
SPECIAL_SPACES = {
    "\u00a0": "Espace insécable (NBSP)", "\u202f": "Espace fine insécable (NNBSP)",
    "\u1680": "Espace ogham (OGHAM SPACE MARK)", "\u2007": "Espace chiffre (FIGURE SPACE)",
    "\u205f": "Espace moyenne mathématique (MEDIUM MATHEMATICAL SPACE)",
    "\u3000": "Espace pleine chasse (IDEOGRAPHIC SPACE)",
}
DIRECTION_CHARS = set("\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
JOINER_CHARS = {"\u200c", "\u200d"}
LINE_SEPS = {"\u2028", "\u2029"}
LABELS = {
    "\u200b": "ZWSP", "\u200c": "ZWNJ", "\u200d": "ZWJ", "\u2060": "WJ",
    "\ufeff": "BOM", "\u00ad": "SHY", "\u034f": "CGJ", "\u061c": "ALM",
    "\u200e": "LRM", "\u200f": "RLM", "\u202a": "LRE", "\u202b": "RLE",
    "\u202c": "PDF", "\u202d": "LRO", "\u202e": "RLO", "\u2066": "LRI",
    "\u2067": "RLI", "\u2068": "FSI", "\u2069": "PDI", "\u180e": "MVS",
    "\u00a0": "NBSP", "\u202f": "NNBSP", "\u2028": "LS", "\u2029": "PS",
}


def kind_of(ch):
    """Retourne une catégorie de caractère à signaler, ou None."""
    if ch in LINE_SEPS:
        return "linesep"
    category = unicodedata.category(ch)
    if ch in SPECIAL_SPACES or (category == "Zs" and ch != " "):
        return "space"
    if ch in DIRECTION_CHARS:
        return "direction"
    if ch in JOINER_CHARS:
        return "joiner"
    if category == "Cf":
        return "invisible"
    if category == "Cc" and ch not in ("\n", "\r", "\t"):
        return "control"
    return None


def label(ch):
    return LABELS.get(ch, f"U+{ord(ch):04X}")


def full_name(ch):
    if ch in HIDDEN_CHARS:
        return HIDDEN_CHARS[ch]
    if ch in SPECIAL_SPACES:
        return SPECIAL_SPACES[ch]
    category = kind_of(ch)
    if category == "control":
        return f"Caractère de contrôle Unicode ({unicodedata.name(ch, 'sans nom')})"
    return unicodedata.name(ch, f"Caractère Unicode U+{ord(ch):04X}")


def analyze_text(text):
    return Counter(ch for ch in text if kind_of(ch) is not None)


def clean_text(text, preserve_joiners=True, normalize_nfc=True):
    """Nettoie le texte et renvoie (résultat, détections du texte source).

    Les espaces spéciaux deviennent des espaces ordinaires, LS/PS deviennent LF.
    Les contrôles et caractères Cf sont supprimés, sauf ZWJ/ZWNJ si demandé.
    Les tabulations et retours à la ligne ordinaires sont conservés.
    """
    found = analyze_text(text)
    source = unicodedata.normalize("NFC", text) if normalize_nfc else text
    output = []
    for ch in source:
        kind = kind_of(ch)
        if kind is None:
            output.append(ch)
        elif kind == "joiner" and preserve_joiners:
            output.append(ch)
        elif kind == "space":
            output.append(" ")
        elif kind == "linesep":
            output.append("\n")
        # Les caractères invisibles, directionnels et contrôles sont supprimés.
    result = "".join(output).replace("\r\n", "\n").replace("\r", "\n")
    result = "\n".join(line.rstrip(" \t") for line in result.split("\n"))
    return result, found


def preview_chunks(source, preserve_joiners=True):
    buffer = []
    for ch in source:
        kind = kind_of(ch)
        if kind is None:
            buffer.append(ch)
            continue
        if buffer:
            yield "".join(buffer), None
            buffer = []
        tag = {
            "direction": "direction", "space": "space", "linesep": "space",
            "control": "control", "joiner": "joiner" if preserve_joiners else "hidden",
            "invisible": "hidden",
        }[kind]
        yield f"⟦{label(ch)}⟧", tag
    if buffer:
        yield "".join(buffer), None


def report_text(source, preserve_joiners=True):
    found = analyze_text(source)
    counts = Counter()
    positions = {}
    for index, ch in enumerate(source, 1):
        kind = kind_of(ch)
        if kind:
            counts[kind] += 1
            positions.setdefault(ch, []).append(index)
    total = sum(found.values())
    removed = sum(n for ch, n in found.items()
                  if not (kind_of(ch) == "joiner" and preserve_joiners))
    normalized_spaces = counts["space"] + counts["linesep"]
    lines = [
        f"{len(source):,} caractères • {len(source.split()):,} mots • {len(source.splitlines()):,} lignes".replace(",", " "),
        f"{total} caractère(s) ciblé(s) détecté(s) ; {removed} suppression(s) prévue(s).",
        f"Invisibles : {counts['invisible']} • Direction : {counts['direction']} • Contrôles : {counts['control']} • "
        f"Espaces/séparateurs : {normalized_spaces} • ZWJ/ZWNJ : {counts['joiner']} "
        f"({'conservés' if preserve_joiners else 'supprimés'}).",
    ]
    if found:
        lines.append("DÉTAILS (maximum 20 types) :")
        for ch, number in sorted(found.items(), key=lambda item: (-item[1], ord(item[0])))[:20]:
            pos = positions[ch][:8]
            pos_text = ", ".join(map(str, pos)) + ("…" if number > len(pos) else "")
            lines.append(f"• {label(ch)} — U+{ord(ch):04X} — {full_name(ch)} — {number} occurrence(s) — position(s) : {pos_text}")
    else:
        lines.append("Aucun caractère invisible, contrôle ou espace spécial ciblé détecté.")
    lines.append("Note : cette analyse ne détecte pas les filigranes statistiques ou sémantiques intégrés au contenu.")
    return "\n".join(lines)


def clipboard_sequence():
    """Retourne le compteur Windows du presse-papiers, ou None si indisponible."""
    if os.name != "nt":
        return None
    try:
        import ctypes
        return int(ctypes.windll.user32.GetClipboardSequenceNumber())
    except Exception:
        return None


class App:
    def __init__(self, root):
        self.root = root
        self.root.title(APP_TITLE)
        self.root.geometry("1380x900")
        self.root.minsize(980, 680)
        self.root.configure(bg="#111827")
        self.analysis_after = None
        self.poll_after = None
        self.last_clip = None
        self.own_clip = None
        self.last_seq = clipboard_sequence()
        self.file_path = None
        self.closing = False
        self.watch_var = tk.BooleanVar(value=True)
        self.auto_clean_var = tk.BooleanVar(value=False)
        self.preserve_joiners_var = tk.BooleanVar(value=True)
        self.normalize_var = tk.BooleanVar(value=True)
        self.build()
        self.preserve_joiners_var.trace_add("write", self._option_changed)
        self.normalize_var.trace_add("write", self._option_changed)
        self.analyze()
        self.schedule_poll()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

    def button(self, parent, text, command, color="#374151"):
        return tk.Button(parent, text=text, command=command, bg=color, fg="white",
                         activebackground=color, activeforeground="white", relief="flat",
                         padx=10, pady=8, font=("Segoe UI", 9, "bold"), cursor="hand2", bd=0)

    def text_area(self, parent, editable=True, font_size=10):
        frame = tk.Frame(parent, bg="#374151", padx=1, pady=1)
        widget = tk.Text(frame, wrap="word", undo=editable, maxundo=100,
                         font=("Segoe UI", font_size), bg="#1f2937", fg="#f9fafb",
                         insertbackground="white", selectbackground="#2563eb",
                         relief="flat", padx=12, pady=12, tabs=("1.5c",))
        scrollbar = ttk.Scrollbar(frame, orient="vertical", command=widget.yview)
        widget.configure(yscrollcommand=scrollbar.set)
        widget.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        if not editable:
            widget.configure(state="disabled")
        return frame, widget

    def build(self):
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("TCheckbutton", background="#111827", foreground="#e5e7eb")

        outer = tk.Frame(self.root, bg="#111827", padx=16, pady=13)
        outer.pack(fill="both", expand=True)
        tk.Label(outer, text="AI TEXT CLEANER", bg="#111827", fg="white",
                 font=("Segoe UI", 24, "bold")).pack(anchor="w")
        tk.Label(outer, text="VERSION 5  •  Analyse Unicode détaillée  •  Nettoyage prudent  •  100 % local",
                 bg="#111827", fg="#9ca3af", font=("Segoe UI", 10)).pack(anchor="w", pady=(0, 10))

        notice = tk.Label(outer,
            text="Protection : le texte original reste intact jusqu'à une action de nettoyage. "
                 "Les ZWJ/ZWNJ sont conservés par défaut pour préserver les emojis et certaines écritures.",
            bg="#243449", fg="#bfdbfe", font=("Segoe UI", 9), padx=10, pady=8,
            wraplength=1300, justify="left")
        notice.pack(fill="x", pady=(0, 9))

        options = tk.Frame(outer, bg="#111827")
        options.pack(fill="x", pady=(0, 8))
        tk.Checkbutton(options, text="Surveiller le presse-papiers", variable=self.watch_var,
                       bg="#111827", fg="#86efac", selectcolor="#1f2937", activebackground="#111827",
                       font=("Segoe UI", 9, "bold")).pack(side="left")
        tk.Checkbutton(options, text="Nettoyer automatiquement les nouveaux textes copiés",
                       variable=self.auto_clean_var, bg="#111827", fg="#fbbf24",
                       selectcolor="#1f2937", activebackground="#111827",
                       font=("Segoe UI", 9)).pack(side="left", padx=14)
        tk.Checkbutton(options, text="Préserver ZWJ/ZWNJ (emojis, arabe, persan)",
                       variable=self.preserve_joiners_var, bg="#111827", fg="#5eead4",
                       selectcolor="#1f2937", activebackground="#111827",
                       font=("Segoe UI", 9, "bold")).pack(side="left", padx=8)
        tk.Checkbutton(options, text="Normalisation Unicode NFC", variable=self.normalize_var,
                       bg="#111827", fg="#c4b5fd", selectcolor="#1f2937",
                       activebackground="#111827", font=("Segoe UI", 9)).pack(side="left", padx=8)

        panes = tk.Frame(outer, bg="#111827")
        panes.pack(fill="both", expand=True)
        panes.columnconfigure(0, weight=1)
        panes.columnconfigure(1, weight=1)
        panes.rowconfigure(1, weight=1)
        tk.Label(panes, text="TEXTE ORIGINAL / COLLER ICI", bg="#111827", fg="#e5e7eb",
                 font=("Segoe UI", 10, "bold")).grid(row=0, column=0, sticky="w", pady=(0, 5))
        tk.Label(panes, text="APERÇU — CARACTÈRES SIGNALÉS", bg="#111827", fg="#e5e7eb",
                 font=("Segoe UI", 10, "bold")).grid(row=0, column=1, sticky="w", padx=(8, 0), pady=(0, 5))
        left, self.input = self.text_area(panes, True, 11)
        right, self.preview = self.text_area(panes, False, 10)
        left.grid(row=1, column=0, sticky="nsew", padx=(0, 4))
        right.grid(row=1, column=1, sticky="nsew", padx=(4, 0))
        self.preview.tag_configure("hidden", foreground="#111827", background="#fbbf24", font=("Segoe UI", 9, "bold"))
        self.preview.tag_configure("direction", foreground="white", background="#dc2626", font=("Segoe UI", 9, "bold"))
        self.preview.tag_configure("space", foreground="white", background="#0284c7", font=("Segoe UI", 9, "bold"))
        self.preview.tag_configure("control", foreground="white", background="#9333ea", font=("Segoe UI", 9, "bold"))
        self.preview.tag_configure("joiner", foreground="#111827", background="#5eead4", font=("Segoe UI", 9, "bold"))

        bar = tk.Frame(outer, bg="#111827")
        bar.pack(fill="x", pady=9)
        self.button(bar, "OUVRIR TXT", self.open_file).pack(side="left", padx=3)
        self.button(bar, "ENREGISTRER NETTOYÉ", self.save_file, "#1d4ed8").pack(side="left", padx=3)
        self.button(bar, "ANALYSER", self.analyze).pack(side="left", padx=3)
        self.button(bar, "COMPARER AVANT / APRÈS", self.clean_compare, "#2563eb").pack(side="left", padx=3)
        self.button(bar, "NETTOYER + COPIER", self.clean_copy, "#047857").pack(side="left", padx=3)
        self.button(bar, "TOUT NETTOYER + COPIER", self.clean_replace_and_copy, "#059669").pack(side="left", padx=3)
        self.button(bar, "COLLER", self.paste_clipboard).pack(side="left", padx=3)
        self.button(bar, "EFFACER", self.clear, "#7f1d1d").pack(side="right", padx=3)

        report_frame = tk.Frame(outer, bg="#1f2937", padx=11, pady=8)
        report_frame.pack(fill="x")
        header = tk.Frame(report_frame, bg="#1f2937")
        header.pack(fill="x")
        tk.Label(header, text="RAPPORT D'ANALYSE — statistiques, codes Unicode et positions",
                 bg="#1f2937", fg="#93c5fd", font=("Segoe UI", 9, "bold")).pack(side="left")
        self.button(header, "EXPORTER RAPPORT TXT", self.export_report, "#334155").pack(side="right")
        self.report = tk.Label(report_frame, text="Collez ou saisissez un texte pour lancer l'analyse.",
                               bg="#1f2937", fg="#e5e7eb", font=("Consolas", 9),
                               justify="left", anchor="w", wraplength=1300)
        self.report.pack(fill="x", pady=(6, 0))
        self.status = tk.Label(outer, text="Prêt • Aucun accès Internet • Traitement local",
                              bg="#111827", fg="#86efac", font=("Segoe UI", 9), anchor="w")
        self.status.pack(fill="x", pady=(7, 0))
        tk.Label(outer,
                 text="Orange : invisible supprimé • Rouge : direction supprimée • Violet : contrôle supprimé • "
                      "Bleu : espace normalisé • Turquoise : ZWJ/ZWNJ conservé.",
                 bg="#111827", fg="#9ca3af", font=("Segoe UI", 9), wraplength=1300,
                 justify="left").pack(anchor="w", pady=(4, 0))
        self.input.bind("<KeyRelease>", self.schedule_analysis)
        self.input.bind("<<Paste>>", lambda _event: self.root.after(120, self.analyze))
        self.input.bind("<Control-v>", lambda _event: self.root.after(150, self.analyze))

    def source(self):
        return self.input.get("1.0", "end-1c")

    def options(self):
        return self.preserve_joiners_var.get(), self.normalize_var.get()

    def set_input(self, value):
        self.input.delete("1.0", "end")
        self.input.insert("1.0", value)
        self.analyze()

    def _option_changed(self, *_args):
        self.schedule_analysis()

    def analyze(self):
        self.analysis_after = None
        source = self.source()
        self.preview.configure(state="normal")
        self.preview.delete("1.0", "end")
        for chunk, tag in preview_chunks(source, self.preserve_joiners_var.get()):
            self.preview.insert("end", chunk, tag) if tag else self.preview.insert("end", chunk)
        self.preview.configure(state="disabled")
        self.report.configure(text=report_text(source, self.preserve_joiners_var.get()))
        self.status.configure(text=f"Analyse terminée • {len(source)} caractères dans le texte", fg="#86efac")

    def schedule_analysis(self, _event=None):
        if self.analysis_after is not None:
            try:
                self.root.after_cancel(self.analysis_after)
            except tk.TclError:
                pass
        self.analysis_after = self.root.after(ANALYZE_DELAY_MS, self.analyze)

    def schedule_poll(self):
        if not self.closing:
            self.poll_after = self.root.after(POLL_MS, self.poll_clipboard)

    def poll_clipboard(self):
        self.poll_after = None
        if self.closing:
            return
        if self.watch_var.get():
            seq = clipboard_sequence()
            # Sur Windows, le compteur évite de relire sans cesse le presse-papiers.
            changed = seq != self.last_seq if seq is not None else False
            if changed:
                self.last_seq = seq
                try:
                    value = self.root.clipboard_get()
                    if isinstance(value, str) and value and value != self.own_clip and value != self.last_clip:
                        self.last_clip = value
                        if value.strip():
                            self.set_input(value)
                            if self.auto_clean_var.get():
                                cleaned, _ = clean_text(value, *self.options())
                                self.set_clipboard(cleaned)
                                self.status.configure(text="Texte copié détecté et nettoyé automatiquement.", fg="#fbbf24")
                except tk.TclError:
                    # Le presse-papiers peut être momentanément verrouillé par une autre application.
                    pass
        self.schedule_poll()

    def set_clipboard(self, value):
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(value)
            self.root.update_idletasks()
            self.own_clip = value
            self.last_clip = value
            self.last_seq = clipboard_sequence()
            return True
        except tk.TclError as exc:
            messagebox.showerror("Presse-papiers", f"Impossible de copier le texte.\n{exc}", parent=self.root)
            return False

    def paste_clipboard(self):
        try:
            value = self.root.clipboard_get()
        except tk.TclError:
            value = ""
        if value:
            self.last_clip = value
            self.set_input(value)
        else:
            messagebox.showinfo("Presse-papiers", "Le presse-papiers ne contient pas de texte.", parent=self.root)

    def clean_result(self):
        return clean_text(self.source(), *self.options())[0]

    def clean_copy(self):
        result = self.clean_result()
        if self.set_clipboard(result):
            self.status.configure(text="Texte nettoyé copié. Le texte original est conservé dans la zone de gauche.", fg="#86efac")

    def clean_replace_and_copy(self):
        """Remplace la zone source par le résultat puis copie celui-ci."""
        result = self.clean_result()
        if self.set_clipboard(result):
            self.set_input(result)
            self.status.configure(text="Nettoyage effectué : texte remplacé dans la zone de gauche et copié.", fg="#86efac")

    def open_file(self):
        path = filedialog.askopenfilename(parent=self.root,
            filetypes=[("Fichiers texte", "*.txt *.md *.csv *.log"), ("Tous les fichiers", "*.*")])
        if not path:
            return
        try:
            data = None
            for encoding in ("utf-8-sig", "utf-8", "cp1252"):
                try:
                    with open(path, "r", encoding=encoding, newline="") as handle:
                        data = handle.read()
                    break
                except UnicodeDecodeError:
                    continue
            if data is None:
                with open(path, "r", encoding="utf-8", errors="replace", newline="") as handle:
                    data = handle.read()
            self.file_path = path
            self.set_input(data)
            self.status.configure(text=f"Fichier ouvert : {os.path.basename(path)}", fg="#86efac")
        except (OSError, UnicodeError) as exc:
            messagebox.showerror("Ouverture impossible", str(exc), parent=self.root)

    def save_text_as(self, content, default_name="texte_nettoye.txt"):
        path = filedialog.asksaveasfilename(parent=self.root, defaultextension=".txt",
            initialfile=default_name, filetypes=[("Fichiers texte UTF-8", "*.txt"), ("Tous les fichiers", "*.*")])
        if not path:
            return False
        try:
            with open(path, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(content)
            self.file_path = path
            self.status.configure(text=f"Fichier enregistré : {os.path.basename(path)}", fg="#86efac")
            messagebox.showinfo("Enregistrement", f"Fichier enregistré en UTF-8 :\n{path}", parent=self.root)
            return True
        except OSError as exc:
            messagebox.showerror("Enregistrement impossible", str(exc), parent=self.root)
            return False

    def save_file(self):
        result = self.clean_result()
        base = os.path.splitext(os.path.basename(self.file_path))[0] + "_nettoye.txt" if self.file_path else "texte_nettoye.txt"
        self.save_text_as(result, base)

    def export_report(self):
        report = report_text(self.source(), self.preserve_joiners_var.get())
        base = "rapport_analyse_unicode.txt"
        path = filedialog.asksaveasfilename(parent=self.root, defaultextension=".txt", initialfile=base,
            filetypes=[("Rapport texte", "*.txt")])
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8", newline="\n") as handle:
                handle.write("AI TEXT CLEANER V5 — RAPPORT D'ANALYSE\n\n" + report + "\n")
            self.status.configure(text=f"Rapport exporté : {os.path.basename(path)}", fg="#86efac")
        except OSError as exc:
            messagebox.showerror("Export impossible", str(exc), parent=self.root)

    def clean_compare(self):
        source = self.source()
        result = clean_text(source, *self.options())[0]
        window = tk.Toplevel(self.root)
        window.title("Comparaison avant / après nettoyage")
        window.geometry("1120x680")
        window.minsize(800, 500)
        window.configure(bg="#111827")
        panes = tk.Frame(window, bg="#111827")
        panes.pack(fill="both", expand=True, padx=12, pady=12)
        panes.columnconfigure(0, weight=1)
        panes.columnconfigure(1, weight=1)
        panes.rowconfigure(1, weight=1)
        tk.Label(panes, text="AVANT — ORIGINAL", bg="#111827", fg="white",
                 font=("Segoe UI", 10, "bold")).grid(row=0, column=0, sticky="w")
        tk.Label(panes, text="APRÈS — NETTOYÉ", bg="#111827", fg="white",
                 font=("Segoe UI", 10, "bold")).grid(row=0, column=1, sticky="w")
        fa, ta = self.text_area(panes, False)
        fb, tb = self.text_area(panes, False)
        fa.grid(row=1, column=0, sticky="nsew", padx=4, pady=6)
        fb.grid(row=1, column=1, sticky="nsew", padx=4, pady=6)
        ta.configure(state="normal"); ta.insert("1.0", source); ta.configure(state="disabled")
        tb.configure(state="normal"); tb.insert("1.0", result); tb.configure(state="disabled")
        buttons = tk.Frame(window, bg="#111827")
        buttons.pack(pady=(0, 12))
        self.button(buttons, "COPIER LE TEXTE NETTOYÉ", lambda: self.copy_text(result), "#047857").pack(side="left", padx=5)
        self.button(buttons, "ENREGISTRER LE TEXTE NETTOYÉ", lambda: self.save_text_as(result), "#1d4ed8").pack(side="left", padx=5)

    def copy_text(self, value):
        if self.set_clipboard(value):
            self.status.configure(text="Texte copié dans le presse-papiers.", fg="#86efac")

    def clear(self):
        self.input.delete("1.0", "end")
        self.analyze()
        self.status.configure(text="Zone de texte effacée.", fg="#86efac")

    def on_close(self):
        self.closing = True
        for after_id in (self.analysis_after, self.poll_after):
            if after_id is not None:
                try:
                    self.root.after_cancel(after_id)
                except tk.TclError:
                    pass
        self.root.destroy()


def main():
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        message = ("Impossible de démarrer l'interface Tkinter. Vérifiez l'installation de Python 3 "
                   "avec Tkinter.\n\nDétail : " + str(exc))
        print(message, file=sys.stderr)
        return 1
    App(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
