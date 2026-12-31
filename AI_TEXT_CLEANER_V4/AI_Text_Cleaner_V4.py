# -*- coding: utf-8 -*-
"""AI TEXT CLEANER V4 - analyse instantanee et surveillance facultative du presse-papiers (corrigee)."""
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import unicodedata, os
from collections import Counter

APP_TITLE = "AI TEXT CLEANER V4"
HIDDEN_CHARS = {
    "\u200b": "Espace sans chasse (ZERO WIDTH SPACE)", "\u200c": "Separateur sans chasse (ZERO WIDTH NON-JOINER)",
    "\u200d": "Jointure sans chasse (ZERO WIDTH JOINER)", "\u2060": "Separateur de mots invisible (WORD JOINER)",
    "\ufeff": "Marque BOM / espace sans chasse", "\u00ad": "Trait d'union conditionnel (SOFT HYPHEN)",
    "\u034f": "Combinateur invisible (COMBINING GRAPHEME JOINER)", "\u061c": "Marque de direction arabe (ALM)",
    "\u200e": "Marque gauche-a-droite (LRM)", "\u200f": "Marque droite-a-gauche (RLM)",
    "\u202a": "Debut de sequence gauche-a-droite (LRE)", "\u202b": "Debut de sequence droite-a-gauche (RLE)",
    "\u202c": "Fin de sequence directionnelle (PDF)", "\u202d": "Forcage gauche-a-droite (LRO)",
    "\u202e": "Forcage droite-a-gauche (RLO)", "\u2066": "Isolation gauche-a-droite (LRI)",
    "\u2067": "Isolation droite-a-gauche (RLI)", "\u2068": "Premiere isolation forte (FSI)",
    "\u2069": "Fin d'isolation (PDI)", "\u180e": "Separateur de voyelles mongol (MVS)",
}
SPECIAL_SPACES = {
    "\u00a0": "Espace insecable (NBSP)", "\u202f": "Espace fine insecable (NNBSP)",
    "\u2028": "Separateur de ligne (LINE SEPARATOR)", "\u2029": "Separateur de paragraphe (PARAGRAPH SEPARATOR)",
    "\u1680": "Espace ogham (OGHAM SPACE MARK)", "\u205f": "Espace moyenne mathematique (MEDIUM MATH SPACE)",
    "\u3000": "Espace pleine chasse (IDEOGRAPHIC SPACE)", "\u2007": "Espace chiffre (FIGURE SPACE)",
}
LABELS = {
    "\u200b": "ZWSP", "\u200c": "ZWNJ", "\u200d": "ZWJ", "\u2060": "WJ", "\ufeff": "BOM", "\u00ad": "SHY",
    "\u034f": "CGJ", "\u200e": "LRM", "\u200f": "RLM", "\u202a": "LRE", "\u202b": "RLE", "\u202c": "PDF",
    "\u202d": "LRO", "\u202e": "RLO", "\u2066": "LRI", "\u2067": "RLI", "\u2068": "FSI", "\u2069": "PDI",
    "\u061c": "ALM", "\u180e": "MVS", "\u00a0": "NBSP", "\u202f": "NNBSP", "\u2028": "LS", "\u2029": "PS",
}
DIRECTION_CHARS = {"\u061c", "\u200e", "\u200f", "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
                   "\u2066", "\u2067", "\u2068", "\u2069"}
JOINER_CHARS = {"\u200c", "\u200d"}
LINE_SEPS = {"\u2028", "\u2029"}


def kind_of(ch):
    """Classe un caractere a nettoyer/signaler, ou None s'il ne doit pas etre touche."""
    if ch in LINE_SEPS:
        return "linesep"
    cat = unicodedata.category(ch)
    if ch in SPECIAL_SPACES or (cat == "Zs" and ch != " "):
        return "space"
    if ch in HIDDEN_CHARS or cat == "Cf":
        if ch in DIRECTION_CHARS:
            return "direction"
        if ch in JOINER_CHARS:
            return "joiner"
        return "invisible"
    if cat == "Cc" and ch not in ("\n", "\t", "\r"):
        return "ctrl"
    return None


def is_hidden(ch):
    return kind_of(ch) is not None


def label(ch):
    if ch in LABELS:
        return LABELS[ch]
    if kind_of(ch) in ("space", "linesep", "ctrl"):
        return f"U+{ord(ch):04X}"
    return unicodedata.name(ch, f"U+{ord(ch):04X}")[:14]


def full_name(ch):
    if ch in HIDDEN_CHARS:
        return HIDDEN_CHARS[ch]
    if ch in SPECIAL_SPACES:
        return SPECIAL_SPACES[ch]
    if kind_of(ch) == "ctrl":
        return f"Caractere de controle parasite (U+{ord(ch):04X})"
    if kind_of(ch) == "space":
        return f"{unicodedata.name(ch, 'ESPACE SPECIALE')} (espace speciale)"
    return unicodedata.name(ch, f"U+{ord(ch):04X}")


def is_removed_by_clean(ch, preserve_joiners=True):
    k = kind_of(ch)
    if k is None:
        return False
    if k == "joiner" and preserve_joiners:
        return False
    return True


def analyze_text(text):
    return Counter(ch for ch in text if kind_of(ch) is not None)


def clean_text(text, preserve_joiners=True):
    """Retourne (texte_nettoye, compteur_des_caracteres_speciaux_detectes).

    - Supprime les caracteres invisibles/direction/controle parasites.
    - Conserve ZWJ/ZWNJ par defaut (emojis composes, arabe, persan) si preserve_joiners=True.
    - Convertit les espaces speciales en espace normale, les separateurs U+2028/U+2029 en retour a la ligne.
    - Normalise en NFC et nettoie les fins de ligne (CRLF -> LF, espaces/tabulations en fin de ligne).
    """
    found = analyze_text(text)
    normalized = unicodedata.normalize("NFC", text)
    out = []
    for ch in normalized:
        k = kind_of(ch)
        if k is None:
            out.append(ch)
        elif k == "joiner":
            if not preserve_joiners:
                continue
            out.append(ch)
        elif k == "space":
            out.append(" ")
        elif k == "linesep":
            out.append("\n")
        # invisible / direction / ctrl : supprime (sauf ZWJ/ZWNJ conserves ci-dessus)
    result = "".join(out)
    result = result.replace("\r\n", "\n").replace("\r", "\n")
    result = "\n".join(line.rstrip(" \t") for line in result.split("\n"))
    return result, found


def preview_chunks(src, preserve_joiners=True):
    """Genere (bloc_texte, tag) par segments pour inserer dans Tkinter en 1 appel par bloc (rapide)."""
    buf = []
    for ch in src:
        k = kind_of(ch)
        if k is None:
            buf.append(ch)
            continue
        if buf:
            yield "".join(buf), None
            buf = []
        if k == "joiner" and preserve_joiners:
            tag = "joiner"
        elif k == "direction":
            tag = "direction"
        elif k in ("space", "linesep"):
            tag = "space"
        elif k == "ctrl":
            tag = "ctrl"
        else:
            tag = "hidden"
        yield f"⟦{label(ch)}⟧", tag
    if buf:
        yield "".join(buf), None


def report_text(src, preserve_joiners=True):
    found = Counter()
    positions = {}
    for i, ch in enumerate(src):
        if kind_of(ch) is None:
            continue
        found[ch] += 1
        lst = positions.setdefault(ch, [])
        if len(lst) < 8:
            lst.append(str(i + 1))

    by_kind = Counter()
    for ch, n in found.items():
        by_kind[kind_of(ch)] += n
    invis = by_kind["invisible"] + by_kind["direction"]
    ctrls = by_kind["ctrl"]
    spaces = by_kind["space"] + by_kind["linesep"]
    joins = by_kind["joiner"]
    joins_txt = (f"{joins} ZWJ/ZWNJ conserves" if preserve_joiners else f"{joins} ZWJ/ZWNJ supprimes")
    lines = [
        f"{len(src)} caracteres • {len(src.split())} mots • {len(src.splitlines())} lignes",
        f"Au nettoyage : {invis} invisible(s) supprime(s) • {ctrls} controle(s) supprime(s) • "
        f"{spaces} espace(s) speciale(s) normalisee(s) • {joins_txt}.",
    ]
    if found:
        details = [f"{full_name(ch)} U+{ord(ch):04X} : {n}" for ch, n in sorted(found.items(), key=lambda kv: -kv[1])[:12]]
        pos_txt = " | ".join(
            f"{label(ch)} en pos. {', '.join(positions[ch])}{'…' if found[ch] > len(positions[ch]) else ''}"
            for ch in list(sorted(found, key=lambda c: -found[c]))[:10]
        )
        lines.append("Detections : " + " ; ".join(details) + ("\nPositions : " + pos_txt if pos_txt else ""))
    else:
        lines.append("Aucun caractere invisible ni espace speciale cible detecte.")
    lines.append("Filigrane statistique (choix des mots) : non verifiable et non supprimable par cette analyse.")
    return "\n".join(lines)


def clipboard_seq():
    """Numero de sequence du presse-papiers Windows (change a chaque nouvelle copie). None si indisponible."""
    if os.name == "nt":
        try:
            import ctypes
            return ctypes.windll.user32.GetClipboardSequenceNumber()
        except Exception:
            return None
    return None


class App:
    def __init__(self, root):
        self.root = root
        self.root.title(APP_TITLE)
        self.root.geometry("1350x880")
        self.root.minsize(980, 700)
        root.configure(bg="#111827")
        self._after_id = None
        self.last_clip = None
        self.own_clip = None
        self.last_seq = clipboard_seq()
        self.file_path = None
        self.watch_var = tk.BooleanVar(value=True)
        self.auto_clean_var = tk.BooleanVar(value=False)
        self.preserve_joiners_var = tk.BooleanVar(value=True)
        self.build()
        self.preserve_joiners_var.trace_add("write", lambda *_: self.analyze())
        self.analyze()
        self.poll_clipboard()

    def button(self, parent, label, command, color="#374151"):
        return tk.Button(parent, text=label, command=command, bg=color, fg="white", activebackground=color,
                         activeforeground="white", relief="flat", padx=11, pady=8, font=("Segoe UI", 9, "bold"), cursor="hand2")

    def text_area(self, parent, editable=True):
        f = tk.Frame(parent, bg="#374151", padx=1, pady=1)
        w = tk.Text(f, wrap="word", undo=True, font=("Segoe UI", 11), bg="#1f2937", fg="#f9fafb",
                    insertbackground="white", selectbackground="#2563eb", relief="flat", padx=12, pady=12)
        s = ttk.Scrollbar(f, orient="vertical", command=w.yview)
        w.configure(yscrollcommand=s.set)
        w.pack(side="left", fill="both", expand=True)
        s.pack(side="right", fill="y")
        if not editable:
            w.configure(state="disabled")
        return f, w

    def build(self):
        outer = tk.Frame(self.root, bg="#111827", padx=16, pady=13)
        outer.pack(fill="both", expand=True)
        tk.Label(outer, text="AI TEXT CLEANER", bg="#111827", fg="white", font=("Segoe UI", 23, "bold")).pack(anchor="w")
        tk.Label(outer, text="VERSION 4 CORRIGEE  •  Analyse instantanee • Presse-papiers automatique • Fichiers TXT",
                 bg="#111827", fg="#9ca3af", font=("Segoe UI", 10)).pack(anchor="w", pady=(0, 9))
        tk.Label(outer, text="Cette analyse supprime les caracteres Unicode invisibles. Un filigrane statistique (choix des mots : textGrain, SynthID) ne peut ni etre detecte ni etre supprime ici.",
                 bg="#3b2f16", fg="#fde68a", font=("Segoe UI", 9), padx=10, pady=8, wraplength=1250, justify="left").pack(fill="x", pady=(0, 9))
        top = tk.Frame(outer, bg="#111827")
        top.pack(fill="x", pady=(0, 8))
        tk.Checkbutton(top, text="SURVEILLER LE PRESSE-PAPIERS (import auto)", variable=self.watch_var,
                       bg="#111827", fg="#86efac", selectcolor="#1f2937", activebackground="#111827",
                       activeforeground="#86efac", font=("Segoe UI", 9, "bold")).pack(side="left")
        tk.Checkbutton(top, text="Nettoyer auto le texte importe", variable=self.auto_clean_var,
                       bg="#111827", fg="#fbbf24", selectcolor="#1f2937", activebackground="#111827",
                       activeforeground="#fbbf24", font=("Segoe UI", 9)).pack(side="left", padx=16)
        tk.Checkbutton(top, text="Preserver ZWJ/ZWNJ (emojis, arabe, persan)", variable=self.preserve_joiners_var,
                       bg="#111827", fg="#5eead4", selectcolor="#1f2937", activebackground="#111827",
                       activeforeground="#5eead4", font=("Segoe UI", 9, "bold")).pack(side="left", padx=8)

        panes = tk.Frame(outer, bg="#111827")
        panes.pack(fill="both", expand=True)
        panes.columnconfigure((0, 1), weight=1)
        panes.rowconfigure(1, weight=1)
        tk.Label(panes, text="TEXTE ORIGINAL / COLLER ICI", bg="#111827", fg="#e5e7eb",
                 font=("Segoe UI", 10, "bold")).grid(row=0, column=0, sticky="w", pady=(0, 5))
        tk.Label(panes, text="APERÇU — CARACTERES SIGNALES EN COULEUR", bg="#111827", fg="#e5e7eb",
                 font=("Segoe UI", 10, "bold")).grid(row=0, column=1, sticky="w", padx=(8, 0), pady=(0, 5))
        f, self.input = self.text_area(panes)
        g, self.preview = self.text_area(panes, False)
        f.grid(row=1, column=0, sticky="nsew", padx=(0, 4))
        g.grid(row=1, column=1, sticky="nsew", padx=(4, 0))
        self.preview.tag_configure("hidden", foreground="#111827", background="#fbbf24", font=("Segoe UI", 9, "bold"))
        self.preview.tag_configure("direction", foreground="#ffffff", background="#dc2626", font=("Segoe UI", 9, "bold"))
        self.preview.tag_configure("space", foreground="#ffffff", background="#0284c7", font=("Segoe UI", 9, "bold"))
        self.preview.tag_configure("ctrl", foreground="#ffffff", background="#9333ea", font=("Segoe UI", 9, "bold"))
        self.preview.tag_configure("joiner", foreground="#111827", background="#5eead4", font=("Segoe UI", 9, "bold"))

        bar = tk.Frame(outer, bg="#111827")
        bar.pack(fill="x", pady=9)
        self.button(bar, "OUVRIR TXT", self.open_file).pack(side="left", padx=3)
        self.button(bar, "ENREGISTRER TXT NETTOYE", self.save_file, "#1d4ed8").pack(side="left", padx=3)
        self.button(bar, "ANALYSER", self.analyze).pack(side="left", padx=3)
        self.button(bar, "NETTOYER / COMPARER", self.clean_compare, "#2563eb").pack(side="left", padx=3)
        self.button(bar, "NETTOYER ET COPIER", self.clean_copy, "#047857").pack(side="left", padx=3)
        self.button(bar, "COLLER PRESSE-PAPIERS", self.paste_clipboard).pack(side="left", padx=3)
        self.button(bar, "EFFACER", self.clear).pack(side="right")

        rb = tk.Frame(outer, bg="#1f2937", padx=11, pady=8)
        rb.pack(fill="x")
        tk.Label(rb, text="RAPPORT — statistiques, codes et positions", bg="#1f2937", fg="#93c5fd",
                 font=("Segoe UI", 9, "bold")).pack(anchor="w")
        self.report = tk.Label(rb, text="Colle ou copie un texte pour lancer l'analyse.", bg="#1f2937", fg="#e5e7eb",
                               font=("Segoe UI", 9), justify="left", anchor="w", wraplength=1260)
        self.report.pack(fill="x", pady=(3, 0))
        tk.Label(outer,
                 text="Orange : invisible supprime • Rouge : direction supprimee • Violet : controle parasite • Bleu : espace speciale normalisee • Turquoise : ZWJ/ZWNJ conserve. Le texte original n'est jamais modifie automatiquement.",
                 bg="#111827", fg="#9ca3af", font=("Segoe UI", 9), wraplength=1260, justify="left").pack(anchor="w", pady=(7, 0))
        self.input.bind("<<Paste>>", lambda e: self.root.after(120, self.analyze))
        self.input.bind("<KeyRelease>", self.schedule_analysis)
        self.input.bind("<Control-v>", lambda e: self.root.after(150, self.analyze))

    def source(self):
        return self.input.get("1.0", "end-1c")

    def set_input(self, text):
        self.input.delete("1.0", "end")
        self.input.insert("1.0", text)
        self.analyze()

    def analyze(self):
        src = self.source()
        self.preview.configure(state="normal")
        self.preview.delete("1.0", "end")
        for chunk, tag in preview_chunks(src, self.preserve_joiners_var.get()):
            if tag:
                self.preview.insert("end", chunk, tag)
            else:
                self.preview.insert("end", chunk)
        self.preview.configure(state="disabled")
        self.report.config(text=report_text(src, self.preserve_joiners_var.get()))

    def schedule_analysis(self, event=None):
        if self._after_id:
            self.root.after_cancel(self._after_id)
        self._after_id = self.root.after(250, self.analyze)

    def poll_clipboard(self):
        seq = clipboard_seq()
        changed = (seq != self.last_seq) if seq is not None else True
        self.last_seq = seq
        if self.watch_var.get() and changed:
            try:
                value = self.root.clipboard_get()
                if value and value != self.own_clip and (seq is not None or value != self.last_clip):
                    self.last_clip = value
                    if value.strip():
                        self.set_input(value)
                        if self.auto_clean_var.get():
                            cleaned, _ = clean_text(value, self.preserve_joiners_var.get())
                            self.set_clipboard(cleaned)
                            self.report.config(text=self.report.cget("text") +
                                               "\nCopie detectee : texte nettoye automatiquement dans le presse-papiers.")
            except tk.TclError:
                pass
        self.root.after(650, self.poll_clipboard)

    def paste_clipboard(self):
        try:
            value = self.root.clipboard_get()
        except tk.TclError:
            value = ""
        if value:
            self.last_clip = value
            self.set_input(value)
        else:
            messagebox.showinfo("Presse-papiers", "Le presse-papiers ne contient pas de texte.")

    def set_clipboard(self, value):
        self.own_clip = value
        self.root.clipboard_clear()
        self.root.clipboard_append(value)
        self.root.update_idletasks()
        self.last_clip = value
        self.last_seq = clipboard_seq()

    def open_file(self):
        path = filedialog.askopenfilename(filetypes=[("Fichiers texte / Markdown", "*.txt *.md"),
                                                     ("Tous les fichiers", "*.*")])
        if path:
            try:
                for enc in ("utf-8-sig", "cp1252"):
                    try:
                        with open(path, "r", encoding=enc) as f:
                            data = f.read()
                        break
                    except UnicodeDecodeError:
                        continue
                else:
                    with open(path, "r", encoding="utf-8", errors="replace") as f:
                        data = f.read()
                self.file_path = path
                self.set_input(data)
            except Exception as e:
                messagebox.showerror("Ouverture impossible", str(e))

    def save_text_as(self, content, default_name="texte_nettoye.txt"):
        path = filedialog.asksaveasfilename(defaultextension=".txt", initialfile=default_name,
                                            filetypes=[("Fichiers texte", "*.txt")])
        if path:
            try:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(content)
                self.file_path = path
                messagebox.showinfo("Enregistrement", f"Fichier TXT nettoye enregistre :\n{path}")
            except Exception as e:
                messagebox.showerror("Enregistrement impossible", str(e))

    def save_file(self):
        result, _ = clean_text(self.source(), self.preserve_joiners_var.get())
        default = (os.path.splitext(os.path.basename(self.file_path))[0] + "_nettoye.txt") if self.file_path else "texte_nettoye.txt"
        self.save_text_as(result, default)

    def clean_compare(self):
        src = self.source()
        result, _ = clean_text(src, self.preserve_joiners_var.get())
        win = tk.Toplevel(self.root)
        win.title("Comparaison avant / apres nettoyage")
        win.geometry("1100x640")
        win.configure(bg="#111827")
        panes = tk.Frame(win, bg="#111827")
        panes.pack(fill="both", expand=True, padx=12, pady=12)
        panes.columnconfigure((0, 1), weight=1)
        panes.rowconfigure(1, weight=1)
        tk.Label(panes, text="AVANT — ORIGINAL", bg="#111827", fg="white", font=("Segoe UI", 10, "bold")).grid(row=0, column=0, sticky="w")
        tk.Label(panes, text="APRES — NETTOYE", bg="#111827", fg="white", font=("Segoe UI", 10, "bold")).grid(row=0, column=1, sticky="w")
        a, ta = self.text_area(panes, False)
        b, tb = self.text_area(panes, False)
        a.grid(row=1, column=0, sticky="nsew", padx=4)
        b.grid(row=1, column=1, sticky="nsew", padx=4)
        ta.configure(state="normal"); ta.insert("1.0", src); ta.configure(state="disabled")
        tb.configure(state="normal"); tb.insert("1.0", result); tb.configure(state="disabled")
        btns = tk.Frame(win, bg="#111827")
        btns.pack(pady=(0, 10))
        self.button(btns, "COPIER LE TEXTE NETTOYE", lambda: self.copy_text(result), "#047857").pack(side="left", padx=5)
        self.button(btns, "ENREGISTRER LE NETTOYE", lambda: self.save_text_as(result), "#1d4ed8").pack(side="left", padx=5)

    def copy_text(self, value):
        self.set_clipboard(value)
        self.report.config(text=self.report.cget("text") + "\nTexte nettoye copie dans le presse-papiers.")

    def clean_copy(self):
        result, _ = clean_text(self.source(), self.preserve_joiners_var.get())
        self.copy_text(result)

    def clear(self):
        self.input.delete("1.0", "end")
        self.last_seq = clipboard_seq()
        try:
            self.last_clip = self.root.clipboard_get()
        except tk.TclError:
            self.last_clip = None
        self.analyze()


if __name__ == "__main__":
    root = tk.Tk()
    App(root)
    root.mainloop()
