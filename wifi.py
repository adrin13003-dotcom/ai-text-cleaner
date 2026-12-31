# -*- coding: utf-8 -*-
"""
Scanneur Wi-Fi — détecte tous les réseaux à proximité avec
signal, canal, sécurité, bande. Windows uniquement (netsh).

À utiliser sur TON PC pour TON diagnostic.
"""
import subprocess
import re
import tkinter as tk
from tkinter import ttk
import threading

BG, PANEL = "#050509", "#0d0d14"
CYAN, VIOLET, GREEN = "#00e5ff", "#a855f7", "#22c55e"
WHITE, MUTED, ORANGE, RED = "#f5f5f5", "#8b8b9e", "#ff9f43", "#ef4444"


def scan_wifi():
    """Scanne les réseaux Wi-Fi visibles via netsh (Windows)."""
    sortie = subprocess.run(
        ["netsh", "wlan", "show", "networks", "mode=bssid"],
        capture_output=True, text=True, encoding="utf-8", errors="ignore").stdout

    reseaux = []
    reseau_courant = None
    for ligne in sortie.splitlines():
        ligne = ligne.strip()
        m = re.match(r"^SSID \d+ : (.*)$", ligne)
        if m:
            reseau_courant = {"ssid": m.group(1) or "(masqué)", "bssids": []}
            reseaux.append(reseau_courant)
            continue
        if reseau_courant is None:
            continue
        if "Authentification" in ligne:
            reseau_courant["auth"] = ligne.split(":", 1)[1].strip()
        elif "Chiffrement" in ligne:
            reseau_courant["chiffrement"] = ligne.split(":", 1)[1].strip()
        elif "Type de radio" in ligne:
            reseau_courant["radio"] = ligne.split(":", 1)[1].strip()
        elif "BSSID" in ligne:
            reseau_courant["bssids"].append({"bssid": ligne.split(":", 1)[1].strip()})
        elif "Signal" in ligne and reseau_courant["bssids"]:
            pct = int(re.search(r"(\d+)%", ligne).group(1))
            reseau_courant["bssids"][-1]["signal"] = pct
        elif "Canal" in ligne and reseau_courant["bssids"]:
            reseau_courant["bssids"][-1]["canal"] = ligne.split(":", 1)[1].strip()
    return reseaux


def signal_couleur(pct):
    if pct >= 80: return GREEN
    if pct >= 50: return CYAN
    if pct >= 25: return ORANGE
    return RED


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Scanneur Wi-Fi")
        self.geometry("860x560")
        self.configure(bg=BG)

        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("W.Treeview", background=PANEL, fieldbackground=PANEL,
                        foreground=WHITE, borderwidth=0, rowheight=24,
                        font=("Segoe UI", 9))
        style.configure("W.Treeview.Heading", background="#14141f",
                        foreground=CYAN, font=("Segoe UI", 9, "bold"), relief="flat")
        style.map("W.Treeview", background=[("selected", VIOLET)])

        tk.Label(self, text="RÉSEAUX WI-FI À PROXIMITÉ", font=("Segoe UI", 18, "bold"),
                 fg=CYAN, bg=BG).pack(anchor="w", padx=14, pady=(10, 4))

        barre = tk.Frame(self, bg=BG)
        barre.pack(fill="x", padx=14, pady=4)
        self.statut = tk.Label(barre, text="Clique sur Scanner.", font=("Segoe UI", 10),
                               fg=MUTED, bg=BG)
        self.statut.pack(side="left")
        tk.Button(barre, text="Scanner", font=("Segoe UI", 10, "bold"),
                  bg=GREEN, fg="#001210", relief="flat", cursor="hand2",
                  command=self.scanner).pack(side="right", ipadx=14, ipady=4)

        cadre = tk.Frame(self, bg=PANEL, highlightthickness=1,
                         highlightbackground="#1c1c28")
        cadre.pack(fill="both", expand=True, padx=14, pady=8)
        cols = ("ssid", "signal", "canal", "securite", "radio", "bssid")
        self.tree = ttk.Treeview(cadre, columns=cols, show="headings", style="W.Treeview")
        for c, t, w, a in (("ssid", "Nom du réseau (SSID)", 200, "w"),
                           ("signal", "Signal", 70, "center"),
                           ("canal", "Canal", 60, "center"),
                           ("securite", "Sécurité", 140, "w"),
                           ("radio", "Bande", 110, "w"),
                           ("bssid", "Adresse MAC (BSSID)", 170, "w")):
            self.tree.heading(c, text=t)
            self.tree.column(c, width=w, anchor=a)
        scroll = ttk.Scrollbar(cadre, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.tree.pack(fill="both", expand=True)
        self.tree.tag_configure("fort", foreground=GREEN)
        self.tree.tag_configure("moyen", foreground=CYAN)
        self.tree.tag_configure("faible", foreground=ORANGE)
        self.tree.tag_configure("tres_faible", foreground=RED)

    def scanner(self):
        self.statut.config(text="Scan en cours...", fg=CYAN)
        for c in self.tree.get_children():
            self.tree.delete(c)
        threading.Thread(target=self._worker, daemon=True).start()

    def _worker(self):
        reseaux = scan_wifi()
        self.after(0, lambda: self._afficher(reseaux))

    def _afficher(self, reseaux):
        total = 0
        for r in reseaux:
            for b in r.get("bssids", [{}]):
                pct = b.get("signal", 0)
                if pct >= 80:   tag = "fort"
                elif pct >= 50: tag = "moyen"
                elif pct >= 25: tag = "faible"
                else:           tag = "tres_faible"
                self.tree.insert("", "end", values=(
                    r.get("ssid", "?"), f"{pct}%", b.get("canal", "—"),
                    f"{r.get('auth', '?')} / {r.get('chiffrement', '?')}",
                    r.get("radio", "—"), b.get("bssid", "—")), tags=(tag,))
                total += 1
        self.statut.config(text=f"✔ {total} réseau(x) détecté(s).", fg=GREEN)


if __name__ == "__main__":
    App().mainloop()
