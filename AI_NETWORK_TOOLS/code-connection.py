# -*- coding: utf-8 -*-
"""
Analyseur réseau — lit les informations de la carte Ethernet (port RJ45)
et les affiche dans une interface : adaptateurs, trafic en temps réel,
connexions actives, capture de paquets.

Usage : à lancer sur TON propre PC, sur ton propre réseau.
"""

import json
import os
import re
import subprocess
import threading
import time
import tkinter as tk
from tkinter import ttk, messagebox
import psutil

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP
    SCAPY_OK = True
except Exception:
    SCAPY_OK = False

# Processus légitimes qu'on ne doit JAMAIS tuer automatiquement.
PROCS_SURS = {"system", "idle", "registry", "smss", "csrss", "wininit", "winlogon",
              "svchost", "lsass", "services", "dwm", "explorer", "conhost", "taskhostw",
              "runtimebroker", "searchhost", "shellexperiencehost", "textinputhost",
              "securityhealthsystray", "msmpeng", "python", "pythonw"}

# Ports leurre armés par l'honeypot (uniquement ceux non utilisés par de vrais services).
HONEYPOT_PORTS = [21, 23, 110, 143, 1080, 2323, 31337]

# ---------- Couleurs ----------
BG = "#050509"
PANEL = "#0d0d14"
CYAN = "#00e5ff"
VIOLET = "#a855f7"
GREEN = "#22c55e"
WHITE = "#f5f5f5"
MUTED = "#8b8b9e"
ORANGE = "#ff9f43"
RED = "#ef4444"


def format_octets(n):
    for unite in ("o", "Ko", "Mo", "Go", "To"):
        if n < 1024:
            return f"{n:.1f} {unite}" if unite != "o" else f"{int(n)} o"
        n /= 1024
    return f"{n:.1f} Po"


def addr_famille(famille):
    return {psutil.AF_LINK: "MAC", socket.AF_INET: "IPv4",
            socket.AF_INET6: "IPv6"}.get(famille, str(famille))


import socket  # placé ici après usage dans addr_famille (importé avant l'appel réel)


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Analyseur réseau — Carte Ethernet")
        self.geometry("900x650")
        self.configure(bg=BG)

        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("Net.Treeview", background=PANEL,
                        fieldbackground=PANEL, foreground=WHITE,
                        borderwidth=0, rowheight=24, font=("Segoe UI", 9))
        style.configure("Net.Treeview.Heading", background="#14141f",
                        foreground=CYAN, font=("Segoe UI", 9, "bold"),
                        relief="flat")
        style.map("Net.Treeview", background=[("selected", VIOLET)])
        style.configure("Net.Horizontal.TProgressbar", background=CYAN,
                        troughcolor=PANEL, borderwidth=0, thickness=6)

        titre = tk.Label(self, text="ANALYSEUR RÉSEAU", font=("Segoe UI", 20, "bold"),
                         fg=CYAN, bg=BG)
        titre.pack(anchor="w", padx=14, pady=(10, 0))

        self.surveillance = False
        self.capture_active = False

        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=14, pady=10)
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure("TNotebook.Tab", background=PANEL, foreground=MUTED,
                        font=("Segoe UI", 10, "bold"), padding=[14, 6])
        style.map("TNotebook.Tab", background=[("selected", VIOLET)],
                  foreground=[("selected", WHITE)])

        self._onglet_adaptateurs()
        self._onglet_trafic()
        self._onglet_connexions()
        self._onglet_capture()
        self._onglet_defense()

        self._rafraichir_adaptateurs()
        self.arret_prevu = False
        self.protocol("WM_DELETE_WINDOW", self._fermer)

    # ================= Onglet 1 : Adaptateurs =================
    def _onglet_adaptateurs(self):
        onglet = tk.Frame(self.notebook, bg=BG)
        self.notebook.add(onglet, text="  Cartes réseau  ")

        barre = tk.Frame(onglet, bg=BG)
        barre.pack(fill="x", pady=(0, 8))
        tk.Button(barre, text="Actualiser", font=("Segoe UI", 10, "bold"),
                  bg=CYAN, fg="#001014", relief="flat", cursor="hand2",
                  command=self._rafraichir_adaptateurs).pack(side="left", ipadx=10, ipady=4)

        cadre = tk.Frame(onglet, bg=PANEL, highlightthickness=1,
                         highlightbackground="#1c1c28")
        cadre.pack(fill="both", expand=True)
        cols = ("carte", "type", "adresse", "etat")
        self.tree_adapt = ttk.Treeview(cadre, columns=cols, show="headings",
                                       style="Net.Treeview")
        for c, t, w, a in (("carte", "Carte", 260, "w"), ("type", "Type", 80, "center"),
                           ("adresse", "Adresse", 200, "w"), ("etat", "État", 120, "center")):
            self.tree_adapt.heading(c, text=t)
            self.tree_adapt.column(c, width=w, anchor=a)
        scroll = ttk.Scrollbar(cadre, orient="vertical", command=self.tree_adapt.yview)
        self.tree_adapt.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.tree_adapt.pack(fill="both", expand=True)

    def _rafraichir_adaptateurs(self):
        for c in self.tree_adapt.get_children():
            self.tree_adapt.delete(c)
        stats = psutil.net_if_stats()
        addrs = psutil.net_if_addrs()
        io = psutil.net_io_counters(pernic=True)
        for nom, liste in addrs.items():
            st = stats.get(nom)
            etat = "▶ Actif" if (st and st.isup) else "✕ Inactif"
            vitesse = f"{st.speed} Mbps" if (st and st.speed) else "—"
            for a in liste:
                self.tree_adapt.insert("", "end", values=(
                    nom, addr_famille(a.family), a.address,
                    f"{etat} ({vitesse})" if a.family == psutil.AF_LINK else ""))

    # ================= Onglet 2 : Trafic =================
    def _onglet_trafic(self):
        onglet = tk.Frame(self.notebook, bg=BG)
        self.notebook.add(onglet, text="  Trafic en direct  ")

        self.lbl_carte = tk.Label(onglet, text="", font=("Segoe UI", 10),
                                  fg=MUTED, bg=BG)
        self.lbl_carte.pack(anchor="w")

        barre = tk.Frame(onglet, bg=BG)
        barre.pack(fill="x", pady=6)
        tk.Label(barre, text="Carte à surveiller :", font=("Segoe UI", 10),
                 fg=MUTED, bg=BG).pack(side="left")
        self.combo_cartes = ttk.Combobox(barre, state="readonly", width=40,
                                         font=("Consolas", 10))
        self.combo_cartes.pack(side="left", padx=(6, 8))

        self.btn_trafic = tk.Button(barre, text="Démarrer", font=("Segoe UI", 10, "bold"),
                                    bg=GREEN, fg="#001210", relief="flat", cursor="hand2",
                                    command=self._basculer_trafic)
        self.btn_trafic.pack(side="left", ipadx=10, ipady=4)

        # Bloc de compteurs
        bloc = tk.Frame(onglet, bg=PANEL, highlightthickness=1,
                        highlightbackground="#1c1c28")
        bloc.pack(fill="x", pady=(8, 8), ipady=12)
        self.compteurs = {}
        ligne1 = tk.Frame(bloc, bg=PANEL); ligne1.pack(fill="x", pady=4)
        ligne2 = tk.Frame(bloc, bg=PANEL); ligne2.pack(fill="x", pady=4)
        for parent, cle, libelle, couleur in (
                (ligne1, "envoyes", "↗ Envoyés (session)", ORANGE),
                (ligne1, "recus", "↙ Reçus (session)", CYAN),
                (ligne1, "vitesse_env", "↗ Débit montant", ORANGE),
                (ligne1, "vitesse_rec", "↙ Débit descendant", CYAN),
                (ligne2, "paquets_env", "↗ Paquets envoyés", ORANGE),
                (ligne2, "paquets_rec", "↙ Paquets reçus", CYAN)):
            cadre = tk.Frame(parent, bg=PANEL)
            cadre.pack(side="left", expand=True, padx=10)
            tk.Label(cadre, text=libelle, font=("Segoe UI", 9), fg=MUTED,
                     bg=PANEL).pack()
            lbl = tk.Label(cadre, text="0", font=("Consolas", 15, "bold"),
                           fg=couleur, bg=PANEL)
            lbl.pack()
            self.compteurs[cle] = lbl

        # Graphique simplifié (canvas barres)
        self.canvas = tk.Canvas(onglet, bg=PANEL, highlightthickness=1,
                                highlightbackground="#1c1c28", height=140)
        self.canvas.pack(fill="both", expand=True)
        self.historique = []

    def _basculer_trafic(self):
        if not self.surveillance:
            nom = self.combo_cartes.get()
            if not nom:
                return
            self.surveillance = True
            self.btn_trafic.config(text="Arrêter", bg=RED, fg=WHITE)
            self.lbl_carte.config(text=f"Surveillance de : {nom}", fg=CYAN)
            self.io_debut = psutil.net_io_counters(pernic=True).get(nom)
            self.t_debut = time.time()
            self.last_io = self.io_debut
            self.last_t = self.t_debut
            threading.Thread(target=self._boucle_trafic, args=(nom,), daemon=True).start()
        else:
            self.surveillance = False
            self.btn_trafic.config(text="Démarrer", bg=GREEN, fg="#001210")

    def _boucle_trafic(self, nom):
        while self.surveillance:
            io = psutil.net_io_counters(pernic=True).get(nom)
            if io is None:
                break
            maintenant = time.time()
            dt = max(maintenant - self.last_t, 0.001)
            vit_env = (io.bytes_sent - self.last_io.bytes_sent) / dt
            vit_rec = (io.bytes_recv - self.last_io.bytes_recv) / dt
            self.last_io, self.last_t = io, maintenant

            def maj():
                if not self.surveillance:
                    return
                self.compteurs["envoyes"].config(
                    text=format_octets(io.bytes_sent - self.io_debut.bytes_sent))
                self.compteurs["recus"].config(
                    text=format_octets(io.bytes_recv - self.io_debut.bytes_recv))
                self.compteurs["vitesse_env"].config(
                    text=f"{format_octets(vit_env)}/s")
                self.compteurs["vitesse_rec"].config(
                    text=f"{format_octets(vit_rec)}/s")
                self.compteurs["paquets_env"].config(text=str(io.packets_sent - self.io_debut.packets_sent))
                self.compteurs["paquets_rec"].config(text=str(io.packets_recv - self.io_debut.packets_recv))
                self.historique.append((vit_env, vit_rec))
                if len(self.historique) > 60:
                    self.historique.pop(0)
                self._dessiner_graph()
            self.after(0, maj)
            time.sleep(1)

    def _dessiner_graph(self):
        c = self.canvas
        c.delete("all")
        w = c.winfo_width() or 800
        h = c.winfo_height() or 140
        if not self.historique:
            return
        maxi = max(max(v for v, _ in self.historique),
                   max(v for _, v in self.historique), 1)
        n = len(self.historique)
        pas = w / 60
        for i, (env, rec) in enumerate(self.historique):
            x = i * pas
            he = (env / maxi) * (h - 20)
            hr = (rec / maxi) * (h - 20)
            c.create_rectangle(x, h - he, x + pas - 1, h, fill=ORANGE, width=0)
            c.create_rectangle(x, h - hr, x + pas - 1, h - he, fill=CYAN, width=0)
        c.create_text(10, 10, anchor="w", text=f"Max : {format_octets(maxi)}/s",
                      fill=MUTED, font=("Segoe UI", 8))

    # ================= Onglet 3 : Connexions =================
    def _onglet_connexions(self):
        onglet = tk.Frame(self.notebook, bg=BG)
        self.notebook.add(onglet, text="  Connexions actives  ")

        barre = tk.Frame(onglet, bg=BG)
        barre.pack(fill="x", pady=(0, 8))
        tk.Button(barre, text="Actualiser", font=("Segoe UI", 10, "bold"),
                  bg=CYAN, fg="#001014", relief="flat", cursor="hand2",
                  command=self._rafraichir_connexions).pack(side="left", ipadx=10, ipady=4)

        cadre = tk.Frame(onglet, bg=PANEL, highlightthickness=1,
                         highlightbackground="#1c1c28")
        cadre.pack(fill="both", expand=True)
        cols = ("proto", "local", "distant", "etat", "processus")
        self.tree_conn = ttk.Treeview(cadre, columns=cols, show="headings",
                                      style="Net.Treeview")
        for c, t, w, a in (("proto", "Proto", 60, "center"),
                           ("local", "Adresse locale", 180, "w"),
                           ("distant", "Adresse distante", 180, "w"),
                           ("etat", "État", 110, "center"),
                           ("processus", "Processus", 200, "w")):
            self.tree_conn.heading(c, text=t)
            self.tree_conn.column(c, width=w, anchor=a)
        scroll = ttk.Scrollbar(cadre, orient="vertical", command=self.tree_conn.yview)
        self.tree_conn.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.tree_conn.pack(fill="both", expand=True)

    def _rafraichir_connexions(self):
        for c in self.tree_conn.get_children():
            self.tree_conn.delete(c)
        pids = {p.pid: p.info["name"] for p in psutil.process_iter(["name"])}
        for conn in psutil.net_connections(kind="inet"):
            if conn.status == "CLOSED":
                continue
            proc = pids.get(conn.pid, "—") if conn.pid else "—"
            laddr = f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "—"
            raddr = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "—"
            self.tree_conn.insert("", "end", values=(
                conn.type.name if hasattr(conn.type, "name") else str(conn.type),
                laddr, raddr, conn.status, proc))

    # ================= Onglet 4 : Capture =================
    def _onglet_capture(self):
        onglet = tk.Frame(self.notebook, bg=BG)
        self.notebook.add(onglet, text="  Capture de paquets  ")

        if not SCAPY_OK:
            tk.Label(onglet, text="scapy n'est pas installé (pip install scapy)\n"
                     "Sous Windows, installe aussi Npcap pour capter les paquets.",
                     font=("Segoe UI", 10), fg=ORANGE, bg=BG, justify="left").pack(pady=20)
            return

        barre = tk.Frame(onglet, bg=BG)
        barre.pack(fill="x", pady=(0, 8))
        tk.Label(barre, text="Carte :", font=("Segoe UI", 10), fg=MUTED,
                 bg=BG).pack(side="left")
        self.combo_capture = ttk.Combobox(barre, state="readonly", width=35,
                                          font=("Consolas", 9))
        self.combo_capture.pack(side="left", padx=(6, 8))
        self.btn_capture = tk.Button(barre, text="Capturer", font=("Segoe UI", 10, "bold"),
                                     bg=GREEN, fg="#001210", relief="flat", cursor="hand2",
                                     command=self._basculer_capture)
        self.btn_capture.pack(side="left", ipadx=10, ipady=4)

        cadre = tk.Frame(onglet, bg=PANEL, highlightthickness=1,
                         highlightbackground="#1c1c28")
        cadre.pack(fill="both", expand=True)
        cols = ("heure", "proto", "src", "dst", "info")
        self.tree_cap = ttk.Treeview(cadre, columns=cols, show="headings",
                                     style="Net.Treeview")
        for c, t, w, a in (("heure", "Heure", 90, "center"), ("proto", "Proto", 70, "center"),
                           ("src", "Source", 170, "w"), ("dst", "Destination", 170, "w"),
                           ("info", "Info", 240, "w")):
            self.tree_cap.heading(c, text=t)
            self.tree_cap.column(c, width=w, anchor=a)
        scroll = ttk.Scrollbar(cadre, orient="vertical", command=self.tree_cap.yview)
        self.tree_cap.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.tree_cap.pack(fill="both", expand=True)

    def _basculer_capture(self):
        if not self.capture_active:
            iface = self.combo_capture.get() or None
            self.capture_active = True
            self.btn_capture.config(text="Arrêter", bg=RED, fg=WHITE)
            threading.Thread(target=self._capture_worker, args=(iface,),
                             daemon=True).start()
        else:
            self.capture_active = False
            self.btn_capture.config(text="Capturer", bg=GREEN, fg="#001210")

    def _capture_worker(self, iface):
        def traiter(pkt):
            if not self.capture_active:
                return
            heure = time.strftime("%H:%M:%S")
            if IP in pkt:
                proto = "TCP" if TCP in pkt else "UDP" if UDP in pkt else \
                        "ICMP" if ICMP in pkt else str(pkt[IP].proto)
                src, dst = pkt[IP].src, pkt[IP].dst
            elif ARP in pkt:
                proto, src, dst = "ARP", pkt[ARP].psrc, pkt[ARP].pdst
            else:
                proto, src, dst = "Autre", "—", "—"
            info = pkt.summary()
            def ajout():
                self.tree_cap.insert("", 0, values=(heure, proto, src, dst, info))
                if len(self.tree_cap.get_children()) > 500:
                    self.tree_cap.delete(self.tree_cap.get_children()[-1])
            self.after(0, ajout)
        try:
            sniff(iface=iface, prn=traiter, store=False,
                  stop_filter=lambda _: not self.capture_active)
        except Exception as e:
            self.after(0, lambda: self.tree_cap.insert(
                "", 0, values=("", "ERREUR", str(e), "", "Lance en administrateur ?")))

    # ================= Onglet 5 : Défense anti-intrusion =================
    def _est_prive(self, ip):
        if not ip or ip in ("—", "-"):
            return True
        if ip.startswith(("127.", "10.", "192.168.", "169.254.", "0.0.0.0",
                          "::1", "fe80:", "fc00:", "fd00:")):
            return True
        m = re.match(r"^172\.(\d+)\.", ip)
        if m and 16 <= int(m.group(1)) <= 31:
            return True
        return False

    def _onglet_defense(self):
        onglet = tk.Frame(self.notebook, bg=BG)
        self.notebook.add(onglet, text="  Défense anti-intrusion  ")

        barre = tk.Frame(onglet, bg=BG)
        barre.pack(fill="x", pady=(0, 8))
        self.btn_defense = tk.Button(barre, text="Activer la défense", font=("Segoe UI", 10, "bold"),
                                     bg=GREEN, fg="#001210", relief="flat", cursor="hand2",
                                     command=self._basculer_defense)
        self.btn_defense.pack(side="left", ipadx=10, ipady=4)
        tk.Button(barre, text="Localiser l'IP sélectionnée", font=("Segoe UI", 10),
                  bg=VIOLET, fg=WHITE, relief="flat", cursor="hand2",
                  command=self._localiser_ip).pack(side="left", padx=8, ipadx=10, ipady=4)
        tk.Button(barre, text="Ouvrir le fichier de preuves", font=("Segoe UI", 10),
                  bg=ORANGE, fg="#221400", relief="flat", cursor="hand2",
                  command=self._ouvrir_preuves).pack(side="left", ipadx=10, ipady=4)
        tk.Button(barre, text="Signaler au FAI (IP sélectionnée)", font=("Segoe UI", 10),
                  bg=RED, fg=WHITE, relief="flat", cursor="hand2",
                  command=self._signaler_fai).pack(side="left", padx=8, ipadx=10, ipady=4)
        self.blocage_auto = tk.BooleanVar(value=True)
        tk.Checkbutton(barre, text="Blocage auto (IP + processus)", variable=self.blocage_auto,
                       font=("Segoe UI", 9), fg=WHITE, bg=BG, selectcolor=PANEL,
                       activebackground=BG, activeforeground=CYAN).pack(side="left", padx=6)
        self.lbl_defense = tk.Label(barre, text="Détecte : scan de ports + ARP spoofing (MITM).",
                                    font=("Segoe UI", 9), fg=MUTED, bg=BG)
        self.lbl_defense.pack(side="left", padx=8)

        cadre = tk.Frame(onglet, bg=PANEL, highlightthickness=1,
                         highlightbackground="#1c1c28")
        cadre.pack(fill="both", expand=True)
        cols = ("heure", "type", "ip", "detail")
        self.tree_def = ttk.Treeview(cadre, columns=cols, show="headings",
                                     style="Net.Treeview")
        for c, t, w, a in (("heure", "Heure", 90, "center"),
                           ("type", "Type d'alerte", 170, "w"),
                           ("ip", "IP", 150, "w"),
                           ("detail", "Détail", 420, "w")):
            self.tree_def.heading(c, text=t)
            self.tree_def.column(c, width=w, anchor=a)
        scroll = ttk.Scrollbar(cadre, orient="vertical", command=self.tree_def.yview)
        self.tree_def.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.tree_def.pack(fill="both", expand=True)
        self.tree_def.tag_configure("critique", foreground=RED)
        self.tree_def.tag_configure("attention", foreground=ORANGE)
        self.tree_def.tag_configure("info", foreground=CYAN)

        self.defense_active = False
        self.scan_map = {}      # ip -> {"ports": set, "t0": float}
        self.arp_base = {}      # ip -> mac de référence
        self.banned_ips = set() # IP déjà bannies via le pare-feu
        self.admin_ok = False
        self.honeypot_serveurs = []
        dossier = os.path.dirname(os.path.abspath(__file__))
        self.preuves_path = os.path.join(dossier, "preuves_intrusion.txt")

    def _evidence(self, type_alerte, ip, detail):
        try:
            with open(self.preuves_path, "a", encoding="utf-8") as f:
                f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} | {type_alerte} | {ip} | {detail}\n")
        except OSError:
            pass

    def _alerte(self, type_alerte, ip, detail, tag):
        heure = time.strftime("%H:%M:%S")
        def ajout():
            self.tree_def.insert("", 0, values=(heure, type_alerte, ip, detail), tags=(tag,))
            enfants = self.tree_def.get_children()
            if len(enfants) > 200:
                self.tree_def.delete(enfants[-1])
        self.after(0, ajout)
        self._evidence(type_alerte, ip, detail)

    def _basculer_defense(self):
        if not self.defense_active:
            self.defense_active = True
            self.btn_defense.config(text="Arrêter", bg=RED, fg=WHITE)
            self.lbl_defense.config(text="DÉFENSE ACTIVE — surveillance toutes les 2 s", fg=GREEN)
            try:
                import ctypes
                self.admin_ok = bool(ctypes.windll.shell32.IsUserAnAdmin())
            except Exception:
                self.admin_ok = False
            if self.admin_ok:
                self._alerte("INFO", "-", "Droits administrateur : blocage pare-feu disponible.", "info")
            else:
                self._alerte("INFO", "-", "Sans admin : détection OK, mais blocage pare-feu indisponible (relance en admin).", "attention")
            self._alerte("INFO", "-", "Défense activée. Apprentissage de la ligne de base ARP...", "info")
            self._demarrer_honeypots()
            threading.Thread(target=self._defense_worker, daemon=True).start()
        else:
            self.defense_active = False
            for srv in self.honeypot_serveurs:
                try:
                    srv.close()
                except OSError:
                    pass
            self.honeypot_serveurs.clear()
            self.btn_defense.config(text="Activer la défense", bg=GREEN, fg="#001210")
            self.lbl_defense.config(text="Défense arrêtée.", fg=MUTED)

    def _ouvrir_preuves(self):
        if not os.path.exists(self.preuves_path):
            self._evidence("INFO", "-", "Journal des preuves créé")
        try:
            os.startfile(self.preuves_path)
        except OSError as e:
            messagebox.showerror("Preuves", f"Impossible d'ouvrir :\n{e}")

    def _localiser_ip(self):
        sel = self.tree_def.selection()
        if not sel:
            messagebox.showinfo("Localisation", "Sélectionne d'abord une ligne dans le tableau.")
            return
        ip = self.tree_def.item(sel[0], "values")[2]
        if self._est_prive(ip):
            messagebox.showinfo("Localisation", "IP locale ou inconnue : rien à localiser.")
            return
        try:
            from urllib.request import urlopen
            url = ("http://ip-api.com/json/" + ip +
                   "?fields=status,country,regionName,city,isp,org,as,proxy,hosting,query")
            with urlopen(url, timeout=10) as r:
                data = json.loads(r.read().decode())
            if data.get("status") != "success":
                raise ValueError(data.get("message", "échec de la requête"))
            txt = (f"IP : {data.get('query', ip)}\n"
                   f"Pays : {data.get('country', '?')} ({data.get('regionName', '?')} — {data.get('city', '?')})\n"
                   f"FAI : {data.get('isp', '?')}\n"
                   f"Organisation : {data.get('org', '?')}\n"
                   f"AS : {data.get('as', '?')}\n"
                   f"Proxy/VPN : {data.get('proxy', '?')} | Hébergeur datacenter : {data.get('hosting', '?')}\n\n"
                   f"Ces informations sont utiles pour un signalement (police, FAI, plateformes).")
            messagebox.showinfo("Localisation de l'IP", txt)
            self._evidence("GEOLOC", ip, f"{data.get('country', '?')} / {data.get('isp', '?')} / {data.get('as', '?')}")
        except Exception as e:
            messagebox.showerror("Localisation", f"Impossible de localiser {ip} :\n{e}")

    def _lire_table_arp(self):
        """Retourne {ip: mac} depuis la table ARP de Windows (sans droits admin)."""
        table = {}
        try:
            sortie = subprocess.run(["arp", "-a"], capture_output=True, text=True,
                                    encoding="utf-8", errors="ignore").stdout
            for ligne in sortie.splitlines():
                m = re.match(r"\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{12,17})\s", ligne)
                if m:
                    table[m.group(1)] = m.group(2).lower().replace("-", ":")
        except Exception:
            pass
        return table

    # ---- Honeypots : faux services qui piègent l'attaquant (il se connecte à NOUS, on ne frappe jamais chez lui) ----
    def _demarrer_honeypots(self):
        ecoutes = set()
        try:
            ecoutes = {c.laddr.port for c in psutil.net_connections() if c.status == "LISTEN" and c.laddr}
        except Exception:
            pass
        armes = 0
        for port in HONEYPOT_PORTS:
            if port in ecoutes:
                continue
            threading.Thread(target=self._honeypot_worker, args=(port,), daemon=True).start()
            armes += 1
        self._alerte("INFO", "-", f"Honeypots armés sur {armes} ports leurre : toute connexion y est hostile.", "info")

    def _honeypot_worker(self, port):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind(("0.0.0.0", port))
            srv.listen(8)
            srv.settimeout(2)
        except OSError:
            return
        self.honeypot_serveurs.append(srv)
        while self.defense_active:
            try:
                client, addr = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._tarpit_conn, args=(client, addr, port), daemon=True).start()

    def _tarpit_conn(self, client, addr, port):
        """Capture la connexion, journalise tout, puis tient l'attaquant piégé 1 h (tarpit)."""
        ip = addr[0]
        client.settimeout(2)
        try:
            data = client.recv(256)
            if data:
                self._evidence("HONEYPOT_DATA", ip, f"port {port} : {data[:200]!r}")
        except OSError:
            data = b""
        self._alerte("HONEYPOT", ip, f"A touché le faux service port {port} — conn. piégée et journalisée.", "critique")
        self._evidence("HONEYPOT", ip, f"Connexion au port leurre {port}")
        self._bannir_ip(ip, f"Honeypot port {port} touché")
        try:
            client.sendall("220 Service prêt\r\n".encode("utf-8"))
            client.settimeout(10)
            fin = time.time() + 3600
            while self.defense_active and time.time() < fin:
                try:
                    bout = client.recv(64)
                    if not bout:
                        break
                    if bout.strip():
                        self._evidence("HONEYPOT_DATA", ip, f"port {port} : {bout[:120]!r}")
                except socket.timeout:
                    pass
                except OSError:
                    break
                time.sleep(1)
        except OSError:
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass

    # ---- Signalement au FAI de l'attaquant : contact "abuse" via RDAP ----
    def _signaler_fai(self, ip=None):
        if ip is None:
            sel = self.tree_def.selection()
            if not sel:
                messagebox.showinfo("Signalement", "Sélectionne d'abord une IP dans le tableau.")
                return
            ip = self.tree_def.item(sel[0], "values")[2]
        if self._est_prive(ip):
            messagebox.showinfo("Signalement", "IP locale : rien à signaler.")
            return
        abuse_mail, organisation = "", "?"
        try:
            from urllib.request import Request, urlopen
            req = Request("https://rdap.org/ip/" + ip,
                          headers={"User-Agent": "DefensePersonnelle/1.0"})
            with urlopen(req, timeout=15) as r:
                data = json.loads(r.read().decode())
            organisation = data.get("name") or "?"
            pile = [data]
            while pile and not abuse_mail:
                noeud = pile.pop()
                for ent in noeud.get("entities", []):
                    if "abuse" in ent.get("roles", []):
                        for prop in ent.get("vcardArray", [None, []])[1]:
                            if prop[0] == "email" and len(prop) >= 4:
                                abuse_mail = prop[3]
                    pile.append(ent)
        except Exception as e:
            messagebox.showwarning("Signalement", f"RDAP inaccessible ({e})\nLe rapport sera généré sans contact FAI.")

        preuves = ""
        try:
            with open(self.preuves_path, encoding="utf-8", errors="ignore") as f:
                preuves = "".join(l for l in f if ip in l)
        except OSError:
            pass
        rapport = ("RAPPORT D'INCIDENT — signalement FAI\n"
                   f"Généré le : {time.strftime('%Y-%m-%d %H:%M:%S')}\n"
                   f"IP source de l'attaque : {ip}\n"
                   f"Organisation : {organisation}\n"
                   f"Contact abuse : {abuse_mail or 'inconnu'}\n\n"
                   "Bonjour,\n\nUne machine de votre réseau (" + ip + ") a attaqué mon PC.\n"
                   "Les preuves horodatées ci-dessous sont issues de mon outil de défense.\n"
                   "Merci de prendre les mesures nécessaires contre cet abonné.\n\n--- PREUVES ---\n"
                   + preuves)
        chemin = os.path.join(os.path.dirname(self.preuves_path), f"rapport_abuse_{ip.replace(':', '_')}.txt")
        try:
            with open(chemin, "w", encoding="utf-8") as f:
                f.write(rapport)
        except OSError as e:
            messagebox.showerror("Signalement", f"Écriture impossible :\n{e}")
            return
        self._evidence("SIGNALEMENT", ip, f"Rapport FAI généré : {chemin} | mail: {abuse_mail or 'inconnu'}")
        if abuse_mail:
            import urllib.parse
            sujet = urllib.parse.quote(f"Signalement d'attaque depuis votre réseau - IP {ip}")
            corps = urllib.parse.quote(rapport[:1500])
            try:
                os.startfile(f"mailto:{abuse_mail}?subject={sujet}&body={corps}")
            except OSError:
                pass
            messagebox.showinfo("Signalement envoyé", f"Rapport : {chemin}\n\nMail prêt à envoyer à {abuse_mail}")
        else:
            messagebox.showinfo("Signalement", f"Rapport créé (contact FAI inconnu) :\n{chemin}")

    # ---- Réponses automatiques (défensives uniquement, aucun paquet envoyé à l'attaquant) ----
    def _bannir_ip(self, ip, raison):
        if ip in self.banned_ips:
            return
        self.banned_ips.add(ip)
        ok = False
        if self.admin_ok:
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            for direction in ("in", "out"):
                try:
                    subprocess.run(
                        ["netsh", "advfirewall", "firewall", "add", "rule",
                         f"name=Block Pirate IP {ip} {direction.upper()}",
                         f"dir={direction}", "action=block", f"remoteip={ip}"],
                        capture_output=True, creationflags=flags, timeout=30)
                    ok = True
                except Exception:
                    pass
        self._alerte("IP BANNIE" if ok else "IP À BANNIR (admin requis)", ip,
                     raison + (" — règle pare-feu ajoutée." if ok else " — lance en admin pour bloquer."),
                     "critique")
        self._evidence("BANNISSEMENT", ip,
                       raison + (" | pare-feu OK" if ok else " | pare-feu impossible (non admin)"))

    def _tuer_processus(self, pid, ip, raison):
        if not pid or pid <= 0:
            return
        try:
            proc = psutil.Process(pid)
            nom = proc.name()
            if nom.lower() in PROCS_SURS:
                return
            for p in [proc] + proc.children(recursive=True):
                try:
                    p.kill()
                except psutil.Error:
                    pass
            self._alerte("PROCESSUS ARRÊTÉ", ip, f"{nom} (PID {pid}) tué : {raison}", "critique")
            self._evidence("PROCESSUS_ARRETE", ip, f"{nom} (PID {pid}) : {raison}")
        except (psutil.NoSuchProcess, psutil.Error):
            pass

    def _defense_worker(self):
        tick = 0
        while self.defense_active:
            # ---- Détection de scan de ports ----
            try:
                ports_ecoute = {c.laddr.port for c in psutil.net_connections(kind="inet")
                                if c.status == "LISTEN" and c.laddr}
                for conn in psutil.net_connections(kind="inet"):
                    if conn.status not in ("ESTABLISHED", "SYN_RCVD") or not conn.raddr or not conn.laddr:
                        continue
                    rip = conn.raddr.ip
                    if self._est_prive(rip):
                        continue
                    if conn.laddr.port not in ports_ecoute:
                        continue  # trafic sortant normal (navigateur, etc.) -> ignoré
                    # Défense temps réel : connexion individuelle entrante depuis Internet
                    if self.blocage_auto.get():
                        self._bannir_ip(rip, f"Connexion entrante Internet → port local {conn.laddr.port}")
                        nom_proc = ""
                        try:
                            nom_proc = psutil.Process(conn.pid).name().lower() if conn.pid else ""
                        except psutil.Error:
                            pass
                        if nom_proc and nom_proc not in PROCS_SURS:
                            self._tuer_processus(conn.pid, rip,
                                                 f"conn. entrante Internet sur port {conn.laddr.port}")
                    entree = self.scan_map.setdefault(rip, {"ports": set(), "t0": time.time()})
                    entree["ports"].add(conn.laddr.port)
                    if time.time() - entree["t0"] > 120:
                        entree["ports"] = {conn.laddr.port}
                        entree["t0"] = time.time()
                        continue
                    if len(entree["ports"]) >= 5:
                        detail = (f"{len(entree['ports'])} ports locaux touchés en <2 min : "
                                  + ", ".join(str(p) for p in sorted(entree["ports"])[:15]))
                        self._alerte("SCAN DE PORTS", rip, detail, "critique")
                        self.scan_map.pop(rip, None)
            except Exception:
                pass

            # ---- Détection ARP spoofing (toutes les 10 s) ----
            tick += 1
            if tick % 5 == 0:
                table = self._lire_table_arp()
                if not self.arp_base and table:
                    self.arp_base = dict(table)
                    self._alerte("INFO", "-", f"Ligne de base ARP enregistrée ({len(table)} entrées).", "info")
                else:
                    for ip, mac in table.items():
                        base = self.arp_base.get(ip)
                        if base and base != mac:
                            self._alerte("ARP SPOOFING ?", ip,
                                         f"MAC changée : {base} → {mac} (attaque MITM possible)", "critique")
                            self.arp_base[ip] = mac  # évite de ré-aléter en boucle
            time.sleep(2)

    # ================= Divers =================
    def _fermer(self):
        self.surveillance = False
        self.capture_active = False
        self.arret_prevu = True
        self.destroy()

    def peupler_combos(self):
        cartes = list(psutil.net_if_addrs().keys())
        self.combo_cartes["values"] = cartes
        if cartes:
            self.combo_cartes.current(0)
        if SCAPY_OK:
            try:
                from scapy.arch.windows import get_windows_if_list
                noms = [f"{i['name']} — {i.get('description', '')[:40]}"
                        for i in get_windows_if_list()]
            except Exception:
                noms = cartes
            self.combo_capture["values"] = noms or cartes
            if noms or cartes:
                self.combo_capture.current(0)


if __name__ == "__main__":
    app = App()
    app.peupler_combos()
    app.mainloop()
