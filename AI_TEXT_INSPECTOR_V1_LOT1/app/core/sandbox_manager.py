"""Gestion prudente de Windows Sandbox pour AI TEXT INSPECTOR V1.

Les fichiers sont copiés dans un dossier de transit dédié puis exposés à la
machine virtuelle en lecture seule. Aucun fichier n'est exécuté automatiquement.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit
import os
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import re

FEATURE_NAME = "Containers-DisposableClientVM"


@dataclass(frozen=True)
class SandboxStatus:
    enabled: bool
    supported_os: bool
    feature_state: str
    message: str


def _windows_edition() -> str:
    try:
        import winreg  # type: ignore
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as key:
            return str(winreg.QueryValueEx(key, "EditionID")[0])
    except Exception:
        return ""


def _feature_state() -> str:
    """Lit l'état sans élévation.

    Get-WindowsOptionalFeature exige les droits administrateur et renvoie une
    erreur sinon, ce qui faisait croire à tort que l'état était inconnu.
    Win32_OptionalFeature est lisible par un utilisateur normal.
    """
    if os.name != "nt":
        return "Unknown"
    command = [
        "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
        f"$f = Get-CimInstance -ClassName Win32_OptionalFeature -Filter \"Name='{FEATURE_NAME}'\"; "
        "if ($f) { $f.InstallState }",
    ]
    try:
        result = subprocess.run(command, capture_output=True, text=True,
                                timeout=25, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if result.returncode == 0:
            state = result.stdout.strip().splitlines()[-1].strip() if result.stdout.strip() else ""
            return {"1": "Enabled", "2": "Disabled",
                    "3": "Absent", "4": "Unknown"}.get(state, "Unknown")
    except (OSError, subprocess.TimeoutExpired, IndexError):
        pass
    return "Unknown"


def check_sandbox_status() -> SandboxStatus:
    if os.name != "nt":
        return SandboxStatus(False, False, "Unsupported",
                             "Windows Sandbox est disponible uniquement sous Windows.")
    edition = _windows_edition().lower()
    supported_edition = any(token in edition for token in ("professional", "enterprise", "education"))
    state = _feature_state()
    enabled = state.lower() == "enabled"
    if not supported_edition:
        return SandboxStatus(False, False, state,
                             f"Édition Windows détectée : {edition or 'non déterminée'}. Windows Sandbox nécessite une édition prise en charge (Pro, Entreprise ou Éducation).")
    if enabled:
        return SandboxStatus(True, True, state,
                             "Fonctionnalité Windows Sandbox activée. Les réglages d'isolation seront définis dans chaque fichier .wsb généré.")
    if state.lower() == "disabled":
        return SandboxStatus(False, True, state,
                             "Windows prend en charge Sandbox, mais la fonctionnalité est désactivée.")
    return SandboxStatus(False, True, state,
                         "Windows n'a pas confirmé l'état de la fonctionnalité. Vérifie les composants Windows et réessaie.")


def request_sandbox_activation() -> tuple[bool, str]:
    if os.name != "nt":
        return False, "Cette opération nécessite Windows."
    ps_command = (
        f"Enable-WindowsOptionalFeature -Online -FeatureName '{FEATURE_NAME}' -All -NoRestart"
    )
    encoded = __import__("base64").b64encode(ps_command.encode("utf-16le")).decode("ascii")
    launch = ["powershell.exe", "-NoProfile", "-Command",
              f"Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile -EncodedCommand {encoded}'"]
    try:
        subprocess.Popen(launch, close_fds=True)
        return True, "La demande d'autorisation administrateur a été transmise à Windows. L'activation reste à confirmer dans Windows."
    except OSError as exc:
        return False, f"Impossible de demander l'élévation administrateur : {exc}"


def _xml_text(parent: ET.Element, tag: str, value: str) -> None:
    child = ET.SubElement(parent, tag)
    child.text = value


def prepare_sandbox_file(source_file: str | Path) -> tuple[Path, Path]:
    """Copie un fichier dans une zone dédiée et génère un .wsb restrictif.

    Retourne (fichier_wsb, copie_hote). La copie est montée en lecture seule.
    Aucun lancement du fichier suspect n'est effectué.
    """
    original = Path(source_file).expanduser()
    if original.is_symlink():
        raise ValueError("Les liens symboliques ne sont pas acceptés.")
    source = original.resolve(strict=True)
    if not source.is_file():
        raise ValueError("Le chemin choisi n'est pas un fichier ordinaire.")

    root = Path(os.environ.get("LOCALAPPDATA", tempfile.gettempdir())) / "AI_TEXT_INSPECTOR" / "Sandbox"
    root.mkdir(parents=True, exist_ok=True)
    staging = root / "DepotLectureSeule"
    staging.mkdir(parents=True, exist_ok=True)
    # Nettoyage des anciens fichiers du seul dossier de transit de l'application.
    for child in staging.iterdir():
        try:
            if child.is_file() or child.is_symlink():
                child.unlink()
            elif child.is_dir():
                shutil.rmtree(child)
        except OSError:
            pass

    destination = staging / source.name
    if destination.exists():
        destination = staging / f"{source.stem}_copie{source.suffix}"
    shutil.copy2(source, destination)

    config = ET.Element("Configuration")
    mapped = ET.SubElement(config, "MappedFolders")
    folder = ET.SubElement(mapped, "MappedFolder")
    _xml_text(folder, "HostFolder", str(staging))
    _xml_text(folder, "SandboxFolder", r"C:\Users\WDAGUtilityAccount\Desktop\Fichier_a_inspecter")
    _xml_text(folder, "ReadOnly", "true")
    _xml_text(config, "Networking", "Disable")
    _xml_text(config, "ClipboardRedirection", "Disable")
    _xml_text(config, "PrinterRedirection", "Disable")
    _xml_text(config, "AudioInput", "Disable")
    _xml_text(config, "VideoInput", "Disable")
    _xml_text(config, "vGPU", "Disable")
    _xml_text(config, "ProtectedClient", "Enable")
    _xml_text(config, "MemoryInMB", "4096")

    wsb_path = root / "AI_TEXT_INSPECTOR_Inspection.wsb"
    ET.ElementTree(config).write(wsb_path, encoding="utf-8", xml_declaration=True)
    return wsb_path, destination


def open_file_in_sandbox(source_file: str | Path) -> tuple[bool, str]:
    """Lance Windows Sandbox avec le fichier fourni comme contenu passif.

    Le document est visible dans un dossier en lecture seule. Il n'est pas
    ouvert ni exécuté automatiquement.
    """
    status = check_sandbox_status()
    if not status.enabled or not status.supported_os:
        return False, status.message
    executable = Path(os.environ.get("WINDIR", r"C:\Windows")) / "System32" / "WindowsSandbox.exe"
    if not executable.is_file():
        return False, "WindowsSandbox.exe est introuvable. Redémarre Windows si la fonctionnalité vient d'être activée."
    try:
        wsb_path, copied_file = prepare_sandbox_file(source_file)
        subprocess.Popen([str(executable), str(wsb_path)], close_fds=True)
        return True, (
            f"La Sandbox a reçu le fichier « {copied_file.name} ». "
            "Il est partagé en lecture seule. Réseau et presse-papiers désactivés. "
            "Le fichier n'a pas été ouvert ni exécuté automatiquement."
        )
    except Exception as exc:
        return False, f"Préparation ou démarrage de la Sandbox impossible : {exc}"


FORBIDDEN_URL_CHARS = re.compile(r'["<>\\\s]')


def normalize_sandbox_url(url: str) -> str:
    candidate = (url or "").strip()
    if not candidate:
        raise ValueError("Adresse vide.")
    if FORBIDDEN_URL_CHARS.search(candidate):
        raise ValueError("Caractère interdit dans l'adresse.")
    parts = urlsplit(candidate)
    if parts.scheme and parts.scheme.lower() not in {"http", "https"}:
        raise ValueError("Seules les adresses http et https peuvent être ouvertes.")
    if not parts.scheme:
        candidate = "https://" + candidate
        parts = urlsplit(candidate)
    if not parts.hostname:
        raise ValueError("Adresse sans nom d'hôte.")
    return candidate


def prepare_sandbox_url(url: str) -> Path:
    """Génère un .wsb qui ouvre l'adresse dans le navigateur de la Sandbox.

    Le réseau est activé dans la Sandbox uniquement, parce qu'une page ne peut
    pas se charger sans lui. Le presse-papiers reste désactivé.
    """
    target = normalize_sandbox_url(url)
    root = Path(os.environ.get("LOCALAPPDATA", tempfile.gettempdir())) / "AI_TEXT_INSPECTOR" / "Sandbox"
    root.mkdir(parents=True, exist_ok=True)
    config = ET.Element("Configuration")
    _xml_text(config, "Networking", "Enable")
    _xml_text(config, "ClipboardRedirection", "Disable")
    _xml_text(config, "PrinterRedirection", "Disable")
    _xml_text(config, "AudioInput", "Disable")
    _xml_text(config, "VideoInput", "Disable")
    _xml_text(config, "vGPU", "Disable")
    _xml_text(config, "ProtectedClient", "Enable")
    _xml_text(config, "MemoryInMB", "4096")
    logon = ET.SubElement(config, "LogonCommand")
    _xml_text(logon, "Command",
              'cmd.exe /c start "" "{}"'.format(target.replace("%", "%%")))
    wsb_path = root / "AI_TEXT_INSPECTOR_Ouverture_URL.wsb"
    ET.ElementTree(config).write(wsb_path, encoding="utf-8", xml_declaration=True)
    return wsb_path


def open_url_in_sandbox(url: str) -> tuple[bool, str]:
    """Ouvre une adresse http/https dans le navigateur de Windows Sandbox.

    L'application ne contacte elle-même aucun serveur : seul le navigateur de
    la Sandbox charge la page. Une adresse doit avoir été analysée avant.
    """
    status = check_sandbox_status()
    if not status.enabled or not status.supported_os:
        return False, status.message
    executable = Path(os.environ.get("WINDIR", r"C:\Windows")) / "System32" / "WindowsSandbox.exe"
    if not executable.is_file():
        return False, "WindowsSandbox.exe est introuvable. Redémarre Windows si la fonctionnalité vient d'être activée."
    try:
        wsb_path = prepare_sandbox_url(url)
        subprocess.Popen([str(executable), str(wsb_path)], close_fds=True)
        return True, (
            "La Sandbox démarre et ouvre l'adresse dans son navigateur. "
            "Le réseau n'est activé que dans la Sandbox. "
            "La Sandbox protège le PC, pas les comptes : ne saisis aucun mot de passe."
        )
    except Exception as exc:
        return False, f"Ouverture dans la Sandbox impossible : {exc}"
