#!/usr/bin/env python3
"""
hy2-uninstall.py : retire TOUT ce que hy2-setup.py a installé.

  python3 hy2-uninstall.py            demande confirmation
  python3 hy2-uninstall.py --yes      sans confirmation
  python3 hy2-uninstall.py --dry-run  montre ce qui serait supprimé, sans rien toucher

Supprime : le service Hysteria2, le binaire, la configuration et les certificats, la commande `hy2`,
l'utilisateur système créé par l'installateur, la règle ufw ajoutée et les paquets installés par lui.
"""
import json
import os
import shutil
import subprocess
import sys

CONF_DIR = "/etc/hysteria"
STATE = f"{CONF_DIR}/install.json"
FILES = ["/etc/systemd/system/hysteria.service", "/usr/local/bin/hysteria", "/usr/local/bin/hy2"]
DIRS = ["/etc/systemd/system/hysteria.service.d", CONF_DIR, "/usr/local/share/hy2"]
DRY = "--dry-run" in sys.argv
G, Y, R, B, N = "\033[32m", "\033[33m", "\033[31m", "\033[1m", "\033[0m"


def run(cmd):
    if DRY:
        print(f"  [simulation] {' '.join(cmd)}")
        return subprocess.CompletedProcess(cmd, 0, "", "")
    return subprocess.run(cmd, text=True, capture_output=True)


def main():
    if os.geteuid() != 0:
        sys.exit("Lance ce script en root (sudo python3 hy2-uninstall.py)")
    try:
        state = json.load(open(STATE))
    except Exception:
        state = None

    exists = [p for p in FILES + DIRS if os.path.exists(p)]
    if not exists and state is None:
        print(f"{G}Rien à désinstaller : aucune trace de l'installation Hysteria2.{N}")
        print(f"{G}{B}TERMINÉ{N}")
        return

    print(f"{B}Seront supprimés :{N}")
    for p in exists:
        print("  -", p)
    print("  - service systemd hysteria (arrêt + désactivation)")
    if state is None:
        print(f"{Y}  Fichier d'état introuvable : l'utilisateur 'hysteria', la règle ufw et les paquets\n"
              f"  éventuellement installés ne seront pas touchés.{N}")
    else:
        if state.get("created_user"):
            print("  - utilisateur système 'hysteria' (créé par l'installateur)")
        if state.get("firewall"):
            print(f"  - règle de pare-feu {state['firewall']['type']} : {state['firewall']['rule']}")
        if state.get("real_cert"):
            print(f"  - certificat Let's Encrypt de {state.get('cert_name')} et son script de renouvellement")
        if state.get("sysctl_file"):
            print(f"  - réglages réseau {state['sysctl_file']} (retour aux valeurs par défaut au prochain redémarrage)")
        if state.get("packages"):
            print("  - paquets installés par l'installateur :", ", ".join(state["packages"]))

    if not DRY and "--yes" not in sys.argv:
        try:
            if input("\nConfirmer la désinstallation ? (o/N) : ").strip().lower() not in ("o", "oui", "y", "yes"):
                print("Annulé, rien n'a été modifié.")
                return
        except EOFError:
            print("Annulé.")
            return

    print()
    run(["systemctl", "disable", "--now", "hysteria"])
    for f in FILES:
        if os.path.exists(f):
            print(f"  {'[simulation] ' if DRY else ''}suppression {f}")
            if not DRY:
                os.remove(f)
    for d in DIRS:
        if os.path.exists(d):
            print(f"  {'[simulation] ' if DRY else ''}suppression {d}/")
            if not DRY:
                shutil.rmtree(d, ignore_errors=True)
    run(["systemctl", "daemon-reload"])
    run(["systemctl", "reset-failed", "hysteria"])

    if state:
        fw = state.get("firewall")
        if fw:
            if fw["type"] == "ufw" and shutil.which("ufw"):
                run(["ufw", "delete", "allow", fw["rule"]])
            elif fw["type"] == "firewalld" and shutil.which("firewall-cmd"):
                run(["firewall-cmd", "--permanent", "--remove-port", fw["rule"]])
                run(["firewall-cmd", "--remove-port", fw["rule"]])
            elif fw["type"] == "iptables" and shutil.which("iptables"):
                run(["iptables", "-D", "INPUT", "-p", "udp", "--dport", fw["rule"], "-j", "ACCEPT"])
        if state.get("real_cert"):
            if shutil.which("certbot"):
                run(["certbot", "delete", "--cert-name", state.get("cert_name", ""), "--non-interactive"])
            hk = state.get("cert_hook")
            if hk and os.path.exists(hk):
                print(f"  {'[simulation] ' if DRY else ''}suppression {hk}")
                if not DRY:
                    os.remove(hk)
        sc = state.get("sysctl_file")
        if sc and os.path.exists(sc):
            print(f"  {'[simulation] ' if DRY else ''}suppression {sc}")
            if not DRY:
                os.remove(sc)
            run(["sysctl", "--system"])
        if state.get("created_user"):
            run(["userdel", "hysteria"])
        pk = state.get("packages") or []
        if pk:
            if shutil.which("apt-get"):
                run(["apt-get", "remove", "-y", "-qq", *pk])
            elif shutil.which("dnf"):
                run(["dnf", "remove", "-y", *pk])
            elif shutil.which("yum"):
                run(["yum", "remove", "-y", *pk])
            elif shutil.which("apk"):
                run(["apk", "del", *pk])

    print()
    if DRY:
        print(f"{Y}Simulation terminée : rien n'a été modifié.{N}")
    else:
        print(f"{G}Hysteria2 est entièrement désinstallé.{N}")
    print(f"{G}{B}==============================\n          TERMINÉ\n=============================={N}")


if __name__ == "__main__":
    main()
