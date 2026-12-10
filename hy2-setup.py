#!/usr/bin/env python3
"""
hy2-setup.py : installe un VPN Hysteria2 (UDP) sur un LXC/VPS en une seule commande.

Ce que fait le script, tout seul :
  1. détecte l'IP publique et cherche un port UDP réellement redirigé vers ce conteneur
  2. demande le domaine à utiliser (SNI du certificat + adresse de la page QR)
  3. installe Hysteria2 (binaire officiel, empreinte SHA-256 vérifiée), certificat, service systemd
  4. teste le tunnel, affiche le lien + le QR code dans le terminal
  5. (option) sert une page web temporaire avec le QR et un bouton "Copier"
  6. affiche TERMINÉ

Pour tout retirer : python3 hy2-uninstall.py
Usage : sudo python3 hy2-setup.py
"""
import hashlib
import html
import http.server
import json
import os
import platform
import re
import resource
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

CONF_DIR = "/etc/hysteria"
STATE = f"{CONF_DIR}/install.json"
BIN = "/usr/local/bin/hysteria"
UNIT = "/etc/systemd/system/hysteria.service"
RELEASE = "https://github.com/apernet/hysteria/releases/latest/download"

G, Y, R, B, N = "\033[32m", "\033[33m", "\033[31m", "\033[1m", "\033[0m"


def say(msg, c=""):
    print(f"{c}{msg}{N}", flush=True)


def step(n, msg):
    say(f"\n[{n}] {msg}", B)


def run(cmd, **kw):
    return subprocess.run(cmd, text=True, capture_output=True, **kw)


def ask(question, default=""):
    suffix = f" [{default}]" if default else ""
    try:
        v = input(f"{question}{suffix} : ").strip()
    except EOFError:
        v = ""
    return v or default


REPORT = []


def check(name, ok, detail=""):
    """ok: True = ✔, None = ! (à surveiller), False = ✘."""
    sym = {True: f"{G}✔{N}", False: f"{R}✘{N}", None: f"{Y}!{N}"}[ok]
    print(f"  {sym} {name}" + (f" : {detail}" if detail else ""), flush=True)
    REPORT.append((ok, name, detail))


def print_report():
    bad = sum(1 for o, _, _ in REPORT if o is False)
    warn = sum(1 for o, _, _ in REPORT if o is None)
    say("\nBilan des vérifications :", B)
    for ok, name, detail in REPORT:
        sym = {True: f"{G}✔{N}", False: f"{R}✘{N}", None: f"{Y}!{N}"}[ok]
        print(f"  {sym} {name}" + (f" : {detail}" if detail else ""))
    say(f"  => {len(REPORT) - bad - warn} OK, {warn} à surveiller, {bad} échec(s)", G if not bad else R)


def die(msg):
    say(f"\nERREUR : {msg}", R)
    sys.exit(1)


# ---------------------------------------------------------------- vérifications
def preflight():
    if os.geteuid() != 0:
        die("lance ce script en root (sudo python3 hy2-setup.py)")
    if not os.path.isdir("/run/systemd/system"):
        die("systemd est requis (service Hysteria2)")
    found = [p for p in (STATE, UNIT, BIN, f"{CONF_DIR}/config.yaml") if os.path.exists(p)]
    if found:
        die("une installation Hysteria existe déjà : " + ", ".join(found) +
            "\n       Retire-la d'abord avec : python3 hy2-uninstall.py")
    m = platform.machine().lower()
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64",
            "armv7l": "arm", "armv6l": "arm"}.get(m)
    if not arch:
        die(f"architecture non gérée : {m}")
    check("Droits root et systemd", True)
    check("Architecture", True, f"{m} (binaire {arch})")
    free = shutil.disk_usage("/").free // 1048576
    if free < 100:
        die(f"espace disque insuffisant ({free} Mo libres)")
    check("Espace disque", True, f"{free} Mo libres")
    return arch


def http_get(url, timeout=90):
    req = urllib.request.Request(url, headers={"User-Agent": "hy2-setup"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def detect_public_ip():
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com"):
        try:
            ip = http_get(url, 8).decode().strip()
            if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", ip):
                return ip
        except Exception:
            continue
    return ""


# ---------------------------------------------------------------- scan UDP
def scan_udp(ip, ports, batch=400, wait=0.6, progress=None):
    """Ouvre un écouteur UDP local par port, envoie un paquet vers ip:port,
    et garde les ports dont le paquet est bien revenu ici (= redirigés vers ce conteneur)."""
    try:
        resource.setrlimit(resource.RLIMIT_NOFILE, (8192, 8192))
    except Exception:
        pass
    found, ports = [], list(ports)
    tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    tag = b"hy2probe" + secrets.token_bytes(6)
    for i in range(0, len(ports), batch):
        socks = {}
        for p in ports[i:i + batch]:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.bind(("0.0.0.0", p))
                s.setblocking(False)
                socks[p] = s
            except OSError:
                s.close()
        for p in socks:
            try:
                tx.sendto(tag, (ip, p))
            except OSError:
                pass
        time.sleep(wait)
        for p, s in socks.items():
            try:
                data, _ = s.recvfrom(64)
                if data == tag:
                    found.append(p)
            except (BlockingIOError, OSError):
                pass
            s.close()
        if progress:
            progress(min(i + batch, len(ports)), len(ports))
    tx.close()
    return found


PORT_INFO = {"ok": None, "msg": ""}
CONTAINERS = ("lxc", "lxc-libvirt", "docker", "podman", "openvz", "systemd-nspawn", "wsl")


def virt_type():
    """'lxc', 'kvm', 'none' (machine physique)... via systemd-detect-virt."""
    r = run(["systemd-detect-virt"])
    return r.stdout.strip() or "none"


def local_ipv4s():
    out = run(["ip", "-4", "-o", "addr", "show"]).stdout
    return set(re.findall(r"inet (\d+\.\d+\.\d+\.\d+)/", out))


def udp_port_free(p):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind(("0.0.0.0", p))
        return True
    except OSError:
        return False
    finally:
        s.close()


def auto_udp_port():
    """Port UDP libre : 443 en priorité (ressemble à du QUIC/HTTP3, rarement filtré), sinon aléatoire."""
    if udp_port_free(443):
        return 443
    for _ in range(500):
        p = 20000 + secrets.randbelow(40000)
        if udp_port_free(p):
            return p
    die("impossible de trouver un port UDP libre")


def open_firewall(port):
    """Ouvre le port UDP dans le pare-feu LOCAL s'il y en a un d'actif. Retourne ce qui a été fait (pour l'annuler)."""
    if shutil.which("ufw") and run(["ufw", "status"]).stdout.lower().startswith("status: active"):
        if run(["ufw", "allow", f"{port}/udp"]).returncode == 0:
            return {"type": "ufw", "rule": f"{port}/udp"}
    if shutil.which("firewall-cmd") and run(["firewall-cmd", "--state"]).stdout.strip() == "running":
        run(["firewall-cmd", "--permanent", "--add-port", f"{port}/udp"])
        run(["firewall-cmd", "--add-port", f"{port}/udp"])
        return {"type": "firewalld", "rule": f"{port}/udp"}
    if shutil.which("iptables") and "-P INPUT DROP" in run(["iptables", "-S", "INPUT"]).stdout:
        if run(["iptables", "-I", "INPUT", "-p", "udp", "--dport", str(port), "-j", "ACCEPT"]).returncode == 0:
            say("  Règle iptables ajoutée (non persistante après redémarrage : à enregistrer avec ton outil habituel).", Y)
            return {"type": "iptables", "rule": str(port)}
    return None


def tune_network(state):
    """Hors conteneur uniquement : tampons UDP plus grands (QUIC) et BBR si disponible."""
    lines = ["net.core.rmem_max=16777216", "net.core.wmem_max=16777216"]
    try:
        if "bbr" in open("/proc/sys/net/ipv4/tcp_available_congestion_control").read():
            lines += ["net.core.default_qdisc=fq", "net.ipv4.tcp_congestion_control=bbr"]
    except OSError:
        pass
    path = "/etc/sysctl.d/99-hy2.conf"
    with open(path, "w") as f:
        f.write("# ajouté par hy2-setup.py\n" + "\n".join(lines) + "\n")
    run(["sysctl", "-p", path])
    state["sysctl_file"] = path
    say("  Réglages réseau appliqués (tampons UDP" + (", BBR" if len(lines) > 2 else "") + ").", G)


def choose_udp_port(ip, direct=False):
    if direct:
        say("  Serveur avec IP publique directe (KVM/VPS/dédié) : aucune redirection à tester,\n"
            "  le port UDP est créé et ouvert automatiquement.", G)
        v = ask("Port UDP à utiliser (Entrée = création automatique)")
        if v.isdigit() and 1 <= int(v) <= 65535:
            if not udp_port_free(int(v)):
                die(f"le port UDP {v} est déjà utilisé sur ce serveur")
            PORT_INFO.update(ok=True, msg="choisi par toi, libre sur ce serveur, ouvert automatiquement")
            return int(v)
        port = auto_udp_port()
        say(f"  Port UDP choisi automatiquement : {port}", G)
        PORT_INFO.update(ok=True, msg="créé automatiquement (libre sur ce serveur)")
        return port
    v = ask("Port UDP à utiliser (Entrée = détection automatique, ou tape un numéro)")
    if v.isdigit() and 1 <= int(v) <= 65535:
        port = int(v)
        ok = scan_udp(ip, [port])
        if ok:
            say(f"  Port UDP {port} : paquet bien reçu par ce conteneur.", G)
            PORT_INFO.update(ok=True, msg="redirection confirmée (paquet reçu par ce serveur)")
        else:
            PORT_INFO.update(ok=None, msg="redirection non confirmée (à vérifier depuis le téléphone)")
            say(f"  Aucun paquet reçu sur UDP {port} (le port est peut-être déjà utilisé ici, ou non redirigé,\n"
                f"  ou ton hébergeur ne permet pas le test depuis l'intérieur).", Y)
            if ask("  Continuer quand même ? (o/N)", "n").lower() not in ("o", "oui", "y"):
                die("arrêt demandé")
        return port

    say("  Détection automatique : test des ports UDP (environ 1 minute)...")
    priority = [443, 8443, 2053, 2083, 2087, 2096, 4443, 5353, 51820, 1194, 500, 4500]
    rest = [p for p in range(1, 65536) if p not in priority]

    def prog(done, total):
        print(f"\r  progression : {done}/{total}", end="", flush=True)

    found = scan_udp(ip, priority)
    if not found:
        found = scan_udp(ip, rest, progress=prog)
        print()
    if not found:
        say("  Aucun port UDP redirigé trouvé.", Y)
        say("  Demande à ton hébergeur de rediriger un port UDP vers ce conteneur, ou tape le numéro à la main.", Y)
        v = ask("  Port UDP à utiliser quand même (vide = arrêter)")
        if not v.isdigit():
            die("aucun port UDP disponible")
        PORT_INFO.update(ok=None, msg="redirection non confirmée (à vérifier depuis le téléphone)")
        return int(v)
    say(f"  Ports UDP redirigés vers ce conteneur : {', '.join(map(str, found[:20]))}", G)
    PORT_INFO.update(ok=True, msg="redirection confirmée (paquet reçu par ce serveur)")
    if len(found) == 1:
        return found[0]
    v = ask("  Lequel utiliser ?", str(found[0]))
    return int(v) if v.isdigit() else found[0]


# ---------------------------------------------------------------- domaine et SSL
def dns_a(domain):
    try:
        return sorted(set(socket.gethostbyname_ex(domain)[2]))
    except OSError:
        return []


def https_cert_info(domain, timeout=6):
    """(True|False|None, détail) : un certificat VALIDE est-il déjà servi pour ce domaine sur le port 443 ?
    None = port 443 injoignable."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=domain) as t:
                c = t.getpeercert()
        issuer = dict(x[0] for x in c.get("issuer", ()))
        return True, f"{issuer.get('organizationName', '?')}, valable jusqu'au {c.get('notAfter')}"
    except ssl.SSLCertVerificationError as e:
        return False, f"certificat invalide ({e.verify_message})"
    except (OSError, ssl.SSLError) as e:
        return None, f"port 443 injoignable ({str(e)[:50]})"


def tcp_reaches_us(host, port, timeout=3):
    """Une connexion TCP vers host:port arrive-t-elle ICI ? (écouteur temporaire + connexion de test).
    None = port déjà utilisé sur ce serveur."""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind(("0.0.0.0", port))
    except OSError:
        srv.close()
        return None
    srv.listen(5)
    srv.settimeout(timeout)
    tag, got = secrets.token_bytes(8), []

    def acc():
        try:
            c, _ = srv.accept()
            c.settimeout(2)
            got.append(c.recv(16))
            c.close()
        except OSError:
            pass

    t = threading.Thread(target=acc)
    t.start()
    try:
        c = socket.create_connection((host, port), timeout)
        c.sendall(tag)
        c.close()
    except OSError:
        pass
    t.join()
    srv.close()
    return bool(got) and got[0] == tag


def analyze_domain(domain, ip):
    r = {"addrs": dns_a(domain)}
    r["resolves"] = bool(r["addrs"])
    r["matches"] = ip in r["addrs"]
    r["tls_ok"], r["tls_info"] = https_cert_info(domain)
    r["reach80"] = tcp_reaches_us(domain, 80) if r["resolves"] else False
    r["reach443"] = tcp_reaches_us(domain, 443) if r["resolves"] else False
    return r


def decide_ssl(r, ip, direct):
    """Retourne (mode, explication, ok) ; mode : 'issue' (on émet un certificat), 'proxy' (SSL déjà géré par
    l'hébergeur), 'none' (rien de valide)."""
    if not r["resolves"]:
        return "none", f"aucun enregistrement A : crée-en un qui pointe vers {ip}", False
    where = ", ".join(r["addrs"])
    if r["reach80"] is True and r["matches"]:
        if r["tls_ok"] is True:
            return "issue", f"{where} arrive sur ce serveur (port 80) ; un certificat valide existe déjà ailleurs, on en émet un pour ce serveur", True
        return "issue", f"{where} = IP du serveur, le port 80 arrive ici : un certificat Let's Encrypt peut être émis", True
    if r["tls_ok"] is True and not r["reach80"]:
        why = "le trafic passe par le proxy de ton hébergeur (cas LXC / NAT)" if not direct else "un autre service le gère"
        return "proxy", f"HTTPS déjà valide pour ce domaine ({r['tls_info']}) : {why}, rien à émettre", True
    if r["reach80"] is None:
        return "none", "le port 80 est déjà utilisé sur ce serveur (autre serveur web) : arrête-le ou passe par un proxy", None
    if not r["matches"]:
        return "none", f"le domaine pointe vers {where}, pas vers {ip}", None
    return "none", (f"{where} = IP publique mais le port 80 n'arrive pas ici et aucun HTTPS valide n'est en place : "
                    "demande à l'hébergeur de rediriger 80/443 vers ce serveur ou d'activer son proxy HTTPS"), None


def domain_flow(domain, ip, direct, state):
    """Vérifie le domaine (enregistrement A, SSL) et laisse le temps de corriger le DNS. Retourne (mode, email)."""
    if not direct:
        say("  Serveur derrière un NAT / LXC : le domaine doit pointer vers l'IP PUBLIQUE de l'hébergeur\n"
            f"  ({ip}) ; c'est en général son proxy qui fait le HTTPS, sauf si 80/443 te sont redirigés.", Y)
    for attempt in range(1, 11):
        r = analyze_domain(domain, ip)
        mode, why, ok = decide_ssl(r, ip, direct)
        check("Domaine (enregistrement A)", True if r["matches"] else (None if r["resolves"] else False),
              f"{domain} -> {', '.join(r['addrs']) or 'aucun'}" + ("" if r["matches"] else f" (attendu : {ip})"))
        check("SSL du domaine", ok, why)
        if mode != "none" or attempt == 10:
            break
        say(f"\n  À faire chez ton fournisseur DNS : enregistrement  A  {domain}  ->  {ip}  (TTL court)", B)
        if ask("  Entrée = revérifier maintenant, ou tape 'ignorer' pour continuer sans SSL", "").lower() in ("ignorer", "i"):
            break
    email = ""
    if mode == "issue":
        email = ask("E-mail pour Let's Encrypt (facultatif, pour les alertes d'expiration)")
    return mode, email


def obtain_certificate(domain, state, email):
    """Let's Encrypt (certbot, mode standalone, port 80). Essai à blanc d'abord, puis vérification du résultat."""
    if not tcp_port_free(80):
        return False, "le port 80 est utilisé par un autre service"
    if not shutil.which("certbot"):
        say("  installation de certbot...")
        if pkg_install({"apt": "certbot", "dnf": "certbot", "apk": "certbot"}) and shutil.which("certbot"):
            state["packages"].append("certbot")
        else:
            return False, "certbot n'a pas pu être installé"
    base = ["certbot", "certonly", "--standalone", "--preferred-challenges", "http", "-d", domain,
            "--cert-name", domain, "--non-interactive", "--agree-tos"]
    base += ["-m", email] if email else ["--register-unsafely-without-email"]
    say("  essai à blanc (sans rien émettre)...")
    r = run(base + ["--dry-run"])
    if r.returncode != 0:
        return False, ("essai à blanc refusé par Let's Encrypt : " + (r.stdout + r.stderr).strip()[-250:].replace("\n", " ")
                       + " (pare-feu / port 80 / DNS non propagé ?)")
    say("  émission du certificat...")
    r = run(base)
    live = f"/etc/letsencrypt/live/{domain}"
    if r.returncode != 0 or not os.path.exists(f"{live}/fullchain.pem"):
        return False, "émission échouée : " + (r.stdout + r.stderr).strip()[-250:].replace("\n", " ")
    chk = run(["openssl", "x509", "-in", f"{live}/fullchain.pem", "-noout", "-subject", "-ext", "subjectAltName"]).stdout
    if domain not in chk or run(["openssl", "x509", "-in", f"{live}/fullchain.pem", "-noout", "-checkend", "86400"]).returncode != 0:
        return False, "le certificat obtenu ne correspond pas au domaine ou est expiré"
    for src, dst in ((f"{live}/fullchain.pem", f"{CONF_DIR}/cert.pem"), (f"{live}/privkey.pem", f"{CONF_DIR}/key.pem")):
        shutil.copy(src, dst)
    hook = "/etc/letsencrypt/renewal-hooks/deploy/hy2.sh"
    os.makedirs(os.path.dirname(hook), exist_ok=True)
    with open(hook, "w") as f:
        f.write(f"""#!/bin/sh
# ajouté par hy2-setup.py : recopie le certificat renouvelé pour Hysteria2
[ "$RENEWED_LINEAGE" = "{live}" ] || exit 0
cp "$RENEWED_LINEAGE/fullchain.pem" {CONF_DIR}/cert.pem
cp "$RENEWED_LINEAGE/privkey.pem" {CONF_DIR}/key.pem
chown hysteria:hysteria {CONF_DIR}/cert.pem {CONF_DIR}/key.pem
chmod 600 {CONF_DIR}/key.pem
systemctl restart hysteria
""")
    os.chmod(hook, 0o755)
    state.update(real_cert=True, cert_name=domain, cert_hook=hook)
    end = run(["openssl", "x509", "-in", f"{live}/fullchain.pem", "-noout", "-enddate"]).stdout.strip().replace("notAfter=", "")
    return True, f"Let's Encrypt, valable jusqu'au {end} (renouvellement automatique)"


# ---------------------------------------------------------------- installation
def pkg_install(name_by_mgr):
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    if shutil.which("apt-get"):
        run(["apt-get", "update", "-qq"], env=env)
        return run(["apt-get", "install", "-y", "-qq", name_by_mgr["apt"]], env=env).returncode == 0
    if shutil.which("dnf"):
        return run(["dnf", "install", "-y", name_by_mgr["dnf"]]).returncode == 0
    if shutil.which("yum"):
        return run(["yum", "install", "-y", name_by_mgr["dnf"]]).returncode == 0
    if shutil.which("apk"):
        return run(["apk", "add", name_by_mgr["apk"]]).returncode == 0
    return False


def ensure_tools(state):
    needs = {
        "qrencode": {"apt": "qrencode", "dnf": "qrencode", "apk": "libqrencode-tools"},
        "openssl": {"apt": "openssl", "dnf": "openssl", "apk": "openssl"},
    }
    for tool, names in needs.items():
        if shutil.which(tool):
            continue
        say(f"  installation de {tool}...")
        if pkg_install(names) and shutil.which(tool):
            state["packages"].append(names["apt"] if shutil.which("apt-get") else names["dnf"])
        elif tool == "openssl":
            die("openssl est introuvable et n'a pas pu être installé")
        else:
            say("  qrencode indisponible : le QR ne sera pas affiché (le lien le sera).", Y)


def download_binary(arch):
    asset = f"hysteria-linux-{arch}"
    say(f"  téléchargement de {asset}...")
    data = http_get(f"{RELEASE}/{asset}", 300)
    hashes = http_get(f"{RELEASE}/hashes.txt", 30).decode()
    expected = ""
    for line in hashes.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].endswith(asset):
            expected = parts[0]
    got = hashlib.sha256(data).hexdigest()
    if not expected or got != expected:
        die(f"empreinte SHA-256 incorrecte (attendue {expected or '?'}, obtenue {got}). Installation annulée.")
    say(f"  empreinte SHA-256 vérifiée : {got[:16]}...", G)
    with open(BIN, "wb") as f:
        f.write(data)
    os.chmod(BIN, 0o755)


def make_certificate(domain):
    key, crt = f"{CONF_DIR}/key.pem", f"{CONF_DIR}/cert.pem"
    r = run(["openssl", "req", "-x509", "-nodes", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
             "-days", "3650", "-subj", f"/CN={domain}", "-addext", f"subjectAltName=DNS:{domain}",
             "-keyout", key, "-out", crt])
    if r.returncode != 0:
        die("création du certificat impossible : " + r.stderr.strip()[-200:])
    fp = run(["openssl", "x509", "-in", crt, "-noout", "-fingerprint", "-sha256"]).stdout.strip().split("=")[-1]
    return fp.replace(":", "").lower()


def write_config(port, password, obfs, api_port, api_secret):
    with open(f"{CONF_DIR}/config.yaml", "w") as f:
        f.write(f"""listen: :{port}
tls:
  cert: {CONF_DIR}/cert.pem
  key: {CONF_DIR}/key.pem
auth:
  type: password
  password: {password}
obfs:
  type: salamander
  salamander:
    password: {obfs}
trafficStats:
  listen: 127.0.0.1:{api_port}
  secret: {api_secret}
quic:
  maxIdleTimeout: 60s
disableUDP: false
""")
    with open(UNIT, "w") as f:
        f.write(f"""[Unit]
Description=Hysteria2 VPN (UDP {port})
After=network.target

[Service]
User=hysteria
ExecStart={BIN} server -c {CONF_DIR}/config.yaml
Restart=on-failure
RestartSec=3
AmbientCapabilities=CAP_NET_BIND_SERVICE
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
""")


def self_test(port, password, obfs, domain, fp, public_ip, real=False):
    if not shutil.which("curl"):
        return None
    tmp = tempfile.mkdtemp(prefix="hy2test.")
    cfg = os.path.join(tmp, "c.yaml")
    tlscfg = f"{{sni: {domain}}}" if real else f'{{sni: {domain}, insecure: true, pinSHA256: "{fp}"}}'
    with open(cfg, "w") as f:
        f.write(f"""server: 127.0.0.1:{port}
auth: {password}
obfs: {{type: salamander, salamander: {{password: {obfs}}}}}
tls: {tlscfg}
socks5: {{listen: "127.0.0.1:10890"}}
""")
    p = subprocess.Popen([BIN, "client", "-c", cfg], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(3)
        r = run(["curl", "-s", "-m", "15", "--socks5-hostname", "127.0.0.1:10890", "https://api.ipify.org"])
        out = r.stdout.strip()
        return bool(out) and (not public_ip or out == public_ip), out
    finally:
        p.terminate()
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------- QR / page web
def qr_svg(link):
    r = run(["qrencode", "-t", "SVG", "-m", "2", "-s", "6", "-o", "-", link])
    return r.stdout if r.returncode == 0 else ""


LINK_MINUTES = 5
MAX_TRIES = 3
_CSS = ("body{font-family:system-ui,sans-serif;max-width:480px;margin:1rem auto;padding:0 1rem}"
        ".qr{background:#fff;padding:8px;border:1px solid #ddd;border-radius:8px}.qr svg{width:100%;height:auto}"
        "textarea{width:100%;height:9rem;font:12px monospace;box-sizing:border-box}"
        "input{width:100%;padding:.9rem;font-size:1.6rem;text-align:center;letter-spacing:.4rem;box-sizing:border-box}"
        "button{width:100%;padding:.9rem;font-size:1.1rem;border:0;border-radius:8px;background:#2563eb;color:#fff;margin:.5rem 0}"
        "small{color:#666}.err{color:#b91c1c}")
_HEAD = ('<!doctype html><html lang="fr"><head><meta charset="utf-8">'
         '<meta name="viewport" content="width=device-width,initial-scale=1">'
         '<meta name="robots" content="noindex,nofollow"><title>VPN UDP</title><style>' + _CSS + '</style></head><body>')
_TIMER = ('<p><small>Valable encore <b id=t></b>, puis cette page est supprimée. Ne la partage pas.</small></p>'
          '<script>var s=__SECS__;function tick(){var m=Math.floor(s/60),x=s%60;'
          'document.getElementById("t").textContent=s>0?m+":"+(x<10?"0":"")+x:"(expiré)";if(s>0)s--}'
          'tick();setInterval(tick,1000);</script>')


def page_form(secs, msg=""):
    err = f'<p class="err">{html.escape(msg)}</p>' if msg else ""
    return (_HEAD + "<h2>VPN UDP</h2><p>Entre le code affiché dans le terminal du serveur.</p>" + err +
            '<form method="post"><input name="code" inputmode="numeric" autocomplete="off" maxlength="8" autofocus>'
            '<button type="submit">Valider</button></form>' + _TIMER.replace("__SECS__", str(int(secs))) + "</body></html>")


def page_link(link, svg, secs):
    qr = f'<div class="qr">{svg}</div>' if svg else ""
    return (_HEAD + '<h2>VPN UDP (Hysteria2)</h2><button onclick="c()">Copier le lien</button><span id=ok></span>'
            f'<textarea id=l readonly>{html.escape(link)}</textarea><h3>QR code</h3>{qr}'
            + _TIMER.replace("__SECS__", str(int(secs))) +
            '<script>function c(){var t=document.getElementById("l");t.select();t.setSelectionRange(0,99999);'
            '(navigator.clipboard?navigator.clipboard.writeText(t.value):Promise.reject()).catch(function(){document.execCommand("copy")});'
            'document.getElementById("ok").textContent=" Copié !"}</script></body></html>')


def make_server(port, path, link, svg, expires, code, notify, tls=None):
    """Page protégée : il faut le code (affiché seulement dans le terminal). 3 erreurs => verrouillée.
    path = "" : la page est à la racine du domaine (adresse la plus courte possible)."""
    st = {"tries": 0, "locked": False}
    marker = secrets.token_hex(8)  # permet de vérifier que le domaine arrive bien sur CETTE page

    class H(http.server.BaseHTTPRequestHandler):
        def _send(self, status, body, ctype="text/html; charset=utf-8"):
            body = body.encode() if isinstance(body, str) else body
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Robots-Tag", "noindex")
            self.send_header("X-Hy2-Page", marker)
            self.end_headers()
            self.wfile.write(body)

        def _left(self):
            return expires - time.time()

        def _try(self, given):
            if st["locked"]:
                return False
            if secrets.compare_digest(given.encode(), code.encode()):
                return True
            st["tries"] += 1
            if st["tries"] >= MAX_TRIES:
                st["locked"] = True
                notify(f"{MAX_TRIES} codes faux : la page est verrouillée.")
            else:
                notify(f"code faux ({st['tries']}/{MAX_TRIES}).")
            return False

        def _gate(self):
            if self._left() <= 0:
                self._send(410, "Lien expiré.", "text/plain; charset=utf-8")
                return False
            if st["locked"]:
                self._send(403, "Verrouillé.", "text/plain; charset=utf-8")
                return False
            return True

        def do_GET(self):
            route, _, qs = self.path.partition("?")
            route = route.rstrip("/")
            if route not in (path, path + "/s"):
                self._send(404, "not found", "text/plain")
                return
            if not self._gate():
                return
            if route == path:
                self._send(200, page_form(self._left()))
            else:
                given = urllib.parse.parse_qs(qs).get("code", [""])[0]
                if self._try(given):
                    self._send(200, link + "\n", "text/plain; charset=utf-8")
                else:
                    self._send(403, "Code incorrect.", "text/plain; charset=utf-8")

        def do_POST(self):
            if self.path.split("?")[0].rstrip("/") != path:
                self._send(404, "not found", "text/plain")
                return
            n = min(int(self.headers.get("Content-Length") or 0), 200)
            given = urllib.parse.parse_qs(self.rfile.read(n).decode(errors="ignore")).get("code", [""])[0].strip()
            if not self._gate():
                return
            if self._try(given):
                self._send(200, page_link(link, svg, self._left()))
            else:
                self._send(403 if st["locked"] else 200,
                           page_form(self._left(), "Verrouillé." if st["locked"] else "Code incorrect."))

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("0.0.0.0", port), H)
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*tls)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.state = st
    srv.marker = marker
    return srv


def check_page(domain, web_port, marker, timeout=10):
    """https://domaine affiche-t-il notre page ? (True|False|None, explication). None = pas vérifiable d'ici."""
    req = urllib.request.Request(f"https://{domain}/", headers={"User-Agent": "hy2-setup"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            status, headers = r.status, r.headers
    except urllib.error.HTTPError as e:
        status, headers = e.code, e.headers
    except Exception as e:
        return None, f"impossible de vérifier depuis ce serveur ({str(e)[:60]}) : ouvre l'adresse pour tester"
    if headers.get("X-Hy2-Page") == marker:
        return True, f"https://{domain} affiche bien la page"
    return False, (f"https://{domain} répond {status} sans afficher cette page : ton domaine ne redirige "
                   f"probablement pas vers le port {web_port}")


def publish_page(domain, web_port, link, minutes=LINK_MINUTES, tls=None):
    """Publie le lien à la racine du domaine : valable `minutes` min, protégé par un code
    affiché UNIQUEMENT dans ce terminal."""
    path = ""
    code = f"{secrets.randbelow(10 ** 6):06d}"
    expires = time.time() + minutes * 60
    srv = make_server(web_port, path, link, qr_svg(link), expires, code,
                      lambda m: print(f"\n  {Y}[page web] {m}{N}", flush=True), tls)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    say(f"\nPage web du QR, valable {minutes} minutes :", B)
    say(f"   https://{domain}", G + B)
    say("\n   CODE D'ACCÈS (affiché seulement ici, à taper sur la page) :", B)
    say(f"   {code}", G + B)
    say("\n   Lien d'abonnement direct (pour les apps qui importent une URL) :")
    say(f"   https://{domain}/s?code={code}")
    say("   Ctrl+C pour tout arrêter plus tôt.\n")
    try:
        ok, why = check_page(domain, web_port, srv.marker)
        say(f"  [page web] {why}", G if ok else Y if ok is None else R)
        if ok is False:
            say("  Corrige le port chez ton hébergeur, ou fais Ctrl+C puis « hy2 page » avec le bon port.\n", Y)
        while time.time() < expires and not srv.state["locked"]:
            left = int(expires - time.time())
            print(f"\r  Lien encore valable {left // 60}:{left % 60:02d} ", end="", flush=True)
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    srv.shutdown()
    srv.server_close()
    print()
    say("Lien expiré ou arrêté : la page web est supprimée." if not srv.state["locked"]
        else "Page verrouillée (trop de codes faux) et supprimée.", Y)


def tcp_port_free(port):
    s = socket.socket()
    try:
        s.bind(("0.0.0.0", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


# ---------------------------------------------------------------- commande "hy2" (installée par ce script)
HELPER = r'''#!/usr/bin/env python3
# hy2 : commande de gestion du VPN Hysteria2 (installée par hy2-setup.py)
import collections
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request

CONF = "/etc/hysteria"
STATE = os.environ.get("HY2_STATE", CONF + "/install.json")
SHARE = "/usr/local/share/hy2"


def load():
    try:
        return json.load(open(STATE))
    except Exception:
        sys.exit("Hysteria2 n'est pas installé (ou lance en root : sudo hy2 ...)")


def api(path, st):
    req = urllib.request.Request(f"http://127.0.0.1:{st['api_port']}{path}",
                                 headers={"Authorization": st["api_secret"]})
    with urllib.request.urlopen(req, timeout=3) as r:
        return json.loads(r.read().decode() or "{}")


def human(n):
    n = float(n)
    for u in ("o", "Ko", "Mo", "Go", "To"):
        if n < 1024 or u == "To":
            return f"{n:.0f} {u}" if u == "o" else f"{n:.1f} {u}"
        n /= 1024


def rate(bps):
    return f"{human(bps)}/s ({bps * 8 / 1e6:.1f} Mb/s)"


def cmd_info():
    p = CONF + "/README.txt"
    print(open(p).read() if os.path.exists(p) else "Aucune instruction enregistrée.")
    cmd_link()


def cmd_link():
    try:
        link = open(CONF + "/link.txt").read().strip()
    except Exception:
        sys.exit("lien introuvable")
    print("\nLien à importer dans l'app (NekoBox / Hiddify / v2rayNG) :\n")
    print(link, "\n")
    if shutil.which("qrencode"):
        subprocess.run(["qrencode", "-t", "ANSIUTF8", "-m", "1", link])


def cmd_status():
    st = load()
    subprocess.run(["systemctl", "status", "hysteria", "--no-pager", "-n", "5"])
    try:
        tr, on = api("/traffic", st), api("/online", st)
        print(f"\nClients connectés : {sum(on.values())}")
        for k, v in tr.items():
            print(f"Total depuis le démarrage : ↓ {human(v['rx'])}   ↑ {human(v['tx'])}")
    except Exception as e:
        print("API de statistiques injoignable :", e)


def cmd_logs():
    os.execvp("journalctl", ["journalctl", "-u", "hysteria", "-f", "-n", "30", "--no-pager"])


def cmd_watch():
    st = load()
    seen = {}            # (connexion, flux) -> (hôte, tx, rx)
    prev = None
    started = time.time()
    sys.stdout.write("\033[?25l")
    try:
        while True:
            now = time.time()
            err, tr, on, ds = None, {}, {}, []
            try:
                tr, on = api("/traffic", st), api("/online", st)
                ds = api("/dump/streams", st).get("streams") or []
            except Exception as e:
                err = e
            w = shutil.get_terminal_size((100, 30)).columns
            h = shutil.get_terminal_size((100, 30)).lines
            active = subprocess.run(["systemctl", "is-active", "hysteria"], capture_output=True,
                                    text=True).stdout.strip()
            L = [f"\033[1mHysteria2 - surveillance en direct\033[0m  service: {active}  "
                 f"{time.strftime('%H:%M:%S')}  (Ctrl+C pour quitter)"]
            if err:
                L.append(f"API de statistiques injoignable : {err}")
            else:
                down = sum(v.get("rx", 0) for v in tr.values())
                up = sum(v.get("tx", 0) for v in tr.values())
                sd = su = 0.0
                if prev:
                    dt = max(now - prev[0], 0.001)
                    sd, su = max(down - prev[1], 0) / dt, max(up - prev[2], 0) / dt
                prev = (now, down, up)
                L.append(f"Clients connectés : {sum(on.values())}    "
                         f"Total : ↓ {human(down)}  ↑ {human(up)}    "
                         f"Depuis l'ouverture de cet écran : {int(now - started)} s")
                L.append(f"\033[32mDébit actuel : ↓ {rate(sd)}    ↑ {rate(su)}\033[0m")
                for s in ds:
                    seen[(s.get("connection"), s.get("stream"))] = (s.get("req_addr", "?"), s.get("tx", 0), s.get("rx", 0))
                while len(seen) > 20000:
                    seen.pop(next(iter(seen)))
                L.append("")
                L.append("\033[1mConnexions ouvertes en ce moment (domaine : ↓ reçu / ↑ envoyé)\033[0m")
                rows = sorted(ds, key=lambda s: s.get("rx", 0) + s.get("tx", 0), reverse=True)
                room = max(5, (h - 12) // 2)
                for s in rows[:room]:
                    L.append(f"  {s.get('req_addr', '?'):<48} ↓ {human(s.get('rx', 0)):>9}  ↑ {human(s.get('tx', 0)):>9}")
                if not rows:
                    L.append("  (aucune)")
                agg = collections.defaultdict(lambda: [0, 0, 0])
                for host, tx, rx in seen.values():
                    name = host.rsplit(":", 1)[0] if ":" in host else host
                    a = agg[name]
                    a[0] += 1
                    a[1] += rx
                    a[2] += tx
                L.append("")
                L.append(f"\033[1mSites contactés depuis l'ouverture de cet écran ({len(agg)} domaines)\033[0m")
                L.append(f"  {'domaine':<48} {'flux':>5}  {'↓ reçu':>9}  {'↑ envoyé':>9}")
                for name, a in sorted(agg.items(), key=lambda x: x[1][1] + x[1][2], reverse=True)[:room]:
                    L.append(f"  {name:<48} {a[0]:>5}  {human(a[1]):>9}  {human(a[2]):>9}")
            sys.stdout.write("\033[H\033[J" + "\n".join(l[:w + 12] for l in L) + "\n")
            sys.stdout.flush()
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        sys.stdout.write("\033[?25h\n")


def cmd_page():
    p = SHARE + "/hy2-setup.py"
    if not os.path.exists(p):
        sys.exit("hy2-setup.py introuvable dans " + SHARE)
    os.execvp(sys.executable, [sys.executable, p, "--page"])


def cmd_uninstall():
    for p in (SHARE + "/hy2-uninstall.py", "./hy2-uninstall.py"):
        if os.path.exists(p):
            os.execvp(sys.executable, [sys.executable, p] + sys.argv[2:])
    sys.exit("hy2-uninstall.py introuvable : copie-le sur le serveur et lance  python3 hy2-uninstall.py")


def cmd_help():
    print("""hy2 : gestion du VPN Hysteria2

  hy2 info        instructions + lien + QR code
  hy2 link        lien + QR code seulement
  hy2 watch       surveillance EN DIRECT dans le terminal (débit, connexions, sites)
  hy2 status      état du service et totaux
  hy2 logs        journal du service en direct
  hy2 page        nouvelle page web du QR (5 min, protégée par un code affiché ici)
  hy2 uninstall   tout désinstaller (demande confirmation)
""")


if __name__ == "__main__":
    cmds = {"info": cmd_info, "link": cmd_link, "watch": cmd_watch, "status": cmd_status,
            "logs": cmd_logs, "page": cmd_page, "uninstall": cmd_uninstall}
    (cmds.get(sys.argv[1] if len(sys.argv) > 1 else "", cmd_help))()
'''


def readme_text(ip, port, domain, web_port, direct=False, real=False):
    fw_note = (f"   - Ton serveur a une IP directe : si ton fournisseur a un pare-feu EXTERNE (panneau cloud,\n"
               f"     « security group »), ouvre-y aussi UDP {port}.\n" if direct else
               f"   - Vérifie que ton hébergeur redirige bien UDP {port} vers ce serveur.\n")
    cert_note = ("   - Certificat Let's Encrypt valide : aucune option « non sécurisé » à activer dans l'app.\n" if real else
                 "   - Certaines apps demandent « autoriser non sécurisé » : c'est normal (certificat auto-signé,\n"
                 "     empreinte vérifiée dans le lien).\n")
    return f"""=== VPN Hysteria2 (UDP) - instructions ===

Serveur : {ip}   Port UDP : {port}   Domaine (SNI) : {domain}

1) SUR LE TÉLÉPHONE
   - Installe une app compatible Hysteria2 : Hiddify, NekoBox ou v2rayNG (HTTP Custom ne le gère pas).
   - Importe le lien (presse-papiers, QR ou lien d'abonnement), puis appuie sur Connecter.
   - Vérifie : ouvre https://ifconfig.me, tu dois voir {ip}.

2) COMMANDES SUR LE SERVEUR (en root)
   hy2 info        revoir ces instructions + le lien + le QR code
   hy2 link        afficher seulement le lien + le QR code
   hy2 watch       SURVEILLANCE EN DIRECT dans le terminal : débit, clients, connexions ouvertes,
                   sites contactés (Ctrl+C pour quitter)
   hy2 status      état du service et totaux de trafic
   hy2 logs        journal du service en direct
   hy2 page        nouvelle page web du QR : valable 5 min, protégée par un code
                   affiché uniquement dans le terminal
   hy2 uninstall   TOUT désinstaller (ou : python3 hy2-uninstall.py)

3) FICHIERS
   Configuration : {CONF_DIR}/config.yaml      Lien : {CONF_DIR}/link.txt
   Ces instructions : {CONF_DIR}/README.txt  (cat {CONF_DIR}/README.txt)

4) SI ÇA NE SE CONNECTE PAS
{fw_note}   - systemctl status hysteria   et   hy2 logs
{cert_note}

Note : le lien contient ton mot de passe. Ne le partage pas.
"""


# ---------------------------------------------------------------- main
def main():
    say("=== Installation d'un VPN Hysteria2 (UDP) ===", B)
    step(0, "Vérifications préalables")
    arch = preflight()
    try:
        http_get(f"{RELEASE}/hashes.txt", 15)
        check("Accès à GitHub (téléchargement du binaire)", True)
    except Exception as e:
        check("Accès à GitHub (téléchargement du binaire)", False, str(e)[:80])
        die("ce serveur ne peut pas joindre GitHub : vérifie sa connexion Internet / son DNS")
    state = {"packages": [], "created_user": False, "firewall": None, "sysctl_file": None}

    step(1, "Environnement et adresse IP publique")
    virt = virt_type()
    is_container = virt in CONTAINERS
    kind = "conteneur" if is_container else ("machine virtuelle" if virt != "none" else "machine physique")
    check("Type de serveur", True, f"{virt} ({kind})")
    ip = detect_public_ip()
    ip = ask("IP publique de ce serveur", ip)
    if not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", ip):
        die("IP publique invalide")
    # IP publique portée directement par ce serveur (KVM/VPS/dédié) : il est maître de ses ports
    direct = ip in local_ipv4s()
    if direct:
        check("IP publique", True, f"{ip} est portée directement par ce serveur : il crée ses propres ports")
    else:
        check("IP publique", None, f"{ip} n'est pas sur ce serveur (NAT) : l'hébergeur doit rediriger le port UDP")

    step(2, "Port UDP" + (" (création automatique)" if direct else " redirigé vers ce serveur"))
    port = choose_udp_port(ip, direct)
    check("Port UDP", PORT_INFO["ok"], f"{port} - {PORT_INFO['msg']}")

    step(3, "Domaine")
    domain = ""
    while not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+", domain):
        domain = ask("Domaine à utiliser (SNI du certificat et adresse de la page QR)")
    ssl_mode, email = domain_flow(domain, ip, direct, state)
    web_port = 0
    default_web = "443" if (ssl_mode == "issue" and tcp_port_free(443)) else ""
    v = ask("Port HTTP(S) interne pour la page web du QR (Entrée = " + ("443 en HTTPS direct" if default_web else "pas de page web") + ")", default_web)
    if v.isdigit():
        if tcp_port_free(int(v)):
            web_port = int(v)
            check("Port de la page web", True, f"TCP {web_port} libre ; lien valable {LINK_MINUTES} min, protégé par un code")
        else:
            check("Port de la page web", False, f"TCP {v} déjà utilisé : pas de page web (le QR s'affichera dans le terminal)")

    step(4, "Installation")
    os.makedirs(CONF_DIR, exist_ok=True)
    os.chmod(CONF_DIR, 0o755)
    state["port"], state["domain"] = port, domain
    ensure_tools(state)
    download_binary(arch)
    if run(["id", "hysteria"]).returncode != 0:
        run(["useradd", "-r", "-s", "/usr/sbin/nologin", "hysteria"])
        state["created_user"] = True
    real = False
    if ssl_mode == "issue":
        real, info = obtain_certificate(domain, state, email)
        check("Certificat SSL (Let's Encrypt)", real if real else False, info)
        if not real:
            say("  On continue avec un certificat auto-signé (lien sécurisé par empreinte épinglée).", Y)
    fp = "" if real else make_certificate(domain)
    password, obfs = secrets.token_hex(12), secrets.token_hex(8)
    api_port = next(p for p in (secrets.randbelow(5000) + 25000 for _ in range(200)) if tcp_port_free(p))
    api_secret = secrets.token_hex(12)
    state["api_port"], state["api_secret"] = api_port, api_secret
    write_config(port, password, obfs, api_port, api_secret)
    run(["chown", "-R", "hysteria:hysteria", CONF_DIR])
    os.chmod(f"{CONF_DIR}/key.pem", 0o600)
    os.chmod(f"{CONF_DIR}/config.yaml", 0o600)
    state["firewall"] = open_firewall(port)
    if state["firewall"]:
        check("Pare-feu local", True, f"{state['firewall']['type']} : UDP {port} ouvert")
    else:
        check("Pare-feu local", True, "aucun pare-feu actif à ouvrir" +
              (" (vérifie aussi le pare-feu de ton fournisseur cloud)" if direct else ""))
    if not is_container and ask("Optimiser le réseau (tampons UDP + BBR) ? (O/n)", "o").lower() in ("o", "oui", "y"):
        tune_network(state)
    if real:
        link = (f"hysteria2://{password}@{ip}:{port}/?obfs=salamander&obfs-password={obfs}"
                f"&sni={domain}#VPN-UDP")
    else:
        link = (f"hysteria2://{password}@{ip}:{port}/?obfs=salamander&obfs-password={obfs}"
                f"&sni={domain}&insecure=1&pinSHA256={fp}#VPN-UDP")
    # commande "hy2" + copie du désinstalleur + instructions
    with open("/usr/local/bin/hy2", "w") as f:
        f.write(HELPER)
    os.chmod("/usr/local/bin/hy2", 0o755)
    here = os.path.dirname(os.path.abspath(__file__))
    os.makedirs("/usr/local/share/hy2", exist_ok=True)
    shutil.copy(os.path.abspath(__file__), "/usr/local/share/hy2/hy2-setup.py")
    if os.path.exists(os.path.join(here, "hy2-uninstall.py")):
        shutil.copy(os.path.join(here, "hy2-uninstall.py"), "/usr/local/share/hy2/hy2-uninstall.py")
    else:
        say("  (hy2-uninstall.py introuvable à côté de ce script : copie-le sur le serveur pour pouvoir désinstaller)", Y)
    readme = readme_text(ip, port, domain, web_port, direct, real)
    with open(f"{CONF_DIR}/README.txt", "w") as f:
        f.write(readme)
    state["web_port"] = web_port
    state["web_tls"] = bool(real and web_port == 443)
    with open(STATE, "w") as f:
        json.dump(state, f)
    with open(f"{CONF_DIR}/link.txt", "w") as f:
        f.write(link + "\n")
    os.chmod(f"{CONF_DIR}/link.txt", 0o600)
    os.chmod(STATE, 0o600)

    step(5, "Démarrage du service")
    run(["systemctl", "daemon-reload"])
    run(["systemctl", "enable", "--now", "hysteria"])
    time.sleep(2)
    active = run(["systemctl", "is-active", "hysteria"]).stdout.strip() == "active"
    listening = f":{port} " in run(["ss", "-ulnp"]).stdout
    if not (active and listening):
        say(run(["journalctl", "-u", "hysteria", "--no-pager", "-n", "10"]).stdout, R)
        die("le service ne démarre pas. Lance hy2-uninstall.py pour nettoyer, puis corrige l'erreur ci-dessus.")
    check("Service Hysteria2", True, f"actif, écoute en UDP sur le port {port}")

    step(6, "Test du tunnel")
    res = self_test(port, password, obfs, domain, fp, ip, real)
    if res is None:
        check("Test du tunnel", None, "curl absent : test ignoré")
    elif res[0]:
        check("Test du tunnel", True, f"l'IP vue par Internet est {res[1]}")
    else:
        check("Test du tunnel", None, f"non concluant (IP vue : {res[1] or 'aucune'}) : essaie depuis le téléphone")

    step(7, "Lien et QR code")
    say("\nLien à importer dans NekoBox / Hiddify / v2rayNG :\n", B)
    print(link, "\n", flush=True)
    if shutil.which("qrencode"):
        subprocess.run(["qrencode", "-t", "ANSIUTF8", "-m", "1", link])
    say(f"\n(Lien aussi enregistré dans {CONF_DIR}/link.txt)")

    if web_port:
        publish_page(domain, web_port, link,
                     tls=(f"{CONF_DIR}/cert.pem", f"{CONF_DIR}/key.pem") if state["web_tls"] else None)

    print_report()
    say("\n==============================", G)
    say("          TERMINÉ", G + B)
    say("==============================", G)
    print()
    print(readme)
    say("Commandes à retenir :", B)
    say("  hy2 info        revoir les instructions + lien + QR", G)
    say("  hy2 watch       surveillance en direct dans le terminal", G)
    say("  hy2 page        nouvelle page web du QR (5 min, code affiché ici)", G)
    say("  hy2 uninstall   tout désinstaller", G)
    print()
    if ask("Lancer la surveillance en direct maintenant ? (o/N)", "n").lower() in ("o", "oui", "y"):
        os.execv("/usr/local/bin/hy2", ["/usr/local/bin/hy2", "watch"])


def page_mode():
    if os.geteuid() != 0:
        die("lance en root (sudo hy2 page)")
    try:
        st = json.load(open(STATE))
        link = open(f"{CONF_DIR}/link.txt").read().strip()
    except Exception:
        die("Hysteria2 n'est pas installé")
    v = ask("Port HTTP interne vers lequel ton domaine redirige", str(st.get("web_port") or ""))
    if not v.isdigit() or not tcp_port_free(int(v)):
        die("port invalide ou déjà utilisé")
    st["web_port"] = int(v)  # reproposé la prochaine fois
    with open(STATE, "w") as f:
        json.dump(st, f)
    publish_page(st["domain"], int(v), link,
                 tls=(f"{CONF_DIR}/cert.pem", f"{CONF_DIR}/key.pem") if st.get("web_tls") and int(v) == 443 else None)
    say("\n==============================", G)
    say("          TERMINÉ", G + B)
    say("==============================", G)


if __name__ == "__main__":
    try:
        if "--page" in sys.argv:
            page_mode()
            sys.exit(0)
        main()
    except KeyboardInterrupt:
        say("\nInterrompu.", Y)
        sys.exit(130)
