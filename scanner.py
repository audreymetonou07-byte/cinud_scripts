#!/usr/bin/env python3
"""
Scanner réseau pédagogique (TP Python).

Fonctions :
  1. Détecte les appareils connectés (ping + table ARP)
  2. Affiche leurs adresses IP (et MAC / nom d'hôte si disponibles)
  3. Identifie les ports TCP ouverts
  4. Identifie les protocoles (TCP + protocole applicatif)
  5. Détecte les services actifs
  6. Identifie les versions (analyse des bannières)

Usage :
  python scanner_reseau.py                       # scanne votre réseau local /24
  python scanner_reseau.py -t 192.168.1.0/24
  python scanner_reseau.py -t 192.168.1.10 -p 1-1024
  python scanner_reseau.py -t 192.168.1.0/24 -p 22,80,443 -o resultats.json

UTILISATION : uniquement sur un réseau qui vous appartient ou pour lequel
vous avez une autorisation écrite. Le programme refuse les IP publiques.
"""
import argparse
import ipaddress
import json
import platform
import re
import socket
import ssl
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587,
    631, 993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8000, 8080,
    8443, 9200, 27017,
]
HTTP_PORTS = {80, 8000, 8080, 8888}
TLS_PORTS = {443, 8443, 465, 993, 995}
MAX_HOSTS = 1024

# (expression régulière, produit) -> la version est capturée dans le groupe 1
VERSION_PATTERNS = [
    (r"SSH-\d\.\d+-OpenSSH_([\w.\-]+)", "OpenSSH"),
    (r"SSH-\d\.\d+-([\w.\-]+)", "SSH"),
    (r"[Ss]erver:\s*nginx/([\d.]+)", "nginx"),
    (r"[Ss]erver:\s*Apache/([\d.]+)", "Apache httpd"),
    (r"[Ss]erver:\s*Microsoft-IIS/([\d.]+)", "Microsoft IIS"),
    (r"[Ss]erver:\s*([\w.\-]+)/([\d.]+)", None),  # générique
    (r"ProFTPD\s+([\d.]+)", "ProFTPD"),
    (r"vsFTPd\s+([\d.]+)", "vsftpd"),
    (r"Pure-FTPd", "Pure-FTPd"),
    (r"Postfix", "Postfix"),
    (r"Exim\s+([\d.]+)", "Exim"),
    (r"Dovecot", "Dovecot"),
    (r"MariaDB", "MariaDB"),
    (r"([\d.]+)-MariaDB", "MariaDB"),
    (r"redis_version:([\d.]+)", "Redis"),
]

SERVICE_SIGNATURES = [
    (r"^SSH-", "ssh"),
    (r"^HTTP/", "http"),
    (r"^220.*FTP", "ftp"),
    (r"^220.*SMTP|^220.*ESMTP", "smtp"),
    (r"^\+OK", "pop3"),
    (r"^\* OK", "imap"),
]


# --------------------------------------------------------------------------
# Détection des appareils
# --------------------------------------------------------------------------
def local_network():
    """Devine le réseau local /24 (aucun paquet n'est envoyé)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        ip = s.getsockname()[0]
    except OSError:
        ip = "127.0.0.1"
    finally:
        s.close()
    return str(ipaddress.ip_network(ip + "/24", strict=False))


def ping(ip, timeout=1):
    system = platform.system().lower()
    if system == "windows":
        cmd = ["ping", "-n", "1", "-w", str(timeout * 1000), ip]
    elif system == "darwin":
        cmd = ["ping", "-c", "1", "-W", str(timeout * 1000), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(timeout), ip]
    try:
        return subprocess.run(cmd, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL).returncode == 0
    except OSError:
        return False


def tcp_probe(ip, ports=(80, 443, 22, 445), timeout=0.5):
    """Secours si l'appareil bloque le ping : un port ouvert prouve qu'il existe."""
    return any(port_is_open(ip, p, timeout) for p in ports)


def arp_table():
    """Lit la table ARP du système : {ip: mac}."""
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True).stdout
    except OSError:
        return {}
    pattern = r"(\d+\.\d+\.\d+\.\d+)\D+([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})"
    return {ip: mac.lower().replace("-", ":") for ip, mac in re.findall(pattern, out)}


def hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return ""


def discover_hosts(network, threads):
    ips = [str(h) for h in network.hosts()]

    def check(ip):
        return ip if ping(ip) or tcp_probe(ip) else None

    with ThreadPoolExecutor(max_workers=threads) as pool:
        alive = [ip for ip in pool.map(check, ips) if ip]
    macs = arp_table()
    return [{"ip": ip, "mac": macs.get(ip, ""), "hostname": hostname(ip)}
            for ip in alive]


# --------------------------------------------------------------------------
# Ports, services, versions
# --------------------------------------------------------------------------
def port_is_open(ip, port, timeout=0.7):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        return s.connect_ex((ip, port)) == 0


def grab_banner(ip, port, timeout=2.0):
    """Se connecte au port et récupère la bannière (sans rien exploiter)."""
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
        sock.settimeout(timeout)
        if port in TLS_PORTS:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=ip)
        with sock:
            if port in HTTP_PORTS or port in (443, 8443):
                req = f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n"
                sock.sendall(req.encode())
            data = sock.recv(1024)
        return data.decode("utf-8", errors="ignore").strip()
    except (OSError, ssl.SSLError):
        return ""


def identify_service(port, banner):
    for pattern, name in SERVICE_SIGNATURES:
        if re.search(pattern, banner, re.IGNORECASE | re.DOTALL):
            return name
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "inconnu"


def identify_version(banner):
    for pattern, product in VERSION_PATTERNS:
        m = re.search(pattern, banner)
        if not m:
            continue
        if product is None:  # motif générique "Server: produit/version"
            return f"{m.group(1)} {m.group(2)}"
        version = m.group(1) if m.groups() else ""
        return f"{product} {version}".strip()
    return ""


def scan_host(host, ports, threads):
    ip = host["ip"]
    with ThreadPoolExecutor(max_workers=threads) as pool:
        flags = list(pool.map(lambda p: port_is_open(ip, p), ports))
    open_ports = [p for p, ok in zip(ports, flags) if ok]

    results = []
    for port in open_ports:
        banner = grab_banner(ip, port)
        results.append({
            "port": port,
            "protocole": "TCP",
            "service": identify_service(port, banner),
            "version": identify_version(banner) or "non détectée",
            "banniere": banner.splitlines()[0][:80] if banner else "",
        })
    host["ports"] = results
    return host


# --------------------------------------------------------------------------
# Affichage / programme principal
# --------------------------------------------------------------------------
def parse_ports(text):
    if text == "common":
        return COMMON_PORTS
    ports = set()
    for part in text.split(","):
        if "-" in part:
            a, b = part.split("-")
            ports.update(range(int(a), int(b) + 1))
        else:
            ports.add(int(part))
    if not ports or min(ports) < 1 or max(ports) > 65535:
        raise ValueError("ports hors de l'intervalle 1-65535")
    return sorted(ports)


def print_report(hosts):
    print("\n" + "=" * 78)
    print(f" {len(hosts)} appareil(s) détecté(s)")
    print("=" * 78)
    for h in hosts:
        print(f"\n[+] {h['ip']:<15} MAC: {h['mac'] or 'inconnue':<17} "
              f"Nom: {h['hostname'] or '-'}")
        if not h["ports"]:
            print("    Aucun port ouvert parmi ceux testés.")
            continue
        print(f"    {'PORT':<7}{'PROTO':<7}{'SERVICE':<12}VERSION")
        print("    " + "-" * 60)
        for p in h["ports"]:
            print(f"    {p['port']:<7}{p['protocole']:<7}{p['service']:<12}{p['version']}")


def main():
    ap = argparse.ArgumentParser(description="Scanner réseau pédagogique")
    ap.add_argument("-t", "--target", help="IP ou réseau CIDR (défaut : réseau local)")
    ap.add_argument("-p", "--ports", default="common",
                    help="'common', une plage (1-1024) ou une liste (22,80,443)")
    ap.add_argument("-o", "--output", help="exporter les résultats en JSON")
    ap.add_argument("--threads", type=int, default=100)
    ap.add_argument("-y", "--yes", action="store_true",
                    help="confirmer que j'ai l'autorisation de scanner")
    args = ap.parse_args()

    try:
        network = ipaddress.ip_network(args.target or local_network(), strict=False)
        ports = parse_ports(args.ports)
    except ValueError as e:
        sys.exit(f"Erreur : {e}")

    if not network.is_private:
        sys.exit("Refusé : seules les plages d'adresses privées sont autorisées.")
    if network.num_addresses > MAX_HOSTS:
        sys.exit(f"Refusé : plage trop grande (maximum {MAX_HOSTS} adresses).")

    print(f"Cible : {network}  |  Ports : {len(ports)}")
    if not args.yes:
        rep = input("Avez-vous l'autorisation de scanner ce réseau ? (oui/non) : ")
        if rep.strip().lower() not in ("oui", "o", "yes", "y"):
            sys.exit("Scan annulé.")

    print("\n[1/2] Détection des appareils...")
    hosts = discover_hosts(network, args.threads)
    print(f"      {len(hosts)} appareil(s) trouvé(s).")

    print("[2/2] Scan des ports et des services...")
    hosts = [scan_host(h, ports, args.threads) for h in hosts]

    print_report(hosts)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(hosts, f, indent=2, ensure_ascii=False)
        print(f"\nRésultats exportés dans {args.output}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("\nInterrompu.")
