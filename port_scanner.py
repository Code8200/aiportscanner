#!/usr/bin/env python3
"""
Port Scanner mit nmap
=====================
Ein einfacher Wrapper um nmap zur Entdeckung offener Ports und Dienste.

WICHTIG: Nur auf Systemen einsetzen, für die du eine ausdrückliche
Erlaubnis zum Scannen hast (eigene Systeme, oder mit schriftlicher
Genehmigung). Unautorisiertes Port-Scanning kann in vielen Ländern
illegal sein.

Voraussetzungen:
    - nmap muss auf dem System installiert sein:
        Linux:   sudo apt install nmap
        macOS:   brew install nmap
        Windows: https://nmap.org/download.html
    - Python-Bibliothek:
        pip install python-nmap
"""

import argparse
import sys
import json
from datetime import datetime

try:
    import nmap
except ImportError:
    print("Fehler: 'python-nmap' ist nicht installiert.")
    print("Installiere es mit: pip install python-nmap")
    sys.exit(1)


class PortScanner:
    def __init__(self):
        self.scanner = nmap.PortScanner()

    def scan(self, target: str, ports: str = "1-1024", arguments: str = "-sV"):
        """
        Scannt ein Ziel.

        target:    IP-Adresse, Hostname oder CIDR-Range (z.B. "192.168.1.0/24")
        ports:     Port-Range, z.B. "1-1024", "22,80,443", "1-65535"
        arguments: nmap-Argumente. Beispiele:
                   "-sV"        Dienst-/Versionserkennung
                   "-sV -O"     zusätzlich Betriebssystem-Erkennung (braucht root)
                   "-sS"        SYN-Scan (Stealth, braucht root)
                   "-A"         aggressiver Scan (OS, Version, Scripte, Traceroute)
        """
        print(f"[*] Starte Scan auf {target} (Ports: {ports}) ...")
        start = datetime.now()

        try:
            self.scanner.scan(hosts=target, ports=ports, arguments=arguments)
        except nmap.PortScannerError as e:
            print(f"[!] nmap-Fehler: {e}")
            print("    Läuft das Skript evtl. ohne ausreichende Rechte (root/sudo)?")
            return None

        duration = (datetime.now() - start).total_seconds()
        print(f"[*] Scan abgeschlossen in {duration:.2f}s\n")

        return self._parse_results()

    def _parse_results(self):
        results = {}
        for host in self.scanner.all_hosts():
            host_info = {
                "hostname": self.scanner[host].hostname(),
                "state": self.scanner[host].state(),
                "protocols": {}
            }

            for proto in self.scanner[host].all_protocols():
                ports_info = []
                port_list = sorted(self.scanner[host][proto].keys())

                for port in port_list:
                    port_data = self.scanner[host][proto][port]
                    ports_info.append({
                        "port": port,
                        "state": port_data.get("state"),
                        "service": port_data.get("name"),
                        "product": port_data.get("product"),
                        "version": port_data.get("version"),
                        "extrainfo": port_data.get("extrainfo"),
                    })

                host_info["protocols"][proto] = ports_info

            results[host] = host_info

        return results

    def print_results(self, results: dict):
        if not results:
            print("[!] Keine Ergebnisse.")
            return

        for host, info in results.items():
            print(f"Host: {host} ({info['hostname']})")
            print(f"Status: {info['state']}")
            print("-" * 60)

            for proto, ports in info["protocols"].items():
                print(f"Protokoll: {proto.upper()}")
                for p in ports:
                    service = p["service"] or "unbekannt"
                    version = f" {p['product']} {p['version']}".strip() if p["product"] else ""
                    print(f"  Port {p['port']:>5}/{proto}  {p['state']:<10}  {service}{version}")
            print()

    def save_json(self, results: dict, filepath: str):
        with open(filepath, "w") as f:
            json.dump(results, f, indent=2)
        print(f"[*] Ergebnisse gespeichert in: {filepath}")


def main():
    parser = argparse.ArgumentParser(
        description="Port Scanner mit nmap zur Sicherheits-Entdeckung"
    )
    parser.add_argument("target", help="Ziel-IP, Hostname oder CIDR-Range (z.B. 192.168.1.0/24)")
    parser.add_argument("-p", "--ports", default="1-1024", help="Port-Range (Standard: 1-1024)")
    parser.add_argument(
        "-a", "--arguments", default="-sV",
        help="nmap-Argumente (Standard: '-sV' Dienst-/Versionserkennung)"
    )
    parser.add_argument("-o", "--output", help="Ergebnisse als JSON-Datei speichern")

    args = parser.parse_args()

    print("=" * 60)
    print("PORT SCANNER — nur mit Erlaubnis des Zielsystems nutzen!")
    print("=" * 60)

    scanner = PortScanner()
    results = scanner.scan(args.target, ports=args.ports, arguments=args.arguments)

    if results:
        scanner.print_results(results)
        if args.output:
            scanner.save_json(results, args.output)


if __name__ == "__main__":
    main()
