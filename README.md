# aiportscanner
Ai Port  Scanner


pip install python-nmap          # Python-Wrapper
sudo apt install nmap            # nmap selbst muss installiert sein

python port_scanner.py 192.168.1.1
python port_scanner.py 192.168.1.0/24 -p 1-65535 -a "-sV -O" -o ergebnisse.json

Wichtige Hinweise:
