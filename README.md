# ROT4 Network Scanner

Local browser-based network inventory discovery with NetBIOS names, workgroup indications, ICMP reply/RTT, local ARP-cache MAC observations and optional fixed common TCP service checks. No dependencies beyond Python 3.11+ and system ping/arp commands.

## Run real discovery
Download the source, extract it, and on Windows run launch-windows.cmd or execute:
```sh
python -m rot4_netscan
```
Open http://127.0.0.1:8766. The application listens only on loopback and requires same-origin requests and explicit authorization. Do not tunnel or expose it publicly.

Only authorized RFC1918 IPv4 addresses and aligned /24–/32 networks are supported. One scan at a time; 12 worker threads. Ping, NBSTAT and an optional small fixed service check set are bounded. No passwords, exploitation, discovery of public IPs or arbitrary port lists. No response does not prove a host is offline. NetBIOS may be disabled or filtered and MAC is local ARP-cache evidence only. No OS or vendor identity is inferred.

Public GitHub Pages is sample-only; it cannot access private networks or execute raw discovery. Reports can be exported as JSON or CSV or printed to PDF.

## Tests
```sh
python -m unittest discover -s tests -v
node --check docs/app.mjs
```
MIT license · ROT4 Advanced Technology Solutions.
