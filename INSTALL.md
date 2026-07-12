---
tool: wpscan
check: command -v wpscan >/dev/null && wpscan --version >/dev/null
install: sudo bash -c 'apt-get update && (apt-get install -y wpscan || (apt-get install -y build-essential ruby-dev libcurl4-openssl-dev libxml2-dev libxslt1-dev zlib1g-dev libssl-dev && gem install wpscan)) && wpscan --update || true'
uninstall: sudo bash -c 'apt-get remove -y wpscan 2>/dev/null; gem uninstall -aIx wpscan 2>/dev/null; true'
startup_message: "WPScan requires Ruby >= 3.3. Installer prefers `apt install wpscan` (Kali/Debian) and falls back to `gem install wpscan` with native build deps (build-essential, libcurl-dev, ruby-dev). Local vuln DB is refreshed via `wpscan --update` at the end of install."
timeout: 900
---
