<div align="center">

# `wpscan`

### WPScan

_WordPress security scanner — plugin, theme, user enumeration and password attacks_

[![MITRE ATT&CK](https://img.shields.io/static/v1?label=MITRE+ATT%26CK&message=Reconnaissance&color=e63946&style=for-the-badge)](https://attack.mitre.org/tactics/TA0043/) ![approval](https://img.shields.io/static/v1?label=approval&message=required&color=critical&style=for-the-badge) ![root](https://img.shields.io/static/v1?label=root&message=never&color=success&style=for-the-badge)

</div>

---

## Overview

Scan a WordPress site for vulnerable plugins, themes, users, and configuration issues using the WPScan CLI. Supports stealthy/aggressive modes, proxying, authenticated scans, and wp-login/xmlrpc password attacks.

## At a Glance

| Property | Value |
| :--- | :--- |
| **MITRE ATT&CK Tactic** | [Reconnaissance](https://attack.mitre.org/tactics/TA0043/) (`TA0043`) |
| **Requires Approval** | Yes |
| **Requires Root** | Never |
| **Install Timeout** | `900s` |

## Installation

<details open>
<summary><b>&nbsp;Install</b></summary>

```bash
sudo bash -c 'apt-get update && (apt-get install -y wpscan || (apt-get install -y build-essential ruby-dev libcurl4-openssl-dev libxml2-dev libxslt1-dev zlib1g-dev libssl-dev && gem install wpscan)) && wpscan --update || true'
```

</details>

<details>
<summary><b>&nbsp;Verify installation</b></summary>

```bash
command -v wpscan >/dev/null && wpscan --version >/dev/null
```

</details>

<details>
<summary><b>&nbsp;Uninstall</b></summary>

```bash
sudo bash -c 'apt-get remove -y wpscan 2>/dev/null; gem uninstall -aIx wpscan 2>/dev/null; true'
```

</details>

> [!NOTE]
> WPScan requires Ruby >= 3.3. Installer prefers `apt install wpscan` (Kali/Debian) and falls back to `gem install wpscan` with native build deps (build-essential, libcurl-dev, ruby-dev). Local vuln DB is refreshed via `wpscan --update` at the end of install.

## Documentation

| File | Contents |
| :--- | :--- |
| [`SKILL.md`](SKILL.md) | Parameter reference, returns, examples, edge cases |
| [`INSTALL.md`](INSTALL.md) | Install / uninstall pipeline |
| [`handler.py`](handler.py) | Python implementation |

---

<div align="center">

<sub>Part of the <b>OpenWar</b> <code>skills/tools</code> collection</sub>

</div>
