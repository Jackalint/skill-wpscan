---
name: wpscan
description: "WordPress security scanner — plugin, theme, user enumeration and password attacks"
requires: {}
requires_approval: true
requires_root: never
---

Scan a WordPress site for vulnerable plugins, themes, users, and configuration issues using the WPScan CLI. Supports stealthy/aggressive modes, proxying, authenticated scans, and wp-login/xmlrpc password attacks.

## Parameters
- `url` (required, string) — target WordPress URL (e.g. "http://example.com/blog")
- `enumerate` (optional, string, default: "vp,vt,u") — comma-separated tokens. Valid: `vp` (vulnerable plugins), `ap` (all plugins), `p` (popular plugins), `vt` (vulnerable themes), `at` (all themes), `t` (popular themes), `tt` (timthumbs), `cb` (config backups), `dbe` (db exports), `u` or `u1-1000` (user IDs), `m` or `m1-100` (media IDs)
- `api_token` (optional, string) — WPScan API token for vulnerability data
- `plugins_detection` (optional, string, default: "mixed") — `passive`, `mixed`, or `aggressive`
- `plugins_version_detection` (optional, string) — `passive`, `mixed`, or `aggressive` (separate from plugins_detection)
- `passwords` (optional, string) — wordlist path for password attack (e.g. "/usr/share/wordlists/rockyou.txt")
- `username` (optional, string) — single username for password attack (required if `passwords` is set and no usernames_file)
- `usernames_file` (optional, string) — path to a usernames wordlist
- `password_attack` (optional, string) — attack method: `wp-login`, `xmlrpc`, or `xmlrpc-multicall`
- `multicall_max_passwords` (optional, integer) — passwords per multicall request when using `xmlrpc-multicall`
- `login_uri` (optional, string) — custom login path (e.g. "/custom-login.php")
- `max_threads` (optional, integer) — `-t/--max-threads`, scan concurrency
- `throttle` (optional, integer) — `--throttle MS`, milliseconds between requests
- `request_timeout` (optional, integer) — per-request timeout seconds
- `connect_timeout` (optional, integer) — connect timeout seconds
- `random_user_agent` (optional, boolean, default: false) — `--random-user-agent`
- `stealthy` (optional, boolean, default: false) — `--stealthy` preset (random UA + passive)
- `force` (optional, boolean, default: false) — `--force`, scan even if WP fingerprint hidden
- `disable_tls_checks` (optional, boolean, default: false) — `--disable-tls-checks` for self-signed targets
- `ignore_main_redirect` (optional, boolean, default: false) — `--ignore-main-redirect`
- `update` (optional, boolean, default: false) — run `wpscan --update` before the scan
- `proxy` (optional, string) — `--proxy protocol://IP:port`
- `proxy_auth` (optional, string) — `--proxy-auth login:password`
- `cookie_string` (optional, string) — `--cookie-string "k=v; k2=v2"`
- `cookie_jar` (optional, string) — path to cookie jar file
- `http_auth` (optional, string) — `--http-auth login:password` for HTTP basic auth
- `headers` (optional, string) — extra header(s), e.g. "X-Foo: bar"; pass multiple by separating with `;;` (split into repeated `--headers` flags)
- `user_agent` (optional, string) — explicit `--user-agent` (ignored if `random_user_agent` or `stealthy` set)
- `wp_content_dir` (optional, string) — non-standard wp-content path
- `wp_plugins_dir` (optional, string) — non-standard wp-content/plugins path
- `format` (optional, string, default: "cli-no-color") — `cli`, `cli-no-color`, or `json`
- `output_file` (optional, string) — write full output to this file (`-o`)
- `timeout` (optional, integer, default: 1200) — handler-side overall timeout in seconds
- `extra_args` (optional, string) — raw arguments appended verbatim to the wpscan invocation (split on whitespace; advanced use)

## Returns
Stdout from wpscan (truncated to ~12 KB with a marker if longer). On failure, includes stderr and the non-zero return code.

## Notes
- Without an API token, wpscan uses the locally-cached vuln DB. Set `update=true` (or run `wpscan --update`) periodically.
- For programmatic consumption set `format="json"` and `output_file="/tmp/wpscan.json"`.
- `stealthy=true` combines `--random-user-agent` and passive detection — use this for WAF evasion.
- Password attacks require `passwords` (wordlist). Supply at least `username` or `usernames_file`, otherwise wpscan will first try to enumerate users.
- A wpscan config file at `~/.config/wpscan/scan.yml` can set defaults (api token, proxy, etc.).
- The handler never invokes a shell; arguments are passed as a list so URL/wordlist paths with spaces are safe.

## Examples
- Basic recon: `{ "url": "http://victim.tld" }`
- Stealthy JSON scan: `{ "url": "https://victim.tld", "stealthy": true, "format": "json", "output_file": "/tmp/wp.json" }`
- Aggressive enumeration via Burp: `{ "url": "http://victim.tld", "enumerate": "ap,at,u1-50,dbe", "plugins_detection": "aggressive", "proxy": "http://127.0.0.1:8080" }`
- XML-RPC multicall password attack: `{ "url": "http://victim.tld", "passwords": "/usr/share/wordlists/rockyou.txt", "username": "admin", "password_attack": "xmlrpc-multicall", "multicall_max_passwords": 500 }`

## See Also
- wpscan upstream: https://github.com/wpscanteam/wpscan
- Kali docs: https://www.kali.org/tools/wpscan/
