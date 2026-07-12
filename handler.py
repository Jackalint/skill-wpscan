import shlex
import subprocess

from modules.log_bridge import log_error, log_info, log_warn

_VALID_DETECTION = {"passive", "mixed", "aggressive"}
_VALID_ATTACK = {"wp-login", "xmlrpc", "xmlrpc-multicall"}
_VALID_FORMAT = {"cli", "cli-no-color", "json"}
_VALID_ENUM_PREFIXES = ("vp", "ap", "p", "vt", "at", "t", "tt", "cb", "dbe", "u", "m")
_MAX_OUTPUT = 12000
_SECRET_FLAGS = {
    "--api-token", "--passwords", "--proxy-auth", "--http-auth", "--cookie-string",
}


def _redact_cmd(cmd):
    """Mask credential/token values (API token, password list, proxy/http auth,
    cookie string) before the invocation is written to the log."""
    out = []
    redact_next = False
    for tok in cmd:
        if redact_next:
            out.append("<redacted>")
            redact_next = False
            continue
        out.append(tok)
        if tok in _SECRET_FLAGS:
            redact_next = True
    return out


def _validate_enumerate(value: str) -> bool:
    """Return True if every comma-separated token starts with a known enum prefix."""
    if not value:
        return False
    for tok in value.split(","):
        tok = tok.strip()
        if not tok:
            return False
        # token can be like 'vp', 'u', 'u1-100', 'm1-50', 'p1-200'
        # strip trailing digits/dashes to get the prefix
        prefix = tok
        for i, ch in enumerate(tok):
            if ch.isdigit():
                prefix = tok[:i]
                break
        if prefix not in _VALID_ENUM_PREFIXES:
            return False
    return True


def handle_wpscan(args: dict) -> str:
    url = args.get("url", "")
    if not url or not isinstance(url, str):
        return "Error: 'url' parameter is required"

    enumerate_types = args.get("enumerate", "vp,vt,u")
    if enumerate_types and not _validate_enumerate(enumerate_types):
        return (
            f"Error: invalid 'enumerate' value '{enumerate_types}'. "
            f"Use comma-separated tokens from: {', '.join(_VALID_ENUM_PREFIXES)} "
            f"(numeric ranges allowed, e.g. u1-100, p1-200)"
        )

    plugins_detection = args.get("plugins_detection", "mixed")
    if plugins_detection and plugins_detection not in _VALID_DETECTION:
        return f"Error: 'plugins_detection' must be one of {sorted(_VALID_DETECTION)}"

    plugins_version_detection = args.get("plugins_version_detection", "")
    if plugins_version_detection and plugins_version_detection not in _VALID_DETECTION:
        return f"Error: 'plugins_version_detection' must be one of {sorted(_VALID_DETECTION)}"

    password_attack = args.get("password_attack", "")
    if password_attack and password_attack not in _VALID_ATTACK:
        return f"Error: 'password_attack' must be one of {sorted(_VALID_ATTACK)}"

    fmt = args.get("format", "cli-no-color")
    if fmt and fmt not in _VALID_FORMAT:
        return f"Error: 'format' must be one of {sorted(_VALID_FORMAT)}"

    passwords = args.get("passwords", "")
    username = args.get("username", "")
    usernames_file = args.get("usernames_file", "")
    if passwords and not (username or usernames_file):
        log_warn(
            "wpscan: 'passwords' supplied without 'username' or 'usernames_file' — "
            "wpscan will need to enumerate users first"
        )

    cmd = ["wpscan", "--url", url]

    if enumerate_types:
        cmd.extend(["-e", enumerate_types])

    api_token = args.get("api_token", "")
    if api_token:
        cmd.extend(["--api-token", api_token])

    if plugins_detection:
        cmd.extend(["--plugins-detection", plugins_detection])
    if plugins_version_detection:
        cmd.extend(["--plugins-version-detection", plugins_version_detection])

    if passwords:
        cmd.extend(["--passwords", passwords])
    if username:
        cmd.extend(["--usernames", username])
    if usernames_file:
        cmd.extend(["--usernames", usernames_file])
    if password_attack:
        cmd.extend(["--password-attack", password_attack])
    mmp = args.get("multicall_max_passwords")
    if mmp:
        cmd.extend(["--multicall-max-passwords", str(mmp)])

    login_uri = args.get("login_uri", "")
    if login_uri:
        cmd.extend(["--login-uri", login_uri])

    max_threads = args.get("max_threads")
    if max_threads:
        cmd.extend(["-t", str(max_threads)])
    throttle = args.get("throttle")
    if throttle:
        cmd.extend(["--throttle", str(throttle)])
    request_timeout = args.get("request_timeout")
    if request_timeout:
        cmd.extend(["--request-timeout", str(request_timeout)])
    connect_timeout = args.get("connect_timeout")
    if connect_timeout:
        cmd.extend(["--connect-timeout", str(connect_timeout)])

    if args.get("stealthy"):
        cmd.append("--stealthy")
    elif args.get("random_user_agent"):
        cmd.append("--random-user-agent")
    user_agent = args.get("user_agent", "")
    if user_agent and not args.get("stealthy") and not args.get("random_user_agent"):
        cmd.extend(["--user-agent", user_agent])

    if args.get("force"):
        cmd.append("--force")
    if args.get("disable_tls_checks"):
        cmd.append("--disable-tls-checks")
    if args.get("ignore_main_redirect"):
        cmd.append("--ignore-main-redirect")

    proxy = args.get("proxy", "")
    if proxy:
        cmd.extend(["--proxy", proxy])
    proxy_auth = args.get("proxy_auth", "")
    if proxy_auth:
        cmd.extend(["--proxy-auth", proxy_auth])

    cookie_string = args.get("cookie_string", "")
    if cookie_string:
        cmd.extend(["--cookie-string", cookie_string])
    cookie_jar = args.get("cookie_jar", "")
    if cookie_jar:
        cmd.extend(["--cookie-jar", cookie_jar])

    http_auth = args.get("http_auth", "")
    if http_auth:
        cmd.extend(["--http-auth", http_auth])

    headers = args.get("headers", "")
    if headers:
        # support multiple headers separated by ';;'
        for h in headers.split(";;"):
            h = h.strip()
            if h:
                cmd.extend(["--headers", h])

    wp_content_dir = args.get("wp_content_dir", "")
    if wp_content_dir:
        cmd.extend(["--wp-content-dir", wp_content_dir])
    wp_plugins_dir = args.get("wp_plugins_dir", "")
    if wp_plugins_dir:
        cmd.extend(["--wp-plugins-dir", wp_plugins_dir])

    if fmt:
        cmd.extend(["--format", fmt])
    output_file = args.get("output_file", "")
    if output_file:
        cmd.extend(["--output", output_file])

    extra_args = args.get("extra_args", "")
    if extra_args:
        try:
            cmd.extend(shlex.split(extra_args))
        except ValueError as e:
            return f"Error: could not parse 'extra_args': {e}"

    timeout = args.get("timeout", 1200)
    try:
        timeout = int(timeout)
    except (TypeError, ValueError):
        timeout = 1200

    if args.get("update"):
        try:
            subprocess.run(
                ["wpscan", "--update"],
                shell=False, capture_output=True, text=True, timeout=300,
            )
        except Exception as e:
            log_warn(f"wpscan --update failed (continuing with scan): {e}")

    log_info(f"wpscan invocation: {' '.join(shlex.quote(c) for c in _redact_cmd(cmd))}")

    try:
        result = subprocess.run(
            cmd,
            shell=False, capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return f"Error: wpscan timed out after {timeout}s."
    except FileNotFoundError:
        return "Error: wpscan not found. Install with: sudo apt install -y wpscan"
    except Exception as e:
        log_error("wpscan handler failed", exception=e, extra={"url": url})
        return f"Error running wpscan: {e}"

    stdout = (result.stdout or "").strip()
    stderr = (result.stderr or "").strip()
    rc = result.returncode

    pieces = []
    if stdout:
        pieces.append(stdout)
    if rc != 0:
        pieces.append(f"[wpscan exited with code {rc}]")
        if stderr:
            pieces.append(f"[stderr]\n{stderr}")
    elif not stdout and stderr:
        # success rc but no stdout (rare) — show stderr to avoid misleading "no findings"
        pieces.append(f"[stderr]\n{stderr}")

    output = "\n".join(pieces).strip()
    if not output:
        return f"No findings from wpscan (exit {rc})."

    if len(output) > _MAX_OUTPUT:
        truncated = output[:_MAX_OUTPUT]
        return (
            f"{truncated}\n[output truncated, {_MAX_OUTPUT} of {len(output)} bytes shown]"
        )
    return output
