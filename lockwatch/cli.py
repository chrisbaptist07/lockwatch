"""
lockwatch command-line interface.

Example (against a local DVWA low-security login form):

    lockwatch \\
        --url http://127.0.0.1:8080/login.php \\
        --username-field username --password-field password \\
        --usernames wordlists/sample_users.txt \\
        --passwords wordlists/sample_passwords.txt \\
        --failure-indicator "Login failed" \\
        --delay 1.0 \\
        --i-have-authorization \\
        --out-prefix reports/dvwa-run1

See README.md for full setup instructions and safety policy.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .core import LockwatchSession, PacingConfig, TargetConfig
from .safety import AuthorizationError, UnsafeTargetError, enforce_authorization, enforce_lab_like_target
from .report import write_csv, write_json


def _read_lines(path: str) -> list:
    return [
        line.strip()
        for line in Path(path).read_text().splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="lockwatch",
        description=(
            "Controlled, authorized-use-only brute-force & password-policy "
            "tester for lab login forms (DVWA, WebGoat, bWAPP, custom labs)."
        ),
    )

    target = p.add_argument_group("target")
    target.add_argument("--url", required=True, help="Login form submission URL")
    target.add_argument("--method", default="POST", choices=["POST", "GET"])
    target.add_argument("--username-field", default="username")
    target.add_argument("--password-field", default="password")
    target.add_argument(
        "--extra-field",
        action="append",
        default=[],
        metavar="NAME=VALUE",
        help="Additional static form field, e.g. --extra-field Login=Login "
        "(repeatable). Useful for CSRF tokens fetched manually, submit "
        "button names, etc.",
    )
    target.add_argument(
        "--cookie",
        action="append",
        default=[],
        metavar="NAME=VALUE",
        help="Cookie to send with every request, e.g. a pre-auth session "
        "cookie (repeatable).",
    )
    target.add_argument(
        "--failure-indicator",
        default="incorrect",
        help="Substring present in the response body on a FAILED login "
        "(default: 'incorrect'). Anything not matching this is treated "
        "as a candidate success unless --success-indicator is set.",
    )
    target.add_argument(
        "--success-indicator",
        default=None,
        help="Substring present in the response body ONLY on a SUCCESSFUL "
        "login. If set, this takes priority over --failure-indicator.",
    )

    wl = p.add_argument_group("wordlists")
    wl.add_argument("--usernames", required=True, help="Path to username list (one per line)")
    wl.add_argument("--passwords", required=True, help="Path to password list (one per line)")

    pacing = p.add_argument_group("pacing & limits")
    pacing.add_argument("--delay", type=float, default=1.0, help="Base delay between attempts, seconds")
    pacing.add_argument("--jitter", type=float, default=0.25, help="Max random jitter added to delay, seconds")
    pacing.add_argument("--max-attempts", type=int, default=200)
    pacing.add_argument(
        "--no-stop-on-lockout",
        action="store_true",
        help="Keep going past a detected lockout signal (useful to fully map lockout duration)",
    )
    pacing.add_argument(
        "--no-stop-on-success",
        action="store_true",
        help="Keep going after a candidate success is found",
    )

    safety = p.add_argument_group("safety (required)")
    safety.add_argument(
        "--i-have-authorization",
        action="store_true",
        help="Required. Confirms you own this target or have explicit written "
        "permission to test it.",
    )
    safety.add_argument(
        "--allow-public-target",
        action="store_true",
        help="Required if --url does not resolve to a private/loopback address.",
    )

    out = p.add_argument_group("output")
    out.add_argument("--out-prefix", default="lockwatch_report", help="Prefix for .json and .csv report files")

    return p


def _parse_kv_list(items: list) -> dict:
    result = {}
    for item in items:
        if "=" not in item:
            raise SystemExit(f"Expected NAME=VALUE, got: {item!r}")
        key, _, value = item.partition("=")
        result[key] = value
    return result


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        enforce_authorization(args.i_have_authorization)
        enforce_lab_like_target(args.url, args.allow_public_target)
    except (AuthorizationError, UnsafeTargetError) as exc:
        print(f"[lockwatch] {exc}", file=sys.stderr)
        return 2

    usernames = _read_lines(args.usernames)
    passwords = _read_lines(args.passwords)
    if not usernames or not passwords:
        print("[lockwatch] username/password lists must be non-empty", file=sys.stderr)
        return 2

    target = TargetConfig(
        url=args.url,
        method=args.method,
        username_field=args.username_field,
        password_field=args.password_field,
        extra_form_fields=_parse_kv_list(args.extra_field),
        failure_indicator=args.failure_indicator,
        success_indicator=args.success_indicator,
        cookies=_parse_kv_list(args.cookie),
    )
    pacing = PacingConfig(
        delay_s=args.delay,
        jitter_s=args.jitter,
        max_attempts=args.max_attempts,
        stop_on_lockout=not args.no_stop_on_lockout,
        stop_on_success=not args.no_stop_on_success,
    )

    session = LockwatchSession(target, pacing)

    attempts = []
    print(f"[lockwatch] starting controlled run against {args.url}")
    print(f"[lockwatch] max_attempts={pacing.max_attempts} delay={pacing.delay_s}s+jitter<= {pacing.jitter_s}s")
    try:
        for result in session.run(usernames, passwords):
            flags = []
            if result.success:
                flags.append("SUCCESS")
            if result.lockout_suspected:
                flags.append("LOCKOUT?")
            if result.rate_limited:
                flags.append("RATE-LIMITED?")
            flag_str = f" [{' '.join(flags)}]" if flags else ""
            print(
                f"  #{result.index:04d} {result.username}:{result.password} "
                f"-> {result.status_code} ({result.elapsed_ms}ms){flag_str}"
            )
            attempts.append(result)
    except KeyboardInterrupt:
        print("\n[lockwatch] interrupted by operator, writing partial report...")

    out_prefix = Path(args.out_prefix)
    out_prefix.parent.mkdir(parents=True, exist_ok=True)
    json_path = out_prefix.with_suffix(".json")
    csv_path = out_prefix.with_suffix(".csv")

    summary = write_json(attempts, args.url, json_path)
    write_csv(attempts, csv_path)

    print("\n[lockwatch] --- summary ---")
    for line in summary["observations"]:
        print(f"  - {line}")
    print(f"[lockwatch] full report: {json_path}")
    print(f"[lockwatch] csv report:  {csv_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
