"""Command line: `pqscan <target> [<target> ...]`."""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .cbom import to_cbom
from .classify import ERROR, PARTIAL, READY, VULNERABLE, assess
from .probe import DEFAULT_GROUPS, probe
from .report import to_json, to_markdown

LABELS = {READY: "READY", PARTIAL: "PARTIAL", VULNERABLE: "VULNERABLE", ERROR: "ERROR"}


def read_targets(args: argparse.Namespace) -> list[str]:
    targets = list(args.targets)
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            targets += [line.strip() for line in fh
                        if line.strip() and not line.lstrip().startswith("#")]
    return targets


def print_table(results) -> None:
    rows = [("TARGET", "TLS", "KEY EXCHANGE", "CERTIFICATE", "STATUS")]
    for a in results:
        hs = a.handshake
        cert = f"{hs.leaf.key_type} {hs.leaf.key_detail}".strip() if hs.leaf else "-"
        rows.append((a.target, (hs.protocol or "-").replace("TLSv", ""),
                     hs.group or "-", cert, LABELS[a.status]))
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    for r in rows:
        print("  ".join(cell.ljust(w) for cell, w in zip(r, widths)).rstrip())


def print_findings(results) -> None:
    for a in results:
        important = [f for f in a.findings if f.severity != "info"]
        if a.status == ERROR or important:
            print(f"\n{a.target}")
            for f in (a.findings if a.status == ERROR else important):
                print(f"  [{f.severity}] {f.message}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pqscan",
        description="Check which TLS servers are ready for post-quantum cryptography. "
                    "Only scan systems you own or are allowed to test.")
    parser.add_argument("targets", nargs="*", help="host or host:port (default port 443)")
    parser.add_argument("-f", "--file", help="file with one target per line")
    parser.add_argument("--cafile", help="extra CA certificate to trust (e.g. a lab CA)")
    parser.add_argument("--groups", default=DEFAULT_GROUPS,
                        help=f"key exchange groups to offer (default: {DEFAULT_GROUPS})")
    parser.add_argument("--timeout", type=float, default=15, help="seconds per target")
    parser.add_argument("--json", metavar="FILE", help="also write a JSON report")
    parser.add_argument("--markdown", metavar="FILE", help="also write a Markdown report")
    parser.add_argument("--cbom", metavar="FILE",
                        help="also write a CycloneDX 1.6 CBOM (cryptography bill of materials)")
    parser.add_argument("--fail-on-vulnerable", action="store_true",
                        help="exit with code 2 if any target is quantum-vulnerable (for CI)")
    parser.add_argument("--version", action="version", version=f"pqscan {__version__}")
    args = parser.parse_args(argv)

    targets = read_targets(args)
    if not targets:
        parser.error("give at least one target or --file")

    results = []
    for target in targets:
        try:
            hs = probe(target, groups=args.groups, cafile=args.cafile, timeout=args.timeout)
        except ValueError as exc:
            parser.error(str(exc))
        results.append(assess(target, hs))

    print_table(results)
    print_findings(results)

    for path, render in ((args.json, to_json), (args.markdown, to_markdown),
                         (args.cbom, to_cbom)):
        if path:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(render(results))
            print(f"\nwrote {path}")

    if args.fail_on_vulnerable and any(a.status == VULNERABLE for a in results):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
