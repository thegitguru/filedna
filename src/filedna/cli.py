"""Command-line interface for FileDNA."""

import argparse
import json
from pathlib import Path

from . import __version__
from .analyzers.checks import entropy, hashes, identify
from .decoders import compare_files, export_html_report, inspect
from .services.server import launch, server

__all__ = [
    "analyze_file",
    "compare_files",
    "create_baseline",
    "export_html_report",
    "inspect",
    "launch",
    "main",
    "scan_folder",
    "server",
    "verify_baseline",
]


def analyze_file(path, rules=None, av_scan=False):
    p = Path(path)
    data = p.read_bytes()
    return inspect(data, p.name, rules_dir=rules, isolate=False, av_scan=av_scan)


def scan_folder(folder, rules=None):
    root = Path(folder)
    results = []
    for p in sorted(root.rglob("*")):
        if p.is_file():
            rep = inspect(p.read_bytes(), p.name, rules_dir=rules, isolate=False)
            results.append({
                "path": str(p.relative_to(root)),
                "detected": rep["Overview"]["detected"],
                "bytes": rep["Overview"]["bytes"],
                "entropy": rep["Overview"]["entropy"],
                "sha256": rep["Hashes"]["sha256"],
                "summary": rep["Summary"],
            })
    return results


def create_baseline(folder):
    root = Path(folder)
    records = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            data = p.read_bytes()
            rel = str(p.relative_to(root)).replace("\\", "/")
            records[rel] = {
                "bytes": len(data),
                "sha256": hashes(data, ("sha256",))["sha256"],
                "detected": identify(data)[0],
                "entropy": round(entropy(data), 4),
            }
    return {"folder": str(root.resolve()), "files": records}


def verify_baseline(folder, baseline_data):
    root = Path(folder)
    expected = baseline_data.get("files", {})
    current = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            data = p.read_bytes()
            rel = str(p.relative_to(root)).replace("\\", "/")
            current[rel] = {
                "bytes": len(data),
                "sha256": hashes(data, ("sha256",))["sha256"],
            }
    added = sorted(k for k in current if k not in expected)
    removed = sorted(k for k in expected if k not in current)
    modified = sorted(k for k in current if k in expected and current[k]["sha256"] != expected[k]["sha256"])
    return {
        "ok": not (added or removed or modified),
        "added": added,
        "removed": removed,
        "modified": modified,
    }


def _print_report(rep):
    ov = rep["Overview"]
    sm = rep["Summary"]
    cov = rep.get("Coverage", {})
    print(f"FileDNA v{__version__} | File: {ov['filename']} | Type: {ov['detected']} | Size: {ov['bytes']:,} bytes | Entropy: {ov['entropy']}")
    print(f"Risk: {sm['overall_risk'].upper()} (high={sm['counts']['high']}, medium={sm['counts']['medium']}, low={sm['counts']['low']}) | Coverage: {cov.get('status', 'Complete')}")
    for f in rep["Observations"]:
        print(f"  [{f['severity'].upper()}] {f['title']}: {f['reason']}")
    for note in cov.get("unavailable", []):
        print(f"  [UNAVAILABLE] {note}")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="filedna", description="FileDNA static file inspector & dashboard")
    parser.add_argument("--version", action="version", version=f"filedna {__version__}")
    sub = parser.add_subparsers(dest="cmd")

    p_an = sub.add_parser("analyze", help="Analyze a single file")
    p_an.add_argument("file", help="Path to file")
    p_an.add_argument("--json", action="store_true", help="Output JSON")
    p_an.add_argument("--html", help="Write printable HTML report to path")
    p_an.add_argument("--rules", help="Path to YARA rules file or directory")
    p_an.add_argument("--av", action="store_true", help="Run local antivirus engines (Windows Defender / ClamAV)")

    p_sc = sub.add_parser("scan", help="Scan a folder")
    p_sc.add_argument("folder", help="Path to folder")
    p_sc.add_argument("--json", action="store_true", help="Output JSON")
    p_sc.add_argument("--rules", help="Path to YARA rules file or directory")
    p_sc.add_argument("--triage", action="store_true", help="Show only high/medium risk files")

    p_bl = sub.add_parser("baseline", help="Create a SHA-256 baseline for a folder")
    p_bl.add_argument("folder", help="Path to folder")
    p_bl.add_argument("-o", "--output", default="baseline.json", help="Output baseline JSON path")

    p_vf = sub.add_parser("verify", help="Verify a folder against a baseline JSON")
    p_vf.add_argument("folder", help="Path to folder")
    p_vf.add_argument("baseline", help="Path to baseline JSON")

    p_cmp = sub.add_parser("compare", help="Compare two files side by side")
    p_cmp.add_argument("file_a", help="First file")
    p_cmp.add_argument("file_b", help="Second file")
    p_cmp.add_argument("--json", action="store_true", help="Output JSON")

    sub.add_parser("update-rules", help="Download starter community YARA rules into rules/")
    p_ph = sub.add_parser("photo", help="Render a forensic photo view (ela, noise, clone, bitplane, ghost, etc.)")
    p_ph.add_argument("image", help="Path to image file")
    p_ph.add_argument("--mode", default="ela", help="Photo analysis mode")
    p_ph.add_argument("-o", "--output", default="out.png", help="Output PNG path")

    p_db = sub.add_parser("dashboard", help="Launch the web dashboard (default)")
    p_db.add_argument("--host", default=None, help="Bind host (default: 127.0.0.1 or FILEDNA_HOST)")
    p_db.add_argument("--port", type=int, default=None, help="Bind port (default: 0 or FILEDNA_PORT)")
    p_db.add_argument("--no-browser", action="store_true", help="Do not open browser automatically")

    args = parser.parse_args(argv)
    if args.cmd == "photo":
        from .imaging import photo
        png, note = photo.view(Path(args.image).read_bytes(), args.mode)
        Path(args.output).write_bytes(png)
        print(f"Saved {args.output} ({note})")
        return 0
    if args.cmd == "update-rules":
        import urllib.request
        rules_dir = Path(__file__).resolve().parent.parent.parent / "rules"
        rules_dir.mkdir(exist_ok=True)
        sources = {
            "packer_upx.yar": "https://raw.githubusercontent.com/Yara-Rules/rules/master/packers/packer_compiler_signatures.yar",
        }
        for fname, url in sources.items():
            try:
                with urllib.request.urlopen(url, timeout=10) as resp:
                    (rules_dir / fname).write_bytes(resp.read())
                print(f"Updated {rules_dir / fname}")
            except Exception as exc:  # noqa: BLE001 - per-rule network download failure is non-fatal
                print(f"Failed {fname}: {exc}")
        return 0
    if args.cmd in (None, "dashboard"):
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        no_browser = getattr(args, "no_browser", False)
        launch(host=host, port=port, no_browser=no_browser)
        return 0
    if args.cmd == "analyze":
        rep = analyze_file(args.file, rules=args.rules, av_scan=args.av)
        if args.html:
            Path(args.html).write_text(export_html_report(rep), encoding="utf-8")
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            _print_report(rep)
        return 0
    if args.cmd == "scan":
        res = scan_folder(args.folder, rules=args.rules)
        if args.triage:
            res = [x for x in res if x["summary"]["overall_risk"] in ("high", "medium")]
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            for item in res:
                sm = item["summary"]
                print(f"{item['path']} | {item['detected']} | {item['bytes']} B | risk={sm['overall_risk']} ({sm['total']} findings)")
        return 0
    if args.cmd == "baseline":
        bl = create_baseline(args.folder)
        Path(args.output).write_text(json.dumps(bl, indent=2), encoding="utf-8")
        print(f"Baseline saved to {args.output} ({len(bl['files'])} files)")
        return 0
    if args.cmd == "verify":
        bl = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
        res = verify_baseline(args.folder, bl)
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1
    if args.cmd == "compare":
        pa, pb = Path(args.file_a), Path(args.file_b)
        res = compare_files(pa.read_bytes(), pa.name, pb.read_bytes(), pb.name)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            bd = res["byte_diff"]
            print(f"Comparing {pa.name} vs {pb.name}")
            print(f"Identical: {bd['identical']} | Differing bytes: {bd['total_differing_bytes']} | Size delta: {bd['size_delta']} B")
            for m in res["metadata_diff"]:
                print(f"  {m['field']}: {m['a']} vs {m['b']}")
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
