import os
import shutil
import subprocess
import tempfile
from pathlib import Path


def scan_defender(data, timeout=15):
    """Scan bytes using Windows Defender MpCmdRun.exe with -DisableRemediation (read-only)."""
    if os.name != "nt":
        return {"available": False, "reason": "Windows only"}
    pf = os.environ.get("ProgramFiles", r"C:\Program Files")
    exe = Path(pf) / "Windows Defender" / "MpCmdRun.exe"
    if not exe.exists():
        return {"available": False, "reason": "MpCmdRun.exe not found"}

    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tf:
        tf.write(data)
        tmp = Path(tf.name)
    try:
        proc = subprocess.run(
            [str(exe), "-Scan", "-ScanType", "3", "-File", str(tmp), "-DisableRemediation"],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        out = (proc.stdout + "\n" + proc.stderr).strip()
        if proc.returncode == 0:
            return {"available": True, "infected": False, "status": "Clean"}
        if proc.returncode == 2:
            return {"available": True, "infected": True, "status": "Threat detected", "detail": out[:300]}
        return {"available": True, "infected": False, "status": f"Exit {proc.returncode}", "detail": out[:200]}
    except subprocess.TimeoutExpired:
        return {"available": True, "infected": False, "status": "Timed out"}
    except Exception as exc:
        return {"available": False, "reason": str(exc)[:150]}
    finally:
        tmp.unlink(missing_ok=True)


def scan_clamav(data, timeout=15):
    """Scan bytes using local ClamAV (pyclamd daemon or clamscan CLI)."""
    try:
        import pyclamd  # type: ignore
        cd = pyclamd.ClamdAgnostic()
        if cd.ping():
            res = cd.scan_stream(data)
            if res is None:
                return {"available": True, "infected": False, "status": "Clean"}
            return {"available": True, "infected": True, "status": "Threat detected", "detail": str(res)[:300]}
    except Exception:
        pass

    clam = shutil.which("clamscan")
    if not clam:
        return {"available": False, "reason": "ClamAV not installed"}

    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tf:
        tf.write(data)
        tmp = Path(tf.name)
    try:
        proc = subprocess.run(
            [clam, "--no-summary", str(tmp)],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        out = (proc.stdout + "\n" + proc.stderr).strip()
        if proc.returncode == 0:
            return {"available": True, "infected": False, "status": "Clean"}
        if proc.returncode == 1:
            return {"available": True, "infected": True, "status": "Threat detected", "detail": out[:300]}
        return {"available": True, "infected": False, "status": f"Exit {proc.returncode}", "detail": out[:200]}
    except subprocess.TimeoutExpired:
        return {"available": True, "infected": False, "status": "Timed out"}
    except Exception as exc:
        return {"available": False, "reason": str(exc)[:150]}
    finally:
        tmp.unlink(missing_ok=True)


def scan_all(data):
    """Run all available local antivirus engines and return a combined summary."""
    defender = scan_defender(data)
    clamav = scan_clamav(data)
    infected = bool(defender.get("infected") or clamav.get("infected"))
    return {
        "infected": infected,
        "defender": defender,
        "clamav": clamav,
    }
