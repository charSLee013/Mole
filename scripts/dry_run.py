#!/usr/bin/env python3
"""
Mole clean dry-run inspector (no deletion)

Behavior (no flags; does the work by default)
- Parses `bin/clean.sh` for `safe_clean` targets.
- Expands globs and prints existing paths with size estimates.
- Adds deep-clean extras (non-cookie browser caches, system update leftovers, common app caches).
- Respects Mole whitelist from ~/.config/mole/whitelist (or built-ins).

Usage
  python3 scripts/dry_run.py
"""

from __future__ import annotations
import argparse
import os
import re
import shlex
import subprocess
import sys
from dataclasses import dataclass
from glob import glob
from pathlib import Path
from typing import Iterable, List, Tuple, Dict


REPO_ROOT = Path(__file__).resolve().parents[1]
CLEAN_SH = REPO_ROOT / "bin" / "clean.sh"
WHITELIST_FILE = Path(os.environ.get("HOME", str(Path.home()))) / \
    ".config/mole/whitelist"

# Defaults mirror lib/whitelist_manager.sh DEFAULT_WHITELIST_PATTERNS
DEFAULT_WHITELIST = [
    "$HOME/Library/Caches/ms-playwright*",
    "$HOME/.cache/huggingface*",
    "$HOME/.m2/repository/*",
    "$HOME/.ollama/models/*",
    "$HOME/Library/Caches/com.nssurge.surge-mac/*",
    "$HOME/Library/Application Support/com.nssurge.surge-mac/*",
]

# Domains to protect when inspecting Service Worker CacheStorage (kept by clean.sh)
PROTECTED_SW_DOMAINS = [
    "capcut.com",
    "photopea.com",
    "pixlr.com",
]


@dataclass
class SafeCleanCall:
    label: str
    patterns: List[str]
    line_no: int


def load_whitelist(home: Path) -> List[str]:
    if WHITELIST_FILE.exists():
        lines: List[str] = []
        for raw in WHITELIST_FILE.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            lines.append(s)
        return [expand_home(p, home) for p in uniq_preserve(lines)]
    return [expand_home(p, home) for p in DEFAULT_WHITELIST]


def uniq_preserve(seq: Iterable[str]) -> List[str]:
    seen = set()
    out = []
    for x in seq:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def expand_home(p: str, home: Path) -> str:
    p = p.replace("$HOME", str(home))
    return os.path.expanduser(p)


def parse_safe_clean_calls(text: str) -> List[SafeCleanCall]:
    calls: List[SafeCleanCall] = []
    # Simple line-oriented parse: lines that contain `safe_clean` and are not commented out.
    for i, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "safe_clean" not in line:
            continue
        # Skip function definition or unrelated mentions
        if line.startswith("safe_clean()"):
            continue
        # crude guard: don't parse assignments or comments with safe_clean
        if line.startswith("local "):
            pass
        # Extract invocation part after `safe_clean `
        m = re.search(r"\bsafe_clean\b(.*)$", line)
        if not m:
            continue
        arg_str = m.group(1).strip()
        # Remove trailing comments
        arg_str = re.sub(r"\s+#.*$", "", arg_str)
        try:
            tokens = shlex.split(arg_str, posix=True)
        except ValueError:
            # Skip unparseable lines (continued lines, etc.)
            continue
        if not tokens:
            continue
        # safe_clean semantics: last token is label; preceding are targets
        label = tokens[-1]
        patterns = tokens[:-1] if len(tokens) > 1 else []
        if not patterns:
            continue
        calls.append(SafeCleanCall(label=label, patterns=patterns, line_no=i))
    return calls


def is_whitelisted(path: str, whitelist: List[str]) -> bool:
    for w in whitelist:
        if w.endswith("*"):
            base = w[:-1]
            # exact dir prefix match
            if path.startswith(base):
                return True
        else:
            if path == w:
                return True
    return False


def du_size_kb(path: str) -> int:
    try:
        cp = subprocess.run(["du", "-sk", path], check=False, capture_output=True, text=True)
        if cp.returncode == 0 and cp.stdout.strip():
            first = cp.stdout.strip().split()[0]
            return int(first)
    except Exception:
        pass
    # fallback: simple walk (logical size)
    total = 0
    p = Path(path)
    if p.is_file():
        try:
            return int(p.stat().st_size // 1024)
        except Exception:
            return 0
    if not p.exists():
        return 0
    for root, _dirs, files in os.walk(path, onerror=lambda e: None):
        for f in files:
            fp = os.path.join(root, f)
            try:
                total += os.path.getsize(fp)
            except Exception:
                pass
    return int(total // 1024)


def human_bytes(kb: int) -> str:
    b = kb * 1024
    if b >= 1024 ** 3:
        return f"{b / (1024 ** 3):.2f}GB"
    if b >= 1024 ** 2:
        return f"{b / (1024 ** 2):.1f}MB"
    if b >= 1024:
        return f"{b / 1024:.0f}KB"
    return f"{b}B"


def classify_category(label: str, path: str) -> str:
    p = path.lower()
    l = label.lower()
    if any(k in p for k in ["google/chrome", "bravesoftware", "microsoft edge", "firefox", "vivaldi", "opera", "arc/user data", "safari", "webkit"]):
        return "Browsers"
    if "/library/caches/com.apple" in p or "saved application state" in p or "icloud" in p:
        return "System Caches"
    if any(k in p for k in ["dropbox", "googledrive", "onedrive", "box/desktop", "netdisk", "teambitiondisk"]):
        return "Cloud Storage"
    if any(k in p for k in [".npm", "/pip/", "go-build", "/go/pkg/mod", ".cargo/registry", "homebrew", "docker"]):
        return "Dev Tools"
    if any(k in p for k in ["containers/", "/data/library/caches/"]):
        return "Sandboxed Caches"
    if any(k in p for k in ["slack", "discord", "zoom", "spotify", "teams", "wechat", "telegram", "whatsapp", "skype"]):
        return "App Caches"
    if any(k in l for k in ["trash", "logs", "crash"]):
        return "User"
    return "Other"


def remove_path(path: str) -> None:
    try:
        if os.path.islink(path) or os.path.isfile(path):
            os.unlink(path)
            return
    except Exception:
        pass
    # dir or fallback
    import shutil
    shutil.rmtree(path, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Mole dry-run summary (add --yes to actually clean)")
    parser.add_argument("--yes", action="store_true", help="perform cleanup (not just dry-run)")
    args = parser.parse_args()

    if not CLEAN_SH.exists():
        print(f"clean script not found: {CLEAN_SH}", file=sys.stderr)
        return 2

    text = CLEAN_SH.read_text(encoding="utf-8", errors="ignore")
    calls = parse_safe_clean_calls(text)
    home = Path(os.environ.get("HOME", str(Path.home()))).expanduser()
    whitelist = load_whitelist(home)

    # Collect targets
    targets: List[Dict[str, object]] = []

    # From safe_clean calls
    for c in calls:
        for pat in c.patterns:
            for m in sorted(set(glob(expand_home(pat, home)))):
                targets.append({
                    "category": classify_category(c.label, m),
                    "label": c.label,
                    "path": m,
                })

    # Browser extras
    for label, path in list_dynamic_browser_targets(home):
        targets.append({
            "category": "Browsers",
            "label": label,
            "path": path,
        })

    # System update leftovers
    for label, path in list_system_update_leftovers():
        targets.append({
            "category": "System Update",
            "label": label,
            "path": path,
        })

    # Deduplicate paths
    seen = set()
    uniq_targets: List[Dict[str, object]] = []
    for t in targets:
        p = t["path"]
        if p in seen:
            continue
        seen.add(p)  # type: ignore[arg-type]
        uniq_targets.append(t)

    # Compute sizes, filter whitelist
    cat_items: Dict[str, int] = {}
    cat_kb: Dict[str, int] = {}
    to_clean: List[Dict[str, object]] = []
    total_kb = 0
    for t in uniq_targets:
        path = str(t["path"])  # type: ignore[index]
        wl = is_whitelisted(path, whitelist)
        kb = 0 if wl else du_size_kb(path)
        cat = str(t["category"])  # type: ignore[index]
        if not wl and kb > 0:
            cat_items[cat] = cat_items.get(cat, 0) + 1
            cat_kb[cat] = cat_kb.get(cat, 0) + kb
            total_kb += kb
            t["size_kb"] = kb
            to_clean.append(t)

    # Summary output (compact)
    print("Summary (dry-run):")
    for cat, _ in sorted(cat_kb.items(), key=lambda x: x[1], reverse=True):
        print(f"- {cat}: {cat_items.get(cat,0)} items | {human_bytes(cat_kb[cat])}")
    print(f"Total: {len(to_clean)} items | {human_bytes(total_kb)}")

    # Execute cleanup when requested
    if args.yes:
        cleaned_kb = 0
        cleaned = 0
        failed = 0
        for t in to_clean:
            path = str(t["path"])  # type: ignore[index]
            kb = int(t.get("size_kb", 0))
            try:
                remove_path(path)
                cleaned += 1
                cleaned_kb += kb
            except Exception:
                failed += 1
        print(f"Cleaned: {cleaned} ok, {failed} failed | Reclaimed {human_bytes(cleaned_kb)}")
    else:
        print("(add --yes to perform cleanup)")
    return 0


# -----------------------
# Helpers: Browsers/System
# -----------------------

def list_dynamic_browser_targets(home: Path) -> List[Tuple[str, str]]:
    """Return [(label, absolute_path)] for dynamic browser targets not covered by simple safe_clean.

    Includes:
    - Chromium family Service Worker CacheStorage entries (Chrome/Edge/Brave/Arc)
    - Chromium profile-level "Code Cache" and "Cache" directories
    """
    out: List[Tuple[str, str]] = []
    bases = [
        ("Chrome", home / "Library/Application Support/Google/Chrome"),
        ("Edge", home / "Library/Application Support/Microsoft Edge"),
        ("Brave", home / "Library/Application Support/BraveSoftware/Brave-Browser"),
        ("Arc", home / "Library/Application Support/Arc/User Data"),
    ]

    for browser, base in bases:
        if not base.exists():
            continue
        # Profiles: Default, Profile */Guest Profile/etc.
        profiles = [p for p in base.iterdir() if p.is_dir()]
        for prof in profiles:
            prof_name = prof.name
            # Code Cache
            cc = prof / "Code Cache"
            if cc.exists():
                out.append((f"{browser} ({prof_name}) Code Cache", str(cc)))
            # Cache
            pcache = prof / "Cache"
            if pcache.exists():
                out.append((f"{browser} ({prof_name}) Cache", str(pcache)))

        # Service Worker CacheStorage (any profile path under base)
        for cache_path in find_cache_storage_paths(base):
            # enumerate two-level deep dirs as clean.sh does
            for target in iter_depth_two_dirs(cache_path):
                domain = extract_domain(Path(target).name)
                if domain and any(domain.endswith(d) for d in PROTECTED_SW_DOMAINS):
                    # protected – still show but will be kept by Mole; we output for awareness
                    out.append((f"{browser} SW CacheStorage (protected {domain})", target))
                else:
                    out.append((f"{browser} SW CacheStorage", target))
    return out


def find_cache_storage_paths(base: Path) -> List[str]:
    """Find paths that look like */Service Worker/*/CacheStorage under base."""
    found: List[str] = []
    for root, dirs, _files in os.walk(base):
        # quick filter to avoid deep recursion when not needed
        if "Service Worker" not in root:
            continue
        for d in dirs:
            if d == "CacheStorage":
                found.append(os.path.join(root, d))
    return found


def iter_depth_two_dirs(path: str) -> Iterable[str]:
    """Yield directories at depth <= 2 under path (similar to `find -type d -depth 2`)."""
    p = Path(path)
    if not p.exists():
        return []
    results: List[str] = []
    for child in p.iterdir():
        if child.is_dir():
            results.append(str(child))
            # one more level
            for g in child.iterdir():
                if g.is_dir():
                    results.append(str(g))
    return results


def extract_domain(name: str) -> str:
    m = re.search(r"[A-Za-z0-9][-A-Za-z0-9]*\.[A-Za-z]{2,}$", name)
    return m.group(0) if m else ""


def list_system_update_leftovers() -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    # /Library/Updates
    p = Path("/Library/Updates")
    if p.exists():
        for child in p.iterdir():
            out.append(("/Library/Updates", str(child)))

    # Installer sandboxes
    for sb in glob("/Library/InstallerSandboxes.*"):
        out.append(("Installer sandbox", sb))

    # macOS Install Data at root
    mid = Path("/macOS Install Data")
    if mid.exists():
        out.append(("macOS Install Data", str(mid)))

    # SoftwareUpdate caches under /private/var/folders/**/com.apple.SoftwareUpdate
    try:
        cp = subprocess.run(
            ["/usr/bin/find", "/private/var/folders", "-maxdepth", "5", "-type", "d", "-name", "com.apple.SoftwareUpdate"],
            check=False, capture_output=True, text=True,
        )
        for line in cp.stdout.splitlines():
            line = line.strip()
            if line:
                out.append(("SoftwareUpdate cache", line))
    except Exception:
        pass
    return out


if __name__ == "__main__":
    raise SystemExit(main())
