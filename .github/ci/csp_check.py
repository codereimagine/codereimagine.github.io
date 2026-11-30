#!/usr/bin/env python3
"""CI guard: the inline <style> sha256 must match the CSP style-src hash, and the page
must carry no inline style attributes or scripts the strict policy would block."""
import base64, hashlib, pathlib, re, sys
html = pathlib.Path("index.html").read_text(encoding="utf-8")
blocks = re.findall(r"<style>([\s\S]*?)</style>", html)
if len(blocks) != 1:
    sys.exit(f"expected exactly one inline <style>, found {len(blocks)}")
digest = base64.b64encode(hashlib.sha256(blocks[0].encode()).digest()).decode()
csp = re.search(r"style-src 'sha256-([A-Za-z0-9+/=]+)'", html)
if not csp:
    sys.exit("no sha256 hash in CSP style-src")
if csp.group(1) != digest:
    sys.exit(f"CSP hash mismatch: index={csp.group(1)} computed={digest}")
if re.search(r'\sstyle="', html):
    sys.exit("inline style= attribute found; the CSP blocks it (use a class)")
if "<script" in html:
    sys.exit("<script> found; the CSP allows no scripts")
print("CSP sha256 OK:", digest)
