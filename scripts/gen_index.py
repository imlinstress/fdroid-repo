#!/usr/bin/env python3
"""Generate and sign an F-Droid compatible repository index (index-v1.jar + index.jar).

Reads APKs from fdroid/repo/, extracts their manifest/signature info, writes
index-v1.json and index.xml, packs each into a JAR and signs both with the
repository signing key using apksigner (v1 JAR signature).
"""
import binascii
import hashlib
import json
import os
import subprocess
import sys
import time
import zipfile
from xml.dom.minidom import Document

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_DIR = os.path.join(ROOT, "fdroid", "repo")
REPO_URL = "https://imlinstress.github.io/fdroid-repo/fdroid/repo"
KEYSTORE = os.environ.get(
    "FDROID_REPO_KEYSTORE",
    "/data/data/com.termux/files/home/pdfreader-clean/keystore/fdroid-repo.jks",
)
KS_ALIAS = os.environ.get("FDROID_REPO_ALIAS", "fdroidrepo")
KS_PASS = os.environ.get("FDROID_REPO_PASS", "fdroidrepo123")
APKSIGNER = os.environ.get("APKSIGNER", "/data/data/com.termux/files/usr/bin/apksigner")
AAPT = os.environ.get("AAPT", "/data/data/com.termux/files/usr/bin/aapt")

APP_NAME = "Open PDF Reader"
APP_ID = "org.opensource.pdfreader"
SUMMARY = "Clean-room, open-source PDF viewer with a full reader menu"
DESCRIPTION = """Open PDF Reader is a clean-room, permissively licensed PDF viewer
for Android, written from scratch with no code or assets taken from proprietary
PDF readers.

Features:
* Open PDFs from the file picker, ACTION_VIEW or ACTION_SEND
* Continuous, single-page and two-page layouts; pan, fling, pinch-to-zoom
* Double tap to fit a page's text width to the display
* Full "More options" menu: full screen, night mode, theme (System/Light/Dark),
  go to page, page thumbnails, find in document, contents/outline, bookmarks,
  read page aloud, print, share PDF, PDF to CSV, open PDF, licenses and about
* No network access, no ads, no analytics, no account

Page rendering uses Android's system PdfRenderer. App code is MIT licensed.
Third-party libraries (PDFBox-Android, Bouncy Castle) are permissively licensed
and listed in the app's Licenses dialog and in NOTICE in the source repository.

Source code and releases: https://github.com/imlinstress/open-pdf-reader"""
LICENSE = "MIT"
CATEGORIES = ["Reading", "Office"]
WEBSITE = "https://github.com/imlinstress/open-pdf-reader"
SOURCE_CODE = "https://github.com/imlinstress/open-pdf-reader"
ISSUE_TRACKER = "https://github.com/imlinstress/open-pdf-reader/issues"
CHANGELOG = "https://github.com/imlinstress/open-pdf-reader/blob/main/RELEASE_NOTES.md"


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def tlv(data, off=0):
    start = off
    tag = data[off]
    off += 1
    length = data[off]
    off += 1
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(data[off : off + n], "big")
        off += n
    end = off + length
    return tag, data[off:end], end, start


def children(data):
    out = []
    off = 0
    while off < len(data):
        tag, val, off, _ = tlv(data, off)
        out.append((tag, val))
    return out


def apk_signer_info(apk_path):
    """Return (sig, signer) the same way fdroidserver does."""
    with zipfile.ZipFile(apk_path) as z:
        cert_files = [
            n
            for n in z.namelist()
            if n.startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC"))
        ]
        if len(cert_files) != 1:
            raise RuntimeError("Expected exactly one v1 signature block in " + apk_path)
        pkcs7 = z.read(cert_files[0])
    _, content_info, _, _ = tlv(pkcs7)
    ci = children(content_info)
    assert ci[0][0] == 0x06 and ci[1][0] == 0xA0
    _, signed_data, _, _ = tlv(ci[1][1])
    certs_ctx = [v for t, v in children(signed_data) if t == 0xA0][0]
    _, _, end, _ = tlv(certs_ctx)
    cert_der = certs_ctx[:end]
    sig = hashlib.md5(binascii.hexlify(cert_der)).hexdigest()
    signer = hashlib.sha256(cert_der).hexdigest()
    return sig, signer


def badging(apk_path):
    import re
    out = subprocess.check_output([AAPT, "dump", "badging", apk_path], text=True)
    lines = out.splitlines()
    pkg = next(line for line in lines if line.startswith("package:"))
    def grab(key, text=pkg):
        m = re.search(key + r"[^']*'([^']*)'", text)
        return m.group(1) if m else None
    min_sdk = grab("sdkVersion")
    if min_sdk is None:
        min_line = next((l for l in lines if l.startswith("sdkVersion:")), "")
        min_sdk = grab("sdkVersion", min_line)
    target_sdk = grab("targetSdkVersion")
    if target_sdk is None:
        target_line = next((l for l in lines if l.startswith("targetSdkVersion:")), "")
        target_sdk = grab("targetSdkVersion", target_line)
    perms = []
    for line in lines:
        if line.startswith("uses-permission:"):
            m = re.search(r"name='([^']*)'(?: maxSdkVersion='(\d+)')?", line)
            if m:
                perms.append([m.group(1), int(m.group(2)) if m.group(2) else None])
    return {
        "packageName": grab("name"),
        "versionCode": int(grab("versionCode")),
        "versionName": grab("versionName"),
        "minSdkVersion": int(min_sdk),
        "targetSdkVersion": int(target_sdk),
        "uses-permission": perms,
    }


def sign_jar(jar_path, json_name):
    unsigned = jar_path + ".unsigned"
    with zipfile.ZipFile(unsigned, "w", zipfile.ZIP_DEFLATED) as z:
        z.write(os.path.join(REPO_DIR, json_name), json_name)
    os.replace(unsigned, jar_path)
    subprocess.check_call(
        [
            APKSIGNER, "sign",
            "--min-sdk-version", "23", "--max-sdk-version", "24",
            "--v1-signing-enabled", "true",
            "--v2-signing-enabled", "false",
            "--v3-signing-enabled", "false",
            "--v4-signing-enabled", "false",
            "--ks", KEYSTORE, "--ks-key-alias", KS_ALIAS,
            "--ks-pass", "pass:" + KS_PASS, "--key-pass", "pass:" + KS_PASS,
            jar_path,
        ],
        stdout=subprocess.DEVNULL,
    )
    subprocess.check_call(
        [APKSIGNER, "verify", "--min-sdk-version", "23", "--max-sdk-version", "24", jar_path],
        stdout=subprocess.DEVNULL,
    )


def main():
    now_ms = int(time.time() * 1000)
    now_sec = now_ms // 1000
    packages = []
    for name in sorted(os.listdir(REPO_DIR)):
        if not name.endswith(".apk"):
            continue
        path = os.path.join(REPO_DIR, name)
        mani = badging(path)
        if mani["packageName"] != APP_ID:
            raise RuntimeError("Unexpected package in repo: " + name)
        sig, signer = apk_signer_info(path)
        packages.append({
            "added": now_ms,
            "apkName": name,
            "hash": sha256_file(path),
            "hashType": "sha256",
            "minSdkVersion": mani["minSdkVersion"],
            "targetSdkVersion": mani["targetSdkVersion"],
            "packageName": APP_ID,
            "sig": sig,
            "signer": signer,
            "size": os.path.getsize(path),
            "uses-permission": mani["uses-permission"],
            "versionCode": mani["versionCode"],
            "versionName": mani["versionName"],
        })
    packages.sort(key=lambda p: p["versionCode"], reverse=True)
    if not packages:
        raise RuntimeError("No APKs found in " + REPO_DIR)
    latest = packages[0]

    index_v1 = {
        "repo": {
            "timestamp": now_ms,
            "version": 30000,
            "name": "imlinstress F-Droid Repo",
            "icon": "icon.png",
            "address": REPO_URL,
            "description": "Free and open-source Android apps built by imlinstress.",
        },
        "requests": {"install": [], "uninstall": []},
        "apps": [{
            "packageName": APP_ID,
            "name": APP_NAME,
            "summary": SUMMARY,
            "description": DESCRIPTION,
            "license": LICENSE,
            "categories": CATEGORIES,
            "webSite": WEBSITE,
            "sourceCode": SOURCE_CODE,
            "issueTracker": ISSUE_TRACKER,
            "changelog": CHANGELOG,
            "added": now_ms,
            "lastUpdated": now_ms,
            "suggestedVersionName": latest["versionName"],
            "suggestedVersionCode": str(latest["versionCode"]),
        }],
        "packages": {APP_ID: packages},
    }
    v1_path = os.path.join(REPO_DIR, "index-v1.json")
    with open(v1_path, "w", encoding="utf-8") as f:
        json.dump(index_v1, f, ensure_ascii=False, sort_keys=True)
    sign_jar(os.path.join(REPO_DIR, "index-v1.jar"), "index-v1.json")

    # Legacy v0 index.xml
    doc = Document()
    root = doc.createElement("fdroid")
    doc.appendChild(root)
    repo = doc.createElement("repo")
    repo.setAttribute("name", index_v1["repo"]["name"])
    repo.setAttribute("icon", "icon.png")
    repo.setAttribute("timestamp", str(now_sec))
    repo.setAttribute("url", REPO_URL)
    repo.setAttribute("version", "1")
    root.appendChild(repo)
    desc = doc.createElement("description")
    desc.appendChild(doc.createTextNode(index_v1["repo"]["description"]))
    repo.appendChild(desc)
    app_el = doc.createElement("application")
    app_el.setAttribute("id", APP_ID)
    root.appendChild(app_el)
    for key, value in [
        ("id", APP_ID), ("name", APP_NAME), ("summary", SUMMARY),
        ("desc", DESCRIPTION), ("license", LICENSE),
        ("categories", ",".join(CATEGORIES)), ("web", WEBSITE),
        ("source", SOURCE_CODE), ("tracker", ISSUE_TRACKER),
        ("changelog", CHANGELOG), ("marketversion", latest["versionName"]),
        ("marketvercode", str(latest["versionCode"])),
    ]:
        el = doc.createElement(key)
        el.appendChild(doc.createTextNode(value))
        app_el.appendChild(el)
    for p in packages:
        pel = doc.createElement("package")
        app_el.appendChild(pel)
        for key, value in [
            ("version", p["versionName"]), ("versioncode", str(p["versionCode"])),
            ("apkname", p["apkName"]), ("size", str(p["size"])),
            ("sdkver", str(p["minSdkVersion"])),
            ("targetSdkVersion", str(p["targetSdkVersion"])), ("sig", p["sig"]),
            ("signer", p["signer"]),
        ]:
            el = doc.createElement(key)
            el.appendChild(doc.createTextNode(value))
            pel.appendChild(el)
        h = doc.createElement("hash")
        h.setAttribute("type", "sha256")
        h.appendChild(doc.createTextNode(p["hash"]))
        pel.appendChild(h)
        perms = doc.createElement("permissions")
        perms.appendChild(doc.createTextNode(",".join(
            sorted(x[0].replace("android.permission.", "") for x in p["uses-permission"])
        )))
        pel.appendChild(perms)
    xml_path = os.path.join(REPO_DIR, "index.xml")
    with open(xml_path, "w", encoding="utf-8") as f:
        doc.writexml(f, encoding="utf-8")
    sign_jar(os.path.join(REPO_DIR, "index.jar"), "index.xml")

    fp = subprocess.check_output(
        [
            APKSIGNER, "verify", "--min-sdk-version", "23", "--max-sdk-version", "24",
            "--print-certs", os.path.join(REPO_DIR, "index-v1.jar"),
        ],
        text=True,
    )
    print(fp.strip())
    print("Latest: %s %s (versionCode %d), %d package(s)" % (
        APP_NAME, latest["versionName"], latest["versionCode"], len(packages)))


if __name__ == "__main__":
    main()
