#!/usr/bin/env python3
"""Generate and sign an F-Droid compatible repository index (index-v1.jar + index.jar).

Reads APKs from fdroid/repo/ and app info from metadata/*.yml, extracts each
APK's manifest/signature/ABI info, writes index-v1.json and index.xml, packs
each into a JAR and signs both with the repository signing key using apksigner
(v1 JAR signature).
"""
import binascii
import hashlib
import json
import os
import re
import struct
import subprocess
import time
import zipfile
from xml.dom.minidom import Document

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_DIR = os.path.join(ROOT, "fdroid", "repo")
META_DIR = os.path.join(ROOT, "metadata")
REPO_URL = "https://imlinstress.github.io/fdroid-repo/fdroid/repo"
KEYSTORE = os.environ.get(
    "FDROID_REPO_KEYSTORE",
    "/data/data/com.termux/files/home/.signing-keys/fdroid-repo.jks",
)
KS_ALIAS = os.environ.get("FDROID_REPO_ALIAS", "fdroidrepo")
KS_PASS = os.environ.get("FDROID_REPO_PASS", "fdroidrepo123")
APKSIGNER = os.environ.get("APKSIGNER", "/data/data/com.termux/files/usr/bin/apksigner")
AAPT = os.environ.get("AAPT", "/data/data/com.termux/files/usr/bin/aapt")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_metadata(path):
    """Minimal parser for the flat subset of fdroiddata YAML used here."""
    meta = {"categories": [], "description": ""}
    with open(path, encoding="utf-8") as f:
        lines = f.read().splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = re.match(r"^([A-Za-z][A-Za-z0-9_]*):\s*(.*)$", line)
        if not m:
            continue
        key, val = m.group(1), m.group(2).strip()
        if val in ("|", "|-", ">", ">-"):
            block = []
            while i < len(lines) and (lines[i].startswith("  ") or not lines[i].strip()):
                block.append(lines[i][2:] if lines[i].startswith("  ") else "")
                i += 1
            body = "\n".join(block).rstrip() + "\n"
            if val.startswith(">"):
                body = " ".join(x.strip() for x in block if x.strip()) + "\n"
            meta[key.lower()] = body
        elif key == "Categories":
            items = []
            while i < len(lines) and lines[i].startswith("  - "):
                items.append(lines[i][4:].strip())
                i += 1
            meta["categories"] = items
        elif val:
            meta[key.lower()] = val
        else:
            # Skip nested structures (e.g. Builds:)
            while i < len(lines) and lines[i].startswith((" ", "\t")):
                i += 1
    return meta


def load_metadata():
    out = {}
    for name in sorted(os.listdir(META_DIR)):
        if name.endswith((".yml", ".yaml")):
            meta = parse_metadata(os.path.join(META_DIR, name))
            out[name.rsplit(".", 1)[0]] = meta
    return out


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


def lp(buf, off):
    """Read a uint32 length-prefixed field."""
    n = struct.unpack_from("<I", buf, off)[0]
    return buf[off + 4 : off + 4 + n], off + 4 + n


def cert_der_to_sig(cert_der):
    sig = hashlib.md5(binascii.hexlify(cert_der)).hexdigest()
    signer = hashlib.sha256(cert_der).hexdigest()
    return sig, signer


def v2_signer_cert(apk_path):
    """Extract the first X.509 cert DER from the APK Signature Scheme v2 block."""
    with open(apk_path, "rb") as f:
        data = f.read()
    magic = b"APK Sig Block 42"
    mp = data.rfind(magic)
    if mp < 0:
        raise RuntimeError("No APK Signing Block in " + apk_path)
    size = struct.unpack_from("<Q", data, mp - 8)[0]
    off = mp - size + 16
    while off + 12 <= mp - 8:
        plen = struct.unpack_from("<Q", data, off)[0]
        if plen < 4 or off + 8 + plen > mp - 8:
            break
        pid = struct.unpack_from("<I", data, off + 8)[0]
        val = data[off + 12 : off + 8 + plen]
        if pid == 0x7109871A:  # APK Signature Scheme v2
            signers, _ = lp(val, 0)
            wrapper, _ = lp(signers, 0)
            sdata, _ = lp(wrapper, 0)
            _, pos = lp(sdata, 0)  # digests
            certs, _ = lp(sdata, pos)
            cert, _ = lp(certs, 0)
            return cert
        off += 8 + plen
    raise RuntimeError("No v2 signer block in " + apk_path)


def apk_signer_info(apk_path):
    """Return (sig, signer) the same way fdroidserver does (v1 or v2 signatures)."""
    with zipfile.ZipFile(apk_path) as z:
        cert_files = [
            n
            for n in z.namelist()
            if n.startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC"))
        ]
        if len(cert_files) == 1:
            pkcs7 = z.read(cert_files[0])
            _, content_info, _, _ = tlv(pkcs7)
            ci = children(content_info)
            assert ci[0][0] == 0x06 and ci[1][0] == 0xA0
            _, signed_data, _, _ = tlv(ci[1][1])
            certs_ctx = [v for t, v in children(signed_data) if t == 0xA0][0]
            _, _, end, _ = tlv(certs_ctx)
            return cert_der_to_sig(certs_ctx[:end])
    return cert_der_to_sig(v2_signer_cert(apk_path))


def apk_abis(apk_path):
    with zipfile.ZipFile(apk_path) as z:
        abis = {
            n.split("/")[1]
            for n in z.namelist()
            if n.startswith("lib/") and len(n.split("/")) >= 3
        }
    return sorted(abis)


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
    label = next((l.split(":", 1)[1].strip().strip("'") for l in lines
                  if l.startswith("application-label:")), None)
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
        "minSdkVersion": int(min_sdk) if min_sdk else 1,
        "targetSdkVersion": int(target_sdk) if target_sdk else 1,
        "application-label": label,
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
    metadata = load_metadata()
    by_package = {}
    for name in sorted(os.listdir(REPO_DIR)):
        if not name.endswith(".apk"):
            continue
        path = os.path.join(REPO_DIR, name)
        mani = badging(path)
        sig, signer = apk_signer_info(path)
        entry = {
            "added": now_ms,
            "apkName": name,
            "hash": sha256_file(path),
            "hashType": "sha256",
            "minSdkVersion": mani["minSdkVersion"],
            "targetSdkVersion": mani["targetSdkVersion"],
            "packageName": mani["packageName"],
            "sig": sig,
            "signer": signer,
            "size": os.path.getsize(path),
            "uses-permission": mani["uses-permission"],
            "versionCode": mani["versionCode"],
            "versionName": mani["versionName"],
        }
        abis = apk_abis(path)
        if len(abis) == 1:
            entry["abi"] = abis[0]
        by_package.setdefault(mani["packageName"], []).append(entry)

    if not by_package:
        raise RuntimeError("No APKs found in " + REPO_DIR)
    for pkg, packages in by_package.items():
        packages.sort(key=lambda p: (p["versionCode"], p["apkName"]), reverse=True)
        keys = [(p["versionCode"], p.get("abi")) for p in packages]
        if len(set(keys)) != len(keys):
            raise RuntimeError("Duplicate versionCode/abi in " + pkg)

    apps = []
    for pkg in sorted(by_package):
        meta = metadata.get(pkg, {})
        latest = by_package[pkg][0]
        apps.append({
            "packageName": pkg,
            "name": meta.get("name") or meta.get("autoname") or latest.get("application-label") or pkg,
            "summary": meta.get("summary", "Android app by imlinstress"),
            "description": meta.get("description", "Android app by imlinstress.\n"),
            "license": meta.get("license", "Unknown"),
            "categories": meta.get("categories", []),
            "webSite": meta.get("website"),
            "sourceCode": meta.get("sourcecode"),
            "issueTracker": meta.get("issuetracker"),
            "changelog": meta.get("changelog"),
            "authorName": meta.get("authorname"),
            "added": now_ms,
            "lastUpdated": now_ms,
            "suggestedVersionName": latest["versionName"],
            "suggestedVersionCode": str(latest["versionCode"]),
        })
    apps = [{k: v for k, v in app.items() if v is not None} for app in apps]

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
        "apps": apps,
        "packages": by_package,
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

    xml_map = [
        ("id", "packageName"), ("name", "name"), ("summary", "summary"),
        ("desc", "description"), ("license", "license"),
        ("web", "webSite"), ("source", "sourceCode"),
        ("tracker", "issueTracker"), ("changelog", "changelog"),
        ("marketversion", "suggestedVersionName"),
        ("marketvercode", "suggestedVersionCode"),
    ]
    for app in apps:
        app_el = doc.createElement("application")
        app_el.setAttribute("id", app["packageName"])
        root.appendChild(app_el)
        for tag, key in xml_map:
            val = app.get(key)
            if val is None:
                continue
            el = doc.createElement(tag)
            el.appendChild(doc.createTextNode(str(val)))
            app_el.appendChild(el)
        if app.get("categories"):
            el = doc.createElement("categories")
            el.appendChild(doc.createTextNode(",".join(app["categories"])))
            app_el.appendChild(el)
        for p in by_package[app["packageName"]]:
            pel = doc.createElement("package")
            app_el.appendChild(pel)
            for key, value in [
                ("version", p["versionName"]), ("versioncode", str(p["versionCode"])),
                ("apkname", p["apkName"]), ("size", str(p["size"])),
                ("sdkver", str(p["minSdkVersion"])),
                ("targetSdkVersion", str(p["targetSdkVersion"])), ("sig", p["sig"]),
                ("signer", p["signer"]), ("abi", p.get("abi")),
            ]:
                if value is None:
                    continue
                el = doc.createElement(key)
                el.appendChild(doc.createTextNode(str(value)))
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
    print("Apps: %d, APKs: %d" % (len(apps), sum(len(v) for v in by_package.values())))
    for app in apps:
        print("  %-22s %-34s %s (vc %s)" % (
            app["name"], app["packageName"],
            app["suggestedVersionName"], app["suggestedVersionCode"]))


if __name__ == "__main__":
    main()
