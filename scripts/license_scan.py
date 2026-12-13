#!/usr/bin/env python3
"""Generate a license inventory for one owned Docker image.

Strategy (in order):
  1. syft direct registry scan against jacloud.site (needs the registry to
     cooperate on child-manifest fetch — the known content-negotiation bug).
  2. Fallback: fetch index -> child manifest -> config + layer blobs, assemble
     a docker-archive tarball, and scan that. Works when (1) 404s.

Outputs:
  licenses/<image>.md        human-readable component + license table
  sbom/<image>.syft.json     machine-readable syft JSON (raw evidence)

Usage: license_scan.py <image> <tag> [--platform linux/arm64] [--out DIR]
"""
import argparse, base64, io, json, os, pathlib, re, subprocess, sys, tarfile, time, urllib.request

REG = "https://jacloud.site"
SYFT = os.environ.get("SYFT_BIN", "/tmp/syft")
ENV_FILE = os.environ.get("ENV_FILE",
    os.path.expanduser("~/workspace/platform-foundation/.env.dev.local"))
DOCKER_CONFIG = os.environ.get("SYFT_DOCKER_CONFIG", "/tmp/syft-docker-config")

ACC_INDEX = [
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
]

# Copyleft / weak-copyleft / file-level copyleft families that warrant a
# source-availability note. Anything matching these gets flagged.
COPYLEFT_RE = re.compile(
    r"GPL|LGPL|AGPL|MPL|SSPL|OSL|CPAL|EUPL|Watcom|Ruby|Sleepycat|"
    r"SMAIL|DONT-CHANGE|AFFERO|CC-BY-SA", re.I)


def load_env():
    env = {}
    for line in pathlib.Path(ENV_FILE).read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip().strip('"').strip("'")
    return env


class Registry:
    def __init__(self, env):
        self.user = env["DOCKER_REGISTRY_USERNAME"]
        self.pw = env["DOCKER_REGISTRY_PASSWORD"]
        self.cred = base64.b64encode(f"{self.user}:{self.pw}".encode()).decode()

    def get(self, url, accept=None, raw=False, retries=3):
        last = None
        for attempt in range(retries):
            h = {"Authorization": f"Basic {self.cred}"}
            if accept:
                h["Accept"] = accept
            try:
                r = urllib.request.urlopen(
                    urllib.request.Request(url, headers=h), timeout=180)
                return r.read() if raw else json.load(r)
            except urllib.error.HTTPError as e:
                last = e
                if e.code in (429, 500, 502, 503, 504):
                    time.sleep(2 * (attempt + 1))
                    continue
                raise
        raise last

    def get_manifest(self, repo, ref):
        """Fetch a manifest, trying each mediaType (registry negotiation bug)."""
        last = None
        for acc in ACC_INDEX:
            try:
                return self.get(f"{REG}/v2/{repo}/manifests/{ref}", acc)
            except urllib.error.HTTPError as e:
                last = e
        raise last

    def build_archive(self, repo, tag, out_tar, platform):
        """Fetch index -> child (by platform) -> config + layers -> docker-archive."""
        m = self.get_manifest(repo, tag)
        if "manifests" in m:
            os_, arch = (platform.split("/") + ["linux", "arm64"])[:2] if platform else ("linux", "arm64")
            child = next((c for c in m["manifests"]
                          if c.get("platform", {}).get("os") == os_
                          and c.get("platform", {}).get("architecture") == arch),
                         m["manifests"][0])
            cm = self.get_manifest(repo, child["digest"])
        else:
            cm = m
        cfg = json.loads(self.get(f"{REG}/v2/{repo}/blobs/{cm['config']['digest']}", raw=True))
        layers = [self.get(f"{REG}/v2/{repo}/blobs/{l['digest']}", raw=True)
                  for l in cm.get("layers", [])]
        with tarfile.open(out_tar, "w") as tar:
            def add(name, data):
                ti = tarfile.TarInfo(name); ti.size = len(data)
                tar.addfile(ti, io.BytesIO(data))
            manifest = [{"Config": "config.json", "RepoTags": [f"{repo}:{tag}"],
                         "Layers": [f"{i}.tar" for i in range(len(layers))]}]
            add("manifest.json", json.dumps(manifest).encode())
            add("config.json", json.dumps(cfg).encode())
            for i, data in enumerate(layers):
                add(f"{i}.tar", data)
        return len(layers)


def ensure_docker_config(env):
    """Write a minimal docker config.json with jacloud.site creds for syft."""
    cfg = pathlib.Path(DOCKER_CONFIG)
    cfg.mkdir(parents=True, exist_ok=True)
    auth = base64.b64encode(
        f"{env['DOCKER_REGISTRY_USERNAME']}:{env['DOCKER_REGISTRY_PASSWORD']}".encode()).decode()
    (cfg / "config.json").write_text(json.dumps(
        {"auths": {f"jacloud.site": {"auth": auth}}}, indent=2))
    return cfg


def scan_direct(registry_target, platform):
    """syft direct registry scan. Returns (parsed_json, stderr) or raises."""
    env = dict(os.environ, DOCKER_CONFIG=str(pathlib.Path(DOCKER_CONFIG)))
    cmd = [SYFT, "scan", f"registry:{registry_target}", "--platform", platform,
           "-o", "syft-json"]
    p = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=900)
    if p.returncode != 0 or not p.stdout.strip():
        raise RuntimeError(f"syft direct scan failed: {p.stderr[-300:]}")
    return json.loads(p.stdout), p.stderr


def scan_archive(repo, tag, platform, reg):
    """docker-archive fallback."""
    out_tar = f"/tmp/lic-{repo.split('/')[-1]}-{tag.replace('/', '_')}.tar"
    n = reg.build_archive(repo, tag, out_tar, platform)
    env = dict(os.environ, DOCKER_CONFIG=str(pathlib.Path(DOCKER_CONFIG)))
    p = subprocess.run([SYFT, "scan", f"docker-archive:{out_tar}", "-o", "syft-json"],
                       capture_output=True, text=True, env=env, timeout=900)
    if p.returncode != 0 or not p.stdout.strip():
        raise RuntimeError(f"syft archive scan failed: {p.stderr[-300:]}")
    try:
        os.unlink(out_tar)
    except OSError:
        pass
    return json.loads(p.stdout)


def collect_packages(doc):
    """Flatten syft artifacts into a deduped package list.

    Uses the normalized SPDX expression where available (cleaner than the raw
    license string), falling back to the raw value. Dedupes and sorts.
    """
    seen = {}
    for a in doc.get("artifacts", []):
        name = a.get("name", "?")
        ver = a.get("version", "?")
        lang = a.get("language") or a.get("type", "?")
        lics = set()
        for l in a.get("licenses", []) or []:
            expr = (l.get("spdxExpression") or "").strip()
            val = (l.get("value") or "").strip()
            chosen = expr if expr else val
            if chosen:
                lics.add(chosen)
        key = (name, ver)
        if key in seen:
            seen[key]["licenses"] = sorted(set(seen[key]["licenses"]) | lics)
        else:
            seen[key] = {"name": name, "version": ver, "language": lang,
                         "licenses": sorted(lics)}
    return sorted(seen.values(), key=lambda p: (p["name"], p["version"]))


def _fmt_licenses(lics, cap=6):
    """Format a license list, capping very long ones (some Debian packages
    legitimately carry many license strings)."""
    if not lics:
        return "_none declared_"
    lics = sorted(set(lics))
    if len(lics) <= cap:
        return ", ".join(lics)
    return ", ".join(lics[:cap]) + f" (+{len(lics) - cap} more)"


def render_markdown(image, tag, packages, platform, sbom_name):
    lines = []
    lines.append(f"# Third-Party Licenses — `{image}`")
    lines.append("")
    lines.append(f"Image: `{image}:{tag}`  ·  Platform: `{platform}`  ·  "
                 f"Components: {len(packages)}")
    lines.append("")
    lines.append("> Generated by an automated SBOM scan (syft) of the published "
                 "image. License detection is best-effort; some components may "
                 "carry no machine-readable license declaration. Verify before "
                 "relying on this for compliance.")
    lines.append("")
    # copyleft summary
    copyleft = [p for p in packages
                if any(COPYLEFT_RE.search(l) for l in p["licenses"])]
    nocol = [p for p in packages if not p["licenses"]]
    lines.append(f"**License summary:** {len(packages)} components · "
                 f"{len(copyleft)} with a copyleft-family license · "
                 f"{len(nocol)} with no declared license.")
    lines.append("")
    if copyleft:
        lines.append("### Copyleft-family components (review required)")
        lines.append("")
        lines.append("| Component | Version | License(s) |")
        lines.append("|---|---|---|")
        for p in copyleft:
            lines.append(f"| `{p['name']}` | {p['version']} | "
                         f"{', '.join(p['licenses'])} |")
        lines.append("")
        lines.append("> Copyleft licenses (GPL/LGPL/MPL/AGPL families) may impose "
                     "source-availability obligations when the image is distributed. "
                     "Corresponding source is generally available from the upstream "
                     "project referenced by each component.")
        lines.append("")
    lines.append("## All components")
    lines.append("")
    lines.append("| Component | Version | License(s) |")
    lines.append("|---|---|---|")
    for p in packages:
        lics = _fmt_licenses(p["licenses"])
        lines.append(f"| `{p['name']}` | {p['version']} | {lics} |")
    lines.append("")
    lines.append("---")
    lines.append(f"Machine-readable SBOM: [`{sbom_name}`](../sbom/{sbom_name})")
    lines.append("")
    return "\n".join(lines), len(copyleft), len(nocol)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("image")
    ap.add_argument("tag")
    ap.add_argument("--platform", default="linux/arm64")
    ap.add_argument("--out", default=os.path.expanduser("~/workspace/license-inventory"))
    args = ap.parse_args()

    env = load_env()
    ensure_docker_config(env)
    reg = Registry(env)
    repo = f"docker/jacbeekers/{args.image}"
    target = f"{repo}:{args.tag}"

    doc, method = None, None
    try:
        doc, _ = scan_direct(target, args.platform)
        method = "syft-direct"
    except Exception as e:
        print(f"  [{args.image}] direct scan failed ({e}); trying archive fallback",
              file=sys.stderr)
        try:
            doc = scan_archive(repo, args.tag, args.platform, reg)
            method = "archive-fallback"
        except Exception as e2:
            print(f"  [{args.image}] BOTH methods failed: {e2}", file=sys.stderr)
            return 2

    packages = collect_packages(doc)
    sbom_name = f"{args.image}.syft.json"
    md, ncl, nnone = render_markdown(args.image, args.tag, packages,
                                     args.platform, sbom_name)

    lic_dir = pathlib.Path(args.out) / "licenses"
    sbom_dir = pathlib.Path(args.out) / "sbom"
    lic_dir.mkdir(parents=True, exist_ok=True)
    sbom_dir.mkdir(parents=True, exist_ok=True)
    (lic_dir / f"{args.image}.md").write_text(md)
    (sbom_dir / sbom_name).write_text(json.dumps(doc, indent=2))
    print(f"  [{args.image}] {method}: {len(packages)} components, "
          f"{ncl} copyleft, {nnone} undeclared -> licenses/{args.image}.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())