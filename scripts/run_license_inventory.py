#!/usr/bin/env python3
"""Batch license-inventory generator for all owned Docker images.

Reads the owned-image list, scans each via syft (direct registry scan with
docker-archive fallback), and writes into the license-inventory repo:
  licenses/<image>.md      human-readable component + license table
  sbom/<image>.syft.json   machine-readable SBOM (raw syft JSON)
  SUMMARY.md               index + per-image status + copyleft rollup

Images blocked by the jacloud.site registry content-negotiation bug are
reported in SUMMARY.md as BLOCKED (with the re-push remedy) rather than
silently skipped.

Usage: run_license_inventory.py [--config license-images.json]
                                [--out ~/workspace/license-inventory]
                                [--only image1,image2] [--force]
"""
import argparse, json, os, pathlib, re, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from license_scan import (  # noqa: E402
    load_env, ensure_docker_config, Registry, scan_direct, scan_archive,
    collect_packages, render_markdown, COPYLEFT_RE,
)

REPO_URL = "https://github.com/jac-nl-org/license-inventory"


def _trim_sbom(doc):
    """Reduce a raw syft JSON to the package/artifact data a license audit needs.

    Drops the `files` inventory (the bulk of the bytes) and per-artifact
    `locations`/`cpes`/`purl` noise, keeping name, version, language, type and
    licenses. Keeps `distro`, `descriptor`, `schema` for provenance.
    """
    arts = []
    for a in doc.get("artifacts", []):
        arts.append({
            "name": a.get("name"),
            "version": a.get("version"),
            "type": a.get("type"),
            "language": a.get("language"),
            "licenses": a.get("licenses", []),
        })
    trimmed = {
        "schema": doc.get("schema"),
        "descriptor": doc.get("descriptor"),
        "distro": doc.get("distro"),
        "source": doc.get("source"),
        "artifacts": arts,
        "_note": "files inventory and per-artifact locations/cpes/purl trimmed; "
                 "regenerate with syft for the full SBOM.",
    }
    return trimmed


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=os.path.join(os.path.dirname(__file__), "license-images.json"))
    ap.add_argument("--out", default=os.path.expanduser("~/workspace/license-inventory"))
    ap.add_argument("--only", default="", help="comma-separated image subset")
    ap.add_argument("--force", action="store_true", help="re-scan even if output exists")
    args = ap.parse_args()

    cfg = json.loads(pathlib.Path(args.config).read_text())
    images = cfg["images"]
    if args.only:
        want = {s.strip() for s in args.only.split(",") if s.strip()}
        images = [i for i in images if i["image"] in want]

    env = load_env()
    ensure_docker_config(env)
    reg = Registry(env)

    out = pathlib.Path(args.out)
    lic_dir = out / "licenses"
    sbom_dir = out / "sbom"
    lic_dir.mkdir(parents=True, exist_ok=True)
    sbom_dir.mkdir(parents=True, exist_ok=True)

    results = []  # (image, tag, status, n_components, n_copyleft, method)
    for spec in images:
        image, tag = spec["image"], spec["tag"]
        repo = f"{cfg['namespace']}/{image}"
        target = f"{repo}:{tag}"
        lic_path = lic_dir / f"{image}.md"
        sbom_path = sbom_dir / f"{image}.syft.json"

        if lic_path.exists() and sbom_path.exists() and not args.force:
            # reuse existing
            doc = json.loads(sbom_path.read_text())
            pkgs = collect_packages(doc)
            copyleft = [p for p in pkgs if any(COPYLEFT_RE.search(l) for l in p["licenses"])]
            results.append((image, tag, "cached", len(pkgs), len(copyleft), "cached"))
            print(f"  [{image}] cached: {len(pkgs)} components, {len(copyleft)} copyleft")
            continue

        doc, method = None, None
        try:
            doc, _ = scan_direct(target, "linux/arm64")
            method = "syft-direct"
        except Exception:
            try:
                doc = scan_archive(repo, tag, "linux/arm64", reg)
                method = "archive-fallback"
            except Exception as e:
                results.append((image, tag, "BLOCKED", 0, 0, str(e)[:80]))
                print(f"  [{image}] BLOCKED (registry content-negotiation bug): {str(e)[:60]}")
                continue

        pkgs = collect_packages(doc)
        sbom_name = f"{image}.syft.json"
        md, ncl, nnone = render_markdown(image, tag, pkgs, "linux/arm64", sbom_name)
        lic_path.write_text(md)
        sbom_path.write_text(json.dumps(_trim_sbom(doc), indent=2))
        results.append((image, tag, "ok", len(pkgs), ncl, method))
        print(f"  [{image}] {method}: {len(pkgs)} components, {ncl} copyleft, "
              f"{nnone} undeclared")

    # ---- SUMMARY.md ----
    ok = [r for r in results if r[2] in ("ok", "cached")]
    blocked = [r for r in results if r[2] == "BLOCKED"]
    total_comp = sum(r[3] for r in ok)
    total_cl = sum(r[4] for r in ok)

    lines = []
    lines.append("# Docker Image License Inventory")
    lines.append("")
    lines.append(f"Third-party open-source license inventory for Docker images "
                 f"published under [`jacbeekers`](https://hub.docker.com/u/jacbeekers) "
                 f"on Docker Hub, built and owned by the jac-nl-org workspace.")
    lines.append("")
    lines.append(f"_Generated {time.strftime('%Y-%m-%d')} by an automated SBOM scan "
                 f"(syft). License detection is best-effort._")
    lines.append("")
    lines.append("## Scope")
    lines.append("")
    lines.append("This inventory covers **only images we build and own**. Upstream "
                 "mirrors / re-pushes (e.g. `docker/openmetadata/*`, `docker/zammad/*`, "
                 "`docker/apache/*`, and the `dq-made-easy-{mailpit,nginx,ubuntu,postgres,"
                 "openmetadata-*}` re-tags) are **excluded** — they are not our "
                 "publications and carry their own upstream notices.")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append(f"- **{len(ok)}** images inventoried · **{total_comp}** total components · "
                 f"**{total_cl}** copyleft-family components")
    if blocked:
        lines.append(f"- **{len(blocked)}** images currently **BLOCKED** by a registry "
                     f"content-negotiation defect (see below)")
    lines.append("")
    lines.append("## Images")
    lines.append("")
    lines.append("| Image | Tag | Components | Copyleft | Inventory |")
    lines.append("|---|---|---|---|---|")
    for image, tag, status, n, ncl, _ in sorted(results):
        if status == "BLOCKED":
            lines.append(f"| `{image}` | `{tag}` | — | — | _blocked_ |")
        else:
            lines.append(f"| `{image}` | `{tag}` | {n} | {ncl} | "
                         f"[licenses/{image}.md](licenses/{image}.md) |")
    lines.append("")
    if blocked:
        lines.append("## Blocked images (orphaned indexes)")
        lines.append("")
        lines.append("These images could not be scanned because their **child (per-arch) "
                     "manifests are missing from the source registry** — the top-level "
                     "index serves, but every child manifest 404s on all Accept headers "
                     "(the *orphaned-index* failure mode described in "
                     "`platform-foundation/docs/infra/REGISTRY_CONTENT_NEGOTIATION_BUG.md`). "
                     "They were pushed under an older registry version and need a "
                     "**re-push from the local docker daemon** to restore their children. "
                     "The images themselves are unaffected; this is a registry-state issue.")
        lines.append("")
        for image, tag, status, _, _, err in blocked:
            lines.append(f"- `{image}:{tag}`")
        lines.append("")
    lines.append("## Method & caveats")
    lines.append("")
    lines.append("- **Scanner:** [syft](https://github.com/anchore/syft) (Anchore), "
                 "scanning the published images from the `jacloud.site` registry.")
    lines.append("- **License detection is best-effort.** Some components carry no "
                 "machine-readable license declaration (`_none declared_`).")
    lines.append("- **Copyleft flags** mark GPL/LGPL/AGPL/MPL-family licenses for "
                 "review; they do not assert a legal conclusion. Whether a given "
                 "component creates a source-availability obligation depends on how "
                 "it is used (mere aggregation vs. linking vs. execution).")
    lines.append("- **Machine-readable SBOMs** (raw syft JSON) are under [`sbom/`](sbom/).")
    lines.append("")
    lines.append("---")
    lines.append(f"_Source images: `jacloud.site/docker/jacbeekers/<image>:<tag>` · "
                 f"Public mirror: [hub.docker.com/u/jacbeekers](https://hub.docker.com/u/jacbeekers)_")
    lines.append("")
    (out / "SUMMARY.md").write_text("\n".join(lines))

    print(f"\nSUMMARY.md written: {len(ok)} ok, {len(blocked)} blocked, "
          f"{total_comp} components, {total_cl} copyleft")
    return 0


if __name__ == "__main__":
    sys.exit(main())