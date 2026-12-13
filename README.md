# license-inventory

Third-party open-source **license inventory** for the Docker images published
under [`jacbeekers`](https://hub.docker.com/u/jacbeekers) on Docker Hub.

This repository exists so the (public) Docker Hub repository READMEs can
reference a stable, public list of third-party licenses — the source GitHub
repositories are private, so a link from Docker Hub to them would not resolve.

## What's here

- **[SUMMARY.md](SUMMARY.md)** — index of all inventoried images, component and
  copyleft counts, and the list of images currently blocked by a registry defect.
- **`licenses/<image>.md`** — per-image human-readable component + license table,
  with copyleft-family components called out for review.
- **`sbom/<image>.syft.json`** — machine-readable SBOM (syft JSON, trimmed to the
  package data a license audit needs).

## Scope

Only images **we build and own** are inventoried. Upstream mirrors and re-pushes
(e.g. `docker/openmetadata/*`, `docker/zammad/*`, `docker/apache/*`, and the
`dq-made-easy-{mailpit,nginx,ubuntu,postgres,openmetadata-*}` re-tags) are
**excluded** — they are not our publications and carry their own upstream notices.

## Method

Images are scanned with [syft](https://github.com/anchore/syft) (Anchore) from
the `jacloud.site` registry. License detection is **best-effort**: some
components carry no machine-readable license declaration, and some Debian
packages legitimately list many license strings. Copyleft flags mark
GPL/LGPL/AGPL/MPL-family licenses for review; they do not assert a legal
conclusion.

## Regenerating

The generator scripts live with the platform tooling
(`platform-foundation/scripts/`). To regenerate:

```bash
# scan a single image
python3 license_scan.py <image> <tag>

# scan all owned images (reads license-images.json)
python3 run_license_inventory.py
```

Images blocked by the `jacloud.site` registry content-negotiation bug
(see `platform-foundation/docs/infra/REGISTRY_CONTENT_NEGOTIATION_BUG.md`)
are reported in `SUMMARY.md` and become scannable after a re-push.

## License

This inventory repository itself is MIT (see [LICENSE](LICENSE)). The licenses
it describes belong to their respective upstream projects.