# Docker Image License Inventory

Third-party open-source license inventory for Docker images published under [`jacbeekers`](https://hub.docker.com/u/jacbeekers) on Docker Hub, built and owned by the jac-nl-org workspace.

_Generated 2026-12-13 by an automated SBOM scan (syft). License detection is best-effort._

## Scope

This inventory covers **only images we build and own**. Upstream mirrors / re-pushes (e.g. `docker/openmetadata/*`, `docker/zammad/*`, `docker/apache/*`, and the `dq-made-easy-{mailpit,nginx,ubuntu,postgres,openmetadata-*}` re-tags) are **excluded** — they are not our publications and carry their own upstream notices.

## Summary

- **28** images inventoried · **12510** total components · **5374** copyleft-family components
- **11** images currently **BLOCKED** by a registry content-negotiation defect (see below)

## Images

| Image | Tag | Components | Copyleft | Inventory |
|---|---|---|---|---|
| `dq-made-easy-api` | `latest` | 663 | 356 | [licenses/dq-made-easy-api.md](licenses/dq-made-easy-api.md) |
| `dq-made-easy-base` | `latest` | 565 | 310 | [licenses/dq-made-easy-base.md](licenses/dq-made-easy-base.md) |
| `dq-made-easy-db` | `latest` | 152 | 131 | [licenses/dq-made-easy-db.md](licenses/dq-made-easy-db.md) |
| `dq-made-easy-db-seed` | `latest` | 565 | 355 | [licenses/dq-made-easy-db-seed.md](licenses/dq-made-easy-db-seed.md) |
| `dq-made-easy-edge` | `latest` | 152 | 107 | [licenses/dq-made-easy-edge.md](licenses/dq-made-easy-edge.md) |
| `dq-made-easy-engine` | `latest` | 1000 | 361 | [licenses/dq-made-easy-engine.md](licenses/dq-made-easy-engine.md) |
| `dq-made-easy-kafka-consumer` | `latest` | 482 | 351 | [licenses/dq-made-easy-kafka-consumer.md](licenses/dq-made-easy-kafka-consumer.md) |
| `dq-made-easy-keycloak-seed-artifacts` | `latest` | 472 | 350 | [licenses/dq-made-easy-keycloak-seed-artifacts.md](licenses/dq-made-easy-keycloak-seed-artifacts.md) |
| `dq-made-easy-profiling` | `latest` | 497 | 352 | [licenses/dq-made-easy-profiling.md](licenses/dq-made-easy-profiling.md) |
| `dq-made-easy-python-base` | `latest` | 472 | 350 | [licenses/dq-made-easy-python-base.md](licenses/dq-made-easy-python-base.md) |
| `dq-made-easy-seed` | `latest` | 513 | 354 | [licenses/dq-made-easy-seed.md](licenses/dq-made-easy-seed.md) |
| `dq-made-easy-test` | `latest` | 548 | 221 | [licenses/dq-made-easy-test.md](licenses/dq-made-easy-test.md) |
| `dq-made-easy-ui` | `latest` | — | — | _blocked_ |
| `maas-api` | `1.0.62` | — | — | _blocked_ |
| `maas-bff` | `1.0.48` | — | — | _blocked_ |
| `maas-central-repo` | `1.0.54` | — | — | _blocked_ |
| `maas-control-plane` | `1.0.46` | — | — | _blocked_ |
| `maas-coordinator` | `1.0.46` | — | — | _blocked_ |
| `maas-db` | `0.1.1` | — | — | _blocked_ |
| `maas-orchestrator` | `1.0.46` | — | — | _blocked_ |
| `maas-scenario-catalog` | `1.0.46` | — | — | _blocked_ |
| `maas-web` | `1.0.56` | — | — | _blocked_ |
| `metadata-catalog-seam` | `0.1.2` | 108 | 77 | [licenses/metadata-catalog-seam.md](licenses/metadata-catalog-seam.md) |
| `our-vantage` | `0.1.8` | 152 | 107 | [licenses/our-vantage.md](licenses/our-vantage.md) |
| `our-vantage-bff` | `0.1.1` | 114 | 76 | [licenses/our-vantage-bff.md](licenses/our-vantage-bff.md) |
| `our-vantage-catalog` | `0.1.1` | 108 | 77 | [licenses/our-vantage-catalog.md](licenses/our-vantage-catalog.md) |
| `platform-airflow` | `latest` | 1284 | 189 | [licenses/platform-airflow.md](licenses/platform-airflow.md) |
| `platform-backstage` | `0.1.22` | 1316 | 77 | [licenses/platform-backstage.md](licenses/platform-backstage.md) |
| `platform-container-metrics` | `latest` | 109 | 88 | [licenses/platform-container-metrics.md](licenses/platform-container-metrics.md) |
| `platform-ferretdb` | `v1.104.0` | 177 | 94 | [licenses/platform-ferretdb.md](licenses/platform-ferretdb.md) |
| `platform-ingestion-runner` | `latest` | 99 | 76 | [licenses/platform-ingestion-runner.md](licenses/platform-ingestion-runner.md) |
| `platform-kafka` | `latest` | 213 | 52 | [licenses/platform-kafka.md](licenses/platform-kafka.md) |
| `platform-keycloak` | `latest` | 534 | 33 | [licenses/platform-keycloak.md](licenses/platform-keycloak.md) |
| `platform-keycloak-identity-provisioner` | `latest` | 180 | 76 | [licenses/platform-keycloak-identity-provisioner.md](licenses/platform-keycloak-identity-provisioner.md) |
| `platform-kong` | `latest` | 186 | 118 | [licenses/platform-kong.md](licenses/platform-kong.md) |
| `platform-python-base` | `latest` | 472 | 350 | [licenses/platform-python-base.md](licenses/platform-python-base.md) |
| `platform-test-base` | `latest` | 452 | 218 | [licenses/platform-test-base.md](licenses/platform-test-base.md) |
| `platform-trino` | `latest` | 925 | 68 | [licenses/platform-trino.md](licenses/platform-trino.md) |
| `platform-wekan` | `v13.13` | — | — | _blocked_ |

## Blocked images (orphaned indexes)

These images could not be scanned because their **child (per-arch) manifests are missing from the source registry** — the top-level index serves, but every child manifest 404s on all Accept headers (the *orphaned-index* failure mode described in `platform-foundation/docs/infra/REGISTRY_CONTENT_NEGOTIATION_BUG.md`). They were pushed under an older registry version and need a **re-push from the local docker daemon** to restore their children. The images themselves are unaffected; this is a registry-state issue.

- `dq-made-easy-ui:latest`
- `maas-api:1.0.62`
- `maas-bff:1.0.48`
- `maas-central-repo:1.0.54`
- `maas-control-plane:1.0.46`
- `maas-coordinator:1.0.46`
- `maas-orchestrator:1.0.46`
- `maas-scenario-catalog:1.0.46`
- `maas-web:1.0.56`
- `maas-db:0.1.1`
- `platform-wekan:v13.13`

## Method & caveats

- **Scanner:** [syft](https://github.com/anchore/syft) (Anchore), scanning the published images from the `jacloud.site` registry.
- **License detection is best-effort.** Some components carry no machine-readable license declaration (`_none declared_`).
- **Copyleft flags** mark GPL/LGPL/AGPL/MPL-family licenses for review; they do not assert a legal conclusion. Whether a given component creates a source-availability obligation depends on how it is used (mere aggregation vs. linking vs. execution).
- **Machine-readable SBOMs** (raw syft JSON) are under [`sbom/`](sbom/).

---
_Source images: `jacloud.site/docker/jacbeekers/<image>:<tag>` · Public mirror: [hub.docker.com/u/jacbeekers](https://hub.docker.com/u/jacbeekers)_
