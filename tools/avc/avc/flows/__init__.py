"""Importing this package registers every group and action."""

from avc.actions import group

group("status", "Status", 0)
group("node", "Connections to the nodes", 5)
group("site", "WordPress sites", 10)
group("app", "Apps", 20)
group("secrets", "Secrets", 30)
group("idp", "Directory smart cards", 35)
group("deploy", "Deploy", 40)
group("boot", "Boot", 50)
group("audit", "Audit trail", 60)
group("ci", "Pipeline", 70)
group("cloud", "Providers (OpenTofu)", 80)
group("workers", "Email relay and sign-in service", 85)
group("cache", "Binary caches", 90)

from avc.flows import apps, audit, boot, cache, ci, cloud, deploy, idp, inputs, node, sites, status, secrets, workers  # noqa: E402, F401
