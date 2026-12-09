# GCL migration to cluster-ovh-01 (DRAFT)

Not wired into any flake. The runbook is kept outside this repo (the author's local
`Development/tmp/gcl-migration/plan.md`); this directory holds the draft config only:

- `apps-gcl.nix`: the `apps/gcl.nix` for the private site flake (a `frappe` kind app, staging mode).
- `bench_gcl/`: draft `flake.nix` for Avunu/bench_gcl, which has no flake today, and the app list.

Placeholders marked `[CONFIRM]` need decisions (tunnel id, Frappe version, app branches).
Nothing here deploys: copy `apps-gcl.nix` into the site flake only after `bench-gcl` exists as a flake input.
