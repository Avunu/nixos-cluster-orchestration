# DRAFT, not wired in. Belongs in the private site flake as apps/gcl.nix
# (Avunu/cluster-ovh-01), next to apps/avunu.nix. See docs/gcl-migration/README.md.
#
# gcl: Gap Church League's Frappe site (gapchurchleague.com), the Avunu/gcl app plus
# payments, messaging, jwt_auth, builder, drive, esign, newsletter, print_designer, studio
# on the bench Avunu/bench_gcl built by frappe-nix.
#
# Staging first: the site keeps its production name so the cutover is a DNS change, and is
# reached at gcl-new.avunu.io (a CNAME to <tunnel id>.cfargotunnel.com) meanwhile.
{ inputs, ... }:
{
  frappe = {
    package = inputs.bench-gcl.packages.x86_64-linux.default;
    site = "gapchurchleague.com";
    webThreads = 2;
    # A staging copy must not act on parents and coaches: no mail or SMS, no scheduled
    # jobs (daily payment checks, background-check reminders), no Stripe activity.
    # Remove all of these at the cutover.
    settings = {
      mute_emails = 1;
      pause_scheduler = 1;
    };
  };

  # Print formats (player/coach PDFs) use weasyprint from the bench and wkhtmltopdf from the
  # kind. Turn Chromium on only if print_designer formats are in use:
  # module.services.frappe-nix.chromium.enable = true;

  # [CONFIRM] A tunnel must exist already (this repo may not create Cloudflare resources).
  # `cloudflared tunnel create gcl` by Kevin, then paste the id, and `avc secrets set` its
  # credentials the way avunu-cf was done.
  tunnel = {
    id = "00000000-0000-4000-8000-000000000000"; # [CONFIRM]
    ingress."gcl-new.avunu.io" = "unix:/run/frappe-gcl/nginx.sock";
  };

  # Small site: gunicorn, RQ workers, scheduler, socketio, MariaDB, Redis.
  resources = {
    cpu = 2000;
    memoryMB = 3072;
  };
}
