// The sign-in service, as avc deploys it (lib/cloud.nix, tools/avc/avc/flows/workers.py). The
// code is the package's; `cluster:tenants` is the list avc writes from the apps and the topology.
import { DurableObject } from "cloudflare:workers";
import { createAuthWorker } from "@avunu/jwt-auth-worker";
import tenants from "cluster:tenants";

export { LoginGuard } from "@avunu/jwt-auth-worker";

export default createAuthWorker({ tenants });

// Version 4's two classes. Cloudflare refuses a Worker that stops exporting a class it holds
// data for, so a Worker that began on version 4 needs these, and its own
// `topology.cloud.workers.signIn.migrations`; on any other they do nothing.
class Retired extends DurableObject {
  async alarm() {
    await this.ctx.storage.deleteAll();
  }
}
export class LoginFlow extends Retired {}
export class UserSession extends Retired {}
