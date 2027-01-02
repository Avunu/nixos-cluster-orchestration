// The email relay, as avc deploys it (lib/cloud.nix, tools/avc/avc/flows/workers.py). The code
// is the package's; `cluster:tenants` is the list avc writes from the apps and the topology.
import { createRelay } from "@avunu/email-relay-worker";
import tenants from "cluster:tenants";

const relay = createRelay({ tenants });

export default relay.handler;
export const { InboxQueue } = relay;
