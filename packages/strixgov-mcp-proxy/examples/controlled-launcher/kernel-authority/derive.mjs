// The execution identity for a create_branch call, derived ONLY from the arguments about to run.
// The broker uses it to build the proposal; the executor uses it again, independently, from the bytes it will
// actually execute, so a grant is spendable only on that exact consequence.
import { canonicalSha256 } from "@strixgov/execution-authority";
export const CAPABILITY = "mcp.github.create_branch";
export const ROUTE = "mcp:github.create_branch@controlled-executor";
export const STANDING = { estate: "synthetic/fixture", executor: "controlled-launcher-reference", policy: "v1" };
export const consequenceIdFor = (a) => `repo:${a.owner}.${a.repo}:branch:${a.branch}`.replace(/[^A-Za-z0-9._:-]/g, "-");
export const executionFor = (args, { tenantId, principalId, proposalId }) => ({
  tenantId, principalId, proposalId, action: CAPABILITY, consequenceId: consequenceIdFor(args), executionRoute: ROUTE,
  payloadCommitment: canonicalSha256(args), currentStateCommitment: canonicalSha256(STANDING),
});
