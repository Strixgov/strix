// Policy precedence and "never widen" properties. Precedence here is MOST-SPECIFIC-WINS (exact rule, then longest
// prefix, then risk override, then default), not "deny wins". These tests pin the properties that hold under that
// model; they do not claim deny-wins semantics.
import { test } from "node:test";
import assert from "node:assert/strict";
import { PolicyEngine } from "../src/policy.mjs";

const caps = {
  "fs.read": { id: "fs.read", risk: "LOW", mode: "READ" },
  "fs.write": { id: "fs.write", risk: "HIGH", mode: "WRITE" },
  "fs.delete": { id: "fs.delete", risk: "CRITICAL", mode: "WRITE" },
  "fs.write.atomic": { id: "fs.write.atomic", risk: "HIGH", mode: "WRITE" },
};
const engine = (ruleset) => new PolicyEngine(ruleset, { ...caps });
const d = (e, id) => e.evaluate({ capabilityId: id }).decision;

test("a broader rule never widens a more specific DENY", () => {
  const e = engine({
    rules: { "fs.delete": "DENY", "fs.*": "ALLOW", "fs.write.*": "ALLOW" },
    riskOverrides: { CRITICAL: "ALLOW", HIGH: "ALLOW" },
    default: "ALLOW",
  });
  assert.equal(d(e, "fs.delete"), "DENY", "exact DENY beats prefix ALLOW, risk override ALLOW and default ALLOW");
  const nested = engine({ rules: { "fs.*": "ALLOW", "fs.write.*": "DENY" }, default: "ALLOW" });
  assert.equal(d(nested, "fs.write.atomic"), "DENY", "a longer prefix DENY beats a shorter prefix ALLOW");
  const lowerLayers = engine({ rules: { "fs.write": "DENY" }, riskOverrides: { HIGH: "ALLOW" }, default: "ALLOW" });
  assert.equal(d(lowerLayers, "fs.write"), "DENY", "a risk override and the default cannot override an exact DENY");
});

test("precedence is most-specific-wins, not deny-wins (pinned so a change is deliberate)", () => {
  const e = engine({ rules: { "fs.read": "ALLOW", "fs.*": "DENY" } });
  assert.equal(d(e, "fs.read"), "ALLOW", "an exact ALLOW overrides a broader prefix DENY");
  assert.equal(d(e, "fs.write"), "DENY");
});

test("a ruleset silent on a capability never widens access, and setRuleset replaces rather than merges", () => {
  const e = engine({ rules: { "fs.read": "ALLOW", "fs.delete": "DENY" }, default: "DENY" });
  assert.equal(d(e, "fs.read"), "ALLOW");
  e.setRuleset({ rules: {}, default: "APPROVAL_REQUIRED" });
  assert.equal(d(e, "fs.read"), "APPROVAL_REQUIRED", "the earlier ALLOW does not carry over");
  assert.equal(d(e, "fs.delete"), "APPROVAL_REQUIRED", "the earlier DENY does not carry over either: replace, not merge");
  e.setRuleset({ rules: {} });
  for (const id of Object.keys(caps)) {
    const r = e.evaluate({ capabilityId: id });
    assert.equal(r.decision, "DENY", `${id}: no rule and no default fails closed`);
    assert.equal(r.reason, "NO_MATCH_FAIL_CLOSED");
  }
  assert.equal(d(e, "never.registered"), "DENY", "an unregistered capability is denied regardless of ruleset");
});

test("Guard's default rulesets allow only LOW-risk calls on a classified server and nothing on an unclassified one", () => {
  const classified = engine({ default: "APPROVAL_REQUIRED", riskOverrides: { LOW: "ALLOW" } });
  assert.deepEqual(
    Object.keys(caps).map((id) => [id, d(classified, id)]),
    [["fs.read", "ALLOW"], ["fs.write", "APPROVAL_REQUIRED"], ["fs.delete", "APPROVAL_REQUIRED"], ["fs.write.atomic", "APPROVAL_REQUIRED"]],
  );
  const unclassified = engine({ default: "APPROVAL_REQUIRED" });
  for (const id of Object.keys(caps)) assert.equal(d(unclassified, id), "APPROVAL_REQUIRED", `${id} is never silently allowed`);
  assert.equal(d(classified, "never.registered"), "DENY");
});
