# Kubernetes audit policy as code: testing first-match-wins with a tiny simulator

Kubernetes audit policies look like configuration, but they behave like code: rules are evaluated top-down, the first matching rule decides the level, and an event that matches nothing is not audited at all. The failure mode is silence. A policy that misses a rule does not error — it simply produces no record when it matters most.

This post describes a small simulator we added to [k8s-audit-detections](https://github.com/shichen521/k8s-audit-detections) so policy changes are reviewed against concrete events instead of intuition.

## The three behaviours that bite

1. **Order matters.** `level: Metadata` for `system:anonymous` placed before a `RequestResponse` rule for writes means anonymous writes are audited at `Metadata` only — the request body is never recorded. That is a policy decision, but it should be an explicit one.
2. **First match wins, not best match.** A broad fallback rule for all writes placed at the top shadows every narrower rule below it.
3. **No match means no event.** Read verbs that no rule mentions are invisible. This is how `get secrets` disappears from an audit trail even though the policy "audits secrets".

## What the simulator does

`sim/audit_policy_sim.py` loads an `audit.k8s.io/v1` policy and a JSON-lines file of audit events, then reports, per event, the matched rule index and the resolved level:

```
line  level           rule verb     resource     user
   1  Metadata        0    list     secrets      system:anonymous
   2  Metadata        0    create   pods         system:anonymous
   3  RequestResponse 1    create   secrets      kubernetes-admin
   4  RequestResponse 2    get      nodes/proxy  kubernetes-admin
   5  None            None list     pods         kubernetes-admin
```

The second line is the interesting one. The anonymous `create pods` event matches rule 0 (`Metadata`) before the `RequestResponse` rule for writes can apply. A reviewer reading the YAML might assume the write rule captures the body; the simulator shows it does not.

It implements the matching subset the policy actually uses: `users`, `userGroups`, `verbs`, `resources` with `group/resource[/subresource]`, `namespaces`, and literal or prefix `nonResourceURLs`. `*` wildcards are supported. It deliberately does **not** implement `omitStages`, `resourceNames`, URI regex matching, or anything that would prove the policy sufficient for a real cluster.

One conservative choice is worth calling out: a policy entry without a subresource (for example `pods`) also matches requests carrying one (`pods/exec`). Real apiserver matching is narrower here, but over-matching only raises an event's audit level, never hides it. The test suite pins this behaviour so it cannot change silently.

## Tests instead of review comments

The repository ships sixteen `pytest` tests — eleven pin the simulator over a synthetic event log, five pin the policy diff:

- anonymous reads are audited at `Metadata` by rule 0;
- anonymous writes match rule 0 too, not the write rule below it;
- sensitive writes capture bodies (`RequestResponse`, rule 1);
- `nodes/proxy` access is captured (`RequestResponse`, rule 2);
- a plain pod list is not audited at all (`None`);
- a write to an unlisted resource falls back to `Metadata` (rule 3);
- deleting an RBAC object is captured by the sensitive-write rule;
- `pods/exec` matches the `pods` entry conservatively;
- events whose stage is listed in `omitStages` are reported as `OMITTED`;
- a `resourceNames` entry only matches the named object;
- an entry with wildcard group/resource matches any resource.
- two policy versions differ per event, even when levels stay equal.

The second tool, `sim/audit_policy_diff.py`, answers the reviewer's question — *what did this edit change?* — by running the same event log through the old and new policy and printing every level/rule flip (`--fail-on-change` turns it into a CI gate). Sixteen tests are not a security control. They are a change-detection harness: any future edit that flips an event from `RequestResponse` to `Metadata`, or from audited to invisible, fails the suite and shows exactly which event changed. That is the same idea as unit tests for authorization rules, applied to the audit configuration itself.

Run it with:

```bash
python3 -m pip install pyyaml pytest
python3 sim/audit_policy_sim.py --policy audit-policy.yaml --events sim/events.jsonl
python3 -m pytest sim -q
python3 sim/audit_policy_diff.py --old old.yaml --new audit-policy.yaml --events sim/events.jsonl
```

## The limits, stated plainly

A simulator cannot tell you whether your cluster's audit backend is enabled, whether the policy file is actually loaded, or whether the events you care about are even generated. It cannot see commands executed through the kubelet proxy — those bypass apiserver audit logging entirely. The policy in this repository keeps `nodes/proxy` access at `RequestResponse` so the *request* is recorded, but the command payload travels through the kubelet, not the audit log.

Use the simulator to make policy decisions visible and reviewable. Then test on a real cluster with a real backend.

There is a third tool for the opposite direction: `sim/audit_policy_fuzz.py` generates a deterministic stream of synthetic events and reports what the policy *fails* to make visible — events that match no rule at all, and writes to secrets/roles/rolebindings recorded below `RequestResponse`. `--fail-on-gap` makes an invisible sensitive write a non-zero exit. With this policy the fuzzer reports two deliberate outcomes as advisories: anonymous writes stay at `Metadata` because the anonymous rule runs first, and plain reads outside the sensitive list are not audited to keep volume down. The point is not a clean report; it is that the report is generated and reviewed instead of assumed.

## Why put it in the open

Audit policies are copied between clusters and teams with small edits, and each edit silently changes which events exist. A test harness that travels with the policy makes those edits reviewable. The whole thing is MIT-licensed and depends on nothing beyond PyYAML and pytest.

Repository: <https://github.com/shichen521/k8s-audit-detections>
