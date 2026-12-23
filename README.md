# CloudWatchman

**Offline, defensive cloud audit-log detection pack for AWS CloudTrail, Azure
Activity Log and GCP audit logs.** Paste or load audit-log JSON you already
have; CloudWatchman returns MITRE ATT&CK–mapped findings with severity,
evidence and a step-by-step response playbook for each hit.

Zero dependencies. Node.js ≥ 20 (ESM). No cloud API calls, no active
scanning, no credential handling — it only reads log records you supply.
By [Cyberjay](https://github.com/CyberJayx).

## Why

The highest-signal cloud incidents usually announce themselves in the audit
log first: a root login without MFA, `AdministratorAccess` attached to a
deploy bot, SSH opened to `0.0.0.0/0`, a bucket made public, logging quietly
stopped. CloudWatchman encodes those seven checks as small, readable,
testable detectors that run the same way in a terminal, in CI, or in a
static web page — useful for SOC triage practice, detection-engineering
portfolios, and quick reviews of exported logs without standing up a SIEM.

## Detections

| ID | Detection | Base severity | MITRE ATT&CK | Clouds |
|----|-----------|---------------|--------------|--------|
| CW-001 | Root / console login without MFA | High (Critical for root) | T1078.004 Valid Accounts: Cloud Accounts | AWS, Azure, GCP |
| CW-002 | IAM policy escalation (`AdministratorAccess`, wildcard `*:*` inline policy, Azure Owner/Contributor, GCP security-admin role) | Critical | T1098 Account Manipulation | AWS, Azure, GCP |
| CW-003 | Security group / NSG / firewall opened to `0.0.0.0/0` or `::/0` (Critical when sensitive ports such as 22/3389 are included) | High | T1562.007 Impair Defenses: Disable or Modify Cloud Firewall | AWS, Azure, GCP |
| CW-004 | Storage made public (bucket policy `Principal: *`, `public-read` ACL, public-access block removed/weakened, Azure `allowBlobPublicAccess`, GCP `allUsers`) | High | T1537 Transfer Data to Cloud Account | AWS, Azure, GCP |
| CW-005 | Audit logging stopped/deleted or weakened (CloudTrail `StopLogging`/`DeleteTrail`, trail coverage reduced, Azure diagnostic settings deleted, GCP sink deleted) | Critical (High when weakened) | T1562.008 Impair Defenses: Disable or Modify Cloud Logs | AWS, Azure, GCP |
| CW-006 | Activity in an unexpected region (only when you supply `expectedRegions`; global IAM events excluded) | Medium | T1078.004 Valid Accounts: Cloud Accounts | AWS, Azure, GCP |
| CW-007 | Access key / long-lived credential created for another principal | High | T1098.001 Account Manipulation: Additional Cloud Credentials | AWS, Azure, GCP |

Every finding carries: severity, provider, actor, region, source IP,
resource, a plain-English summary, the MITRE technique, structured
`evidence`, and a `playbook` array of response steps (the first step is also
exposed as `recommendation`).

## Quick start

```bash
node examples/demo.mjs   # analyse the bundled synthetic samples
npm test                 # 26 tests, node --test, no install step
npm run serve            # static UI at http://localhost:8080
```

The UI (`index.html` + `assets/`) is fully static and responsive: paste
audit-log JSON, optionally set expected regions, and read findings in the
browser. Pasted data never leaves the page and is rendered with
`textContent` only. Serve it over HTTP (as above, or any static host /
GitHub Pages) — ES modules do not load from `file://` in most browsers.

## Library use

```js
import { analyzeEvents } from './src/index.js';

const result = analyzeEvents(cloudTrailExport, {
  expectedRegions: ['us-east-1', 'eu-west-1'],
});

console.log(result.summary);
// { totalFindings, bySeverity: { critical, high, medium, low, info },
//   byDetection: { 'CW-001': 1, ... }, highestSeverity }

for (const f of result.findings) {
  console.log(f.severity, f.detectionId, f.mitre.id, f.summary);
  console.log('First step:', f.recommendation);
}
```

Accepted input shapes: a JSON string, an array of events, a CloudTrail
`{ Records: [...] }` export, an Azure `{ value: [...] }` export, a GCP
`{ entries: [...] }` export, or a single event object. Batches are capped
at 10,000 events. Invalid entries are counted in `invalidEvents`, not
crashed on. Failed API calls (e.g. CloudTrail `errorCode`) do not fire
detections — a denied `AttachUserPolicy` is not an escalation.

## Demo output (real)

`node examples/demo.mjs` on the bundled synthetic samples:

```text
CloudWatchman — cloud audit-log detection pack (demo)
Synthetic sample data invented for CloudWatchman demos/tests. Not from a real cloud account.
Expected regions: us-east-1, us-west-2, westeurope, us-central1

Analysed 13 events (aws: 7, azure: 3, gcp: 3) -> 14 findings (critical 7, high 5, medium 2)

[CRITICAL] CW-001 Root / console login without MFA (aws, MITRE T1078.004)
  Root account console login without MFA from 203.0.113.44. Root should almost never sign in interactively.
  First playbook step: Confirm with the account owner whether this sign-in was expected; if not, treat the account as compromised.
[CRITICAL] CW-002 IAM policy escalation (AdministratorAccess or wildcard grant) (aws, MITRE T1098)
  deploy-bot granted an administrator-level policy to deploy-bot.
  First playbook step: Verify the change ticket/approver; if unapproved, detach the policy immediately and snapshot the prior policy state.
[CRITICAL] CW-003 Security group / firewall opened to the whole internet (0.0.0.0/0) (aws, MITRE T1562.007)
  deploy-bot opened ingress from 0.0.0.0/0 including sensitive port(s) 22.
  First playbook step: Confirm the business need; if none, remove the 0.0.0.0/0 (or ::/0) rule and replace it with the narrowest source range.
[CRITICAL] CW-005 Audit logging stopped or deleted (CloudTrail / diagnostic / sink) (aws, MITRE T1562.008)
  deploy-bot stopped or deleted audit logging via StopLogging. Activity after this point may be invisible.
  First playbook step: Re-enable logging immediately and verify events are flowing to the log destination again.
[CRITICAL] CW-002 IAM policy escalation (AdministratorAccess or wildcard grant) (azure, MITRE T1098)
  contractor@example.com granted an administrator-level policy to synthetic-principal-1.
  First playbook step: Verify the change ticket/approver; if unapproved, detach the policy immediately and snapshot the prior policy state.
[CRITICAL] CW-005 Audit logging stopped or deleted (CloudTrail / diagnostic / sink) (azure, MITRE T1562.008)
  contractor@example.com stopped or deleted audit logging via Microsoft.Insights/diagnosticSettings/delete. Activity after this point may be invisible.
  First playbook step: Re-enable logging immediately and verify events are flowing to the log destination again.
[CRITICAL] CW-003 Security group / firewall opened to the whole internet (0.0.0.0/0) (gcp, MITRE T1562.007)
  ops@example.com opened ingress from 0.0.0.0/0 including sensitive port(s) 22.
  First playbook step: Confirm the business need; if none, remove the 0.0.0.0/0 (or ::/0) rule and replace it with the narrowest source range.
[HIGH] CW-004 Storage bucket/container made public (aws, MITRE T1537)
  deploy-bot made storage public (synthetic-customer-exports) via PutBucketPolicy.
  First playbook step: Remove the public grant now (bucket policy/ACL/IAM binding) and confirm anonymous access is denied.
[HIGH] CW-007 Access key / credential created for another user (aws, MITRE T1098.001)
  deploy-bot created an access key for a different user (finance-admin). The creator now holds a credential that acts as finance-admin.
  First playbook step: Verify with both the creator and the target user; if unapproved, deactivate the new key immediately.
[HIGH] CW-004 Storage bucket/container made public (azure, MITRE T1537)
  contractor@example.com made storage public via Microsoft.Storage/storageAccounts/write.
  First playbook step: Remove the public grant now (bucket policy/ACL/IAM binding) and confirm anonymous access is denied.
[HIGH] CW-004 Storage bucket/container made public (gcp, MITRE T1537)
  ops@example.com made storage public via storage.setIamPolicy.
  First playbook step: Remove the public grant now (bucket policy/ACL/IAM binding) and confirm anonymous access is denied.
[HIGH] CW-007 Access key / credential created for another user (gcp, MITRE T1098.001)
  ops@example.com created a long-lived credential via google.iam.admin.v1.CreateServiceAccountKey for projects/synthetic-project/serviceAccounts/deploy@synthetic-project.iam.gserviceaccount.com.
  First playbook step: Verify with both the creator and the target user; if unapproved, deactivate the new key immediately.
[MEDIUM] CW-006 Activity in an unexpected region (aws, MITRE T1078.004)
  deploy-bot performed AuthorizeSecurityGroupIngress in eu-west-1, outside the expected region set (us-east-1, us-west-2, westeurope, us-central1).
  First playbook step: Confirm whether the team legitimately operates in this region; if not, treat the identity as potentially compromised.
[MEDIUM] CW-006 Activity in an unexpected region (gcp, MITRE T1078.004)
  ops@example.com performed v1.compute.firewalls.insert in asia-east1, outside the expected region set (us-east-1, us-west-2, westeurope, us-central1).
  First playbook step: Confirm whether the team legitimately operates in this region; if not, treat the identity as potentially compromised.

Defensive/offline only: no cloud API calls, no scanning, no credentials handled.
```

## Sample data honesty

Everything in `samples/` and `src/samples.js` is **synthetic**: invented for
this project, with fake account IDs (`111122223333`), TEST-NET IPs
(`203.0.113.0/24`, `198.51.100.0/24`), `example.com` identities and
`synthetic-*` resource names. The records imitate the *shape* of CloudTrail,
Azure Activity Log and GCP audit log events, but field coverage is a subset
of what the real services emit, and the scenario (one noisy intruder doing
everything in minutes) is a teaching composite, not a real incident. The
benign control event in the AWS sample exists so "no findings" behaviour is
tested too. Do not treat sample output as evidence about any real account.

## Limitations

- **Point-in-time, single-event rules.** No correlation, baselining,
  allow-listing of known automation, or impossible-travel logic. A finding
  means "review this", not "confirmed compromise"; absence of findings does
  not mean an account is clean.
- **Shape-dependent.** Detectors match the event names/fields in the
  bundled samples and common export shapes. Real exports vary (Azure
  `properties` payloads especially); a field placed differently may be
  missed. Azure role assignments are matched by role name and by the
  well-known Owner/Contributor/User Access Administrator definition GUIDs.
- **CW-006 needs your region list.** Without `expectedRegions` it stays
  silent rather than guessing. Region naming differs per cloud
  (`us-east-1` vs `eastus` vs `us-central1`) — list each cloud's spelling.
- **No live anything.** CloudWatchman does not query cloud APIs, verify
  current resource state, or remediate. Playbook steps are guidance for a
  human responder.
- MITRE mappings are best-fit technique assignments for triage, not a claim
  that every match is adversary activity — administrators trigger these too.

## Project layout

```text
src/normalize.js    input parsing + AWS/Azure/GCP event normalization
src/detectors.js    the seven detection rules (pure functions)
src/analyze.js      analyzeEvents() orchestration, sorting, summary
src/samples.js      bundled synthetic samples (labelled)
src/index.js        public exports
examples/demo.mjs   runnable demo over the synthetic samples
samples/            the same synthetic samples as JSON files
tests/              node --test suite (26 tests)
index.html, assets/ responsive static UI (no CDN, textContent only)
```

## Security & authorised use

Defensive use only: analyse logs from accounts you own or are authorised to
review. Do not paste secrets or live credentials into the UI. See
[SECURITY.md](SECURITY.md).

## License

MIT © Cyberjay. See [LICENSE](LICENSE).
