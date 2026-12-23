// CloudWatchman — detection rules.
// Each detector receives a normalized event (see normalize.js) plus options,
// and returns a finding object or null. Detectors are pure and offline:
// they inspect audit-log records the operator already holds. Nothing here
// calls a cloud API, scans a network, or touches credentials.

import { deepFind } from './normalize.js';

export const SEVERITY_ORDER = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

function finding(event, def, { severity, summary, evidence, resource } = {}) {
  return {
    detectionId: def.id,
    title: def.title,
    severity: severity ?? def.severity,
    provider: event.provider,
    eventIndex: event.index,
    eventName: event.eventName,
    eventSource: event.eventSource,
    time: event.time,
    actor: event.actor,
    region: event.region,
    sourceIp: event.sourceIp,
    resource: resource ?? event.resource,
    summary,
    mitre: { ...def.mitre },
    evidence: evidence ?? {},
    playbook: [...def.playbook],
    recommendation: def.playbook[0],
  };
}

const lower = (v) => (typeof v === 'string' ? v.toLowerCase() : '');
const nameIs = (event, ...names) => names.some((n) => lower(event.eventName) === lower(n));
const nameIncludes = (event, fragment) => lower(event.eventName).includes(lower(fragment));

// ---------------------------------------------------------------- CW-001
const consoleLoginNoMfa = {
  id: 'CW-001',
  title: 'Root / console login without MFA',
  severity: 'high',
  mitre: { id: 'T1078.004', name: 'Valid Accounts: Cloud Accounts', tactic: 'Persistence / Privilege Escalation / Defense Evasion / Initial Access' },
  playbook: [
    'Confirm with the account owner whether this sign-in was expected; if not, treat the account as compromised.',
    'Force a password reset, revoke active sessions/tokens, and require MFA enrolment before the next sign-in.',
    'Review all actions taken by this identity in the 24 hours after the login (policy changes, new keys, new users).',
    'For root specifically: lock root behind MFA, remove root access keys, and use IAM/SSO identities for daily work.',
  ],
  detect(event) {
    const raw = event.raw ?? {};
    const isAwsConsole = nameIs(event, 'ConsoleLogin');
    const isAzureSignIn = nameIncludes(event, 'signins') || nameIncludes(event, 'signin');
    const isGcpLogin = nameIncludes(event, 'login') && event.provider === 'gcp';
    if (!isAwsConsole && !isAzureSignIn && !isGcpLogin) return null;
    if (event.success === false) return null;

    const isRoot =
      lower(event.actorType) === 'root' ||
      lower(event.actor) === 'root' ||
      lower(raw.userIdentity?.arn).endsWith(':root');
    // CloudTrail ConsoleLogin records MFA use in additionalEventData.MFAUsed.
    const mfaUsed = lower(raw.additionalEventData?.MFAUsed);
    const mfaMissing =
      event.mfaAuthenticated === false || mfaUsed === 'no' || mfaUsed === 'false';

    if (!isRoot && !mfaMissing) return null;
    return finding(event, this, {
      severity: isRoot ? 'critical' : 'high',
      summary: isRoot
        ? `Root account console login${mfaMissing ? ' without MFA' : ''} from ${event.sourceIp ?? 'unknown IP'}. Root should almost never sign in interactively.`
        : `Console login by ${event.actor ?? 'unknown user'} succeeded without MFA from ${event.sourceIp ?? 'unknown IP'}.`,
      evidence: {
        isRoot,
        mfaAuthenticated: event.mfaAuthenticated,
        mfaUsed: raw.additionalEventData?.MFAUsed ?? null,
        loginTo: raw.additionalEventData?.LoginTo ?? null,
      },
    });
  },
};

// ---------------------------------------------------------------- CW-002
const iamPolicyEscalation = {
  id: 'CW-002',
  title: 'IAM policy escalation (AdministratorAccess or wildcard grant)',
  severity: 'critical',
  mitre: { id: 'T1098', name: 'Account Manipulation', tactic: 'Persistence / Privilege Escalation' },
  playbook: [
    'Verify the change ticket/approver; if unapproved, detach the policy immediately and snapshot the prior policy state.',
    'Audit everything the beneficiary identity did after the grant, especially key creation and further policy edits.',
    'Rotate credentials for the beneficiary if the grant was not expected, and review for persistence (new users/roles/keys).',
    'Replace standing admin with scoped policies or just-in-time elevation, and alert on Attach*Policy in future.',
  ],
  detect(event) {
    const raw = event.raw ?? {};
    const params = raw.requestParameters ?? raw.protoPayload?.request ?? raw.properties ?? {};

    const awsAttach = nameIs(event, 'AttachUserPolicy', 'AttachRolePolicy', 'AttachGroupPolicy', 'PutUserPolicy', 'PutRolePolicy');
    const azureRoleAssign = nameIncludes(event, 'roleassignments/write');
    const gcpIamGrant = nameIncludes(event, 'setiampolicy') && event.provider === 'gcp';
    if (!awsAttach && !azureRoleAssign && !gcpIamGrant) return null;
    if (event.success === false) return null;

    const adminHit = deepFind(params, (s) =>
      /administratoraccess/i.test(s) ||
      /roles\/(owner|editor)$/i.test(s.trim()) ||
      // Well-known Azure built-in role definition IDs: Owner, Contributor,
      // User Access Administrator.
      /8e3af657-a8ff-443c-a75c-2fe8c4bcb635|b24988ac-6180-42a0-ab88-20f7382dd24c|18d7d88d-d35e-4fb5-a5c3-7773c20a72d9/i.test(s) ||
      /roles\/iam\.securityadmin/i.test(s));
    // Inline policy documents arrive as JSON strings in CloudTrail.
    const wildcardHit = deepFind(params, (s) => {
      if (!s.includes('{')) return false;
      try {
        const doc = JSON.parse(s);
        const statements = Array.isArray(doc.Statement) ? doc.Statement : [doc.Statement].filter(Boolean);
        return statements.some((st) => {
          const actions = [].concat(st?.Action ?? []);
          const resources = [].concat(st?.Resource ?? []);
          return lower(st?.Effect) === 'allow' && actions.includes('*') && resources.includes('*');
        });
      } catch {
        return false;
      }
    });

    if (!adminHit && !wildcardHit) return null;
    const beneficiary =
      params.userName ?? params.principalId ?? params.roleName ?? params.groupName ??
      event.resource ?? 'unknown principal';
    return finding(event, this, {
      summary: `${event.actor ?? 'Unknown actor'} granted ${adminHit ? 'an administrator-level policy' : 'a wildcard (*:*) inline policy'} to ${beneficiary}.`,
      evidence: {
        beneficiary,
        policyArn: params.policyArn ?? null,
        matchedGrant: adminHit ?? 'inline policy Action:* Resource:*',
      },
      resource: typeof beneficiary === 'string' ? beneficiary : event.resource,
    });
  },
};

// ---------------------------------------------------------------- CW-003
const SENSITIVE_PORTS = new Set([22, 3389, 3306, 5432, 6379, 9200, 27017, 1433, 2375, 2376]);

const securityGroupOpenWorld = {
  id: 'CW-003',
  title: 'Security group / firewall opened to the whole internet (0.0.0.0/0)',
  severity: 'high',
  mitre: { id: 'T1562.007', name: 'Impair Defenses: Disable or Modify Cloud Firewall', tactic: 'Defense Evasion' },
  playbook: [
    'Confirm the business need; if none, remove the 0.0.0.0/0 (or ::/0) rule and replace it with the narrowest source range.',
    'Check what is attached to this security group/firewall and whether the exposed ports saw inbound connections.',
    'Review host/service logs on exposed instances for scanning or successful logins during the exposure window.',
    'Add a guardrail (SCP/policy/config rule) that blocks world-open ingress on sensitive ports.',
  ],
  detect(event) {
    const raw = event.raw ?? {};
    const awsSg = nameIs(event, 'AuthorizeSecurityGroupIngress');
    const azureNsg = nameIncludes(event, 'networksecuritygroups') && nameIncludes(event, 'write');
    const gcpFirewall = nameIncludes(event, 'firewalls.insert') || nameIncludes(event, 'firewalls.patch') || nameIncludes(event, 'firewalls.update');
    if (!awsSg && !azureNsg && !gcpFirewall) return null;
    if (event.success === false) return null;

    const haystack = raw.requestParameters ?? raw.protoPayload?.request ?? raw.properties ?? raw;
    const openCidr = deepFind(haystack, (s) => s.trim() === '0.0.0.0/0' || s.trim() === '::/0' || s.trim() === '*');
    // A bare "*" only counts for Azure NSG source prefixes, not everywhere.
    if (!openCidr) return null;
    if (openCidr === '*' && !azureNsg) return null;

    const ports = collectPorts(haystack);
    const sensitive = ports.filter((p) => SENSITIVE_PORTS.has(p));
    const allPorts = ports.length === 0 || ports.includes(-1);
    return finding(event, this, {
      severity: sensitive.length || allPorts ? 'critical' : 'high',
      summary: `${event.actor ?? 'Unknown actor'} opened ingress from ${openCidr}${sensitive.length ? ` including sensitive port(s) ${sensitive.join(', ')}` : allPorts ? ' on all ports' : ''}.`,
      evidence: { openCidr, ports, sensitivePorts: sensitive },
    });
  },
};

function collectPorts(value, out = [], depth = 0) {
  if (depth > 8 || value === null || typeof value !== 'object') return out;
  for (const [key, v] of Object.entries(value)) {
    if (/^(fromPort|toPort|destinationPort|destinationPortRange)$/i.test(key)) {
      const n = typeof v === 'number' ? v : Number.parseInt(String(v), 10);
      if (Number.isFinite(n)) out.push(n);
      if (typeof v === 'string' && v.includes('-')) {
        const [a, b] = v.split('-').map((x) => Number.parseInt(x, 10));
        for (const p of SENSITIVE_PORTS) if (p >= a && p <= b) out.push(p);
      }
    } else if (key === 'ports' && Array.isArray(v)) {
      for (const p of v) {
        const n = Number.parseInt(String(p), 10);
        if (Number.isFinite(n)) out.push(n);
      }
    } else if (typeof v === 'object') {
      collectPorts(v, out, depth + 1);
    }
  }
  return [...new Set(out)];
}

// ---------------------------------------------------------------- CW-004
const storageMadePublic = {
  id: 'CW-004',
  title: 'Storage bucket/container made public',
  severity: 'high',
  mitre: { id: 'T1537', name: 'Transfer Data to Cloud Account', tactic: 'Exfiltration' },
  playbook: [
    'Remove the public grant now (bucket policy/ACL/IAM binding) and confirm anonymous access is denied.',
    'Inventory what objects were in the bucket during the public window and check access logs for anonymous reads.',
    'If sensitive data was exposed, follow your breach-notification process and rotate any secrets stored in objects.',
    'Enable account-level public-access block / uniform bucket-level access so this cannot recur silently.',
  ],
  detect(event) {
    const raw = event.raw ?? {};
    const params = raw.requestParameters ?? raw.protoPayload?.request ?? raw.properties ?? {};

    const awsBucket = nameIs(event, 'PutBucketPolicy', 'PutBucketAcl', 'PutObjectAcl', 'DeletePublicAccessBlock', 'PutPublicAccessBlock');
    const azureStorage = nameIncludes(event, 'storageaccounts') && nameIncludes(event, 'write');
    const gcpIam = nameIncludes(event, 'setiampolicy') && event.provider === 'gcp';
    if (!awsBucket && !azureStorage && !gcpIam) return null;
    if (event.success === false) return null;

    // Removing a public-access block is itself the exposure-enabling step.
    if (nameIs(event, 'DeletePublicAccessBlock')) {
      return finding(event, this, {
        summary: `${event.actor ?? 'Unknown actor'} deleted the S3 public-access block${params.bucketName ? ` on ${params.bucketName}` : ''}, allowing public policies/ACLs to take effect.`,
        evidence: { bucket: params.bucketName ?? null, change: 'DeletePublicAccessBlock' },
      });
    }
    if (nameIs(event, 'PutPublicAccessBlock')) {
      const cfg = params.PublicAccessBlockConfiguration ?? {};
      const weakened = ['BlockPublicAcls', 'IgnorePublicAcls', 'BlockPublicPolicy', 'RestrictPublicBuckets']
        .some((k) => cfg[k] === false || lower(cfg[k]) === 'false');
      if (!weakened) return null;
      return finding(event, this, {
        summary: `${event.actor ?? 'Unknown actor'} weakened the S3 public-access block${params.bucketName ? ` on ${params.bucketName}` : ''}.`,
        evidence: { bucket: params.bucketName ?? null, configuration: cfg },
      });
    }

    const publicHit = deepFind(params, (s) =>
      /public-read(-write)?/i.test(s) ||
      /allusers/i.test(s) ||
      /authenticatedusers/i.test(s) ||
      s.trim() === '*' && /principal/i.test(JSON.stringify(params).slice(0, 2000)) ||
      /allowblobpublicaccess"?\s*[:=]\s*true/i.test(s));
    const azurePublic =
      azureStorage && (params.allowBlobPublicAccess === true || lower(params.publicNetworkAccess) === 'enabled' && params.allowBlobPublicAccess === true);
    if (!publicHit && !azurePublic) return null;

    // GCP setIamPolicy to allUsers on a non-storage resource is still public
    // exposure, but keep this rule storage-scoped when we can tell.
    const resourceHint = lower(event.resource) + lower(raw.protoPayload?.serviceName);
    if (gcpIam && resourceHint && !/storage|bucket/.test(resourceHint)) return null;

    return finding(event, this, {
      summary: `${event.actor ?? 'Unknown actor'} made storage public${params.bucketName ? ` (${params.bucketName})` : ''} via ${event.eventName}.`,
      evidence: {
        bucket: params.bucketName ?? event.resource ?? null,
        matchedGrant: publicHit ?? 'allowBlobPublicAccess=true',
      },
    });
  },
};

// ---------------------------------------------------------------- CW-005
const auditLoggingStopped = {
  id: 'CW-005',
  title: 'Audit logging stopped or deleted (CloudTrail / diagnostic / sink)',
  severity: 'critical',
  mitre: { id: 'T1562.008', name: 'Impair Defenses: Disable or Modify Cloud Logs', tactic: 'Defense Evasion' },
  playbook: [
    'Re-enable logging immediately and verify events are flowing to the log destination again.',
    'Treat the gap window as untrusted: inventory resource changes from other sources (config history, billing, snapshots).',
    'Identify who stopped logging and why; if unapproved, contain that identity and hunt for actions hidden by the gap.',
    'Protect the trail with an SCP/policy deny on StopLogging/DeleteTrail for everyone except a break-glass role.',
  ],
  detect(event) {
    const raw = event.raw ?? {};
    const params = raw.requestParameters ?? {};
    const awsStop = nameIs(event, 'StopLogging', 'DeleteTrail');
    const awsWeaken = nameIs(event, 'UpdateTrail', 'PutEventSelectors', 'PutInsightSelectors');
    const azureDiag = nameIncludes(event, 'diagnosticsettings') && nameIncludes(event, 'delete');
    const gcpSink = (nameIncludes(event, 'deletesink') || nameIncludes(event, 'updatesink')) && event.provider === 'gcp';
    if (!awsStop && !awsWeaken && !azureDiag && !gcpSink) return null;
    if (event.success === false) return null;

    if (awsWeaken) {
      const weakened =
        params.includeGlobalServiceEvents === false ||
        params.isMultiRegionTrail === false ||
        params.enableLogFileValidation === false ||
        (Array.isArray(params.eventSelectors) && params.eventSelectors.length === 0);
      if (!weakened) return null;
      return finding(event, this, {
        severity: 'high',
        summary: `${event.actor ?? 'Unknown actor'} weakened CloudTrail coverage via ${event.eventName} (global/multi-region/validation disabled or selectors emptied).`,
        evidence: { trail: params.name ?? event.resource ?? null, requestParameters: params },
      });
    }
    return finding(event, this, {
      summary: `${event.actor ?? 'Unknown actor'} stopped or deleted audit logging via ${event.eventName}. Activity after this point may be invisible.`,
      evidence: { trail: params.name ?? event.resource ?? null },
    });
  },
};

// ---------------------------------------------------------------- CW-006
const unusualRegion = {
  id: 'CW-006',
  title: 'Activity in an unexpected region',
  severity: 'medium',
  mitre: { id: 'T1078.004', name: 'Valid Accounts: Cloud Accounts', tactic: 'Persistence / Privilege Escalation / Defense Evasion / Initial Access' },
  playbook: [
    'Confirm whether the team legitimately operates in this region; if not, treat the identity as potentially compromised.',
    'List resources created in that region (compute, storage, keys) — attackers favour unused regions to hide infrastructure.',
    'Check for resource creation that could mine crypto or stage exfiltration, and terminate anything unapproved.',
    'Restrict allowed regions with an SCP/organization policy so unused regions are denied by default.',
  ],
  detect(event, options = {}) {
    const expected = options.expectedRegions;
    if (!Array.isArray(expected) || expected.length === 0) return null;
    if (!event.region) return null;
    const region = lower(event.region);
    // Global services (IAM, STS global, CloudFront) report us-east-1 or
    // "global"; do not flag those as regional surprises.
    if (region === 'global' || lower(event.eventSource) === 'iam.amazonaws.com') return null;
    if (expected.some((r) => lower(r) === region)) return null;
    return finding(event, this, {
      summary: `${event.actor ?? 'Unknown actor'} performed ${event.eventName ?? 'an action'} in ${event.region}, outside the expected region set (${expected.join(', ')}).`,
      evidence: { region: event.region, expectedRegions: [...expected] },
    });
  },
};

// ---------------------------------------------------------------- CW-007
const accessKeyForAnotherUser = {
  id: 'CW-007',
  title: 'Access key / credential created for another user',
  severity: 'high',
  mitre: { id: 'T1098.001', name: 'Account Manipulation: Additional Cloud Credentials', tactic: 'Persistence / Privilege Escalation' },
  playbook: [
    'Verify with both the creator and the target user; if unapproved, deactivate the new key immediately.',
    'Check whether the new key has been used (last-used data, source IPs) and what it accessed.',
    'Review the creator identity for compromise, especially if they rarely administer IAM.',
    'Prefer short-lived role credentials over long-lived user keys, and alert on CreateAccessKey for other users.',
  ],
  detect(event) {
    const raw = event.raw ?? {};
    const params = raw.requestParameters ?? {};
    const awsKey = nameIs(event, 'CreateAccessKey');
    const azureCred = nameIncludes(event, 'addpassword') || nameIncludes(event, 'applications') && nameIncludes(event, 'password');
    const gcpKey = nameIncludes(event, 'createserviceaccountkey');
    if (!awsKey && !azureCred && !gcpKey) return null;
    if (event.success === false) return null;

    if (awsKey) {
      const target = params.userName ?? null;
      // Creating your own key is routine-ish; creating one for someone else
      // hands the creator a credential that impersonates the target.
      if (!target || lower(target) === lower(event.actor)) return null;
      return finding(event, this, {
        summary: `${event.actor ?? 'Unknown actor'} created an access key for a different user (${target}). The creator now holds a credential that acts as ${target}.`,
        evidence: { targetUser: target, accessKeyId: raw.responseElements?.accessKey?.accessKeyId ?? null },
        resource: target,
      });
    }
    // Azure app password / GCP service-account key: long-lived credential
    // minted for a principal other than the caller is the same pattern.
    return finding(event, this, {
      summary: `${event.actor ?? 'Unknown actor'} created a long-lived credential via ${event.eventName} for ${event.resource ?? 'another principal'}.`,
      evidence: { credentialTarget: event.resource ?? null },
    });
  },
};

export const DETECTORS = [
  consoleLoginNoMfa,
  iamPolicyEscalation,
  securityGroupOpenWorld,
  storageMadePublic,
  auditLoggingStopped,
  unusualRegion,
  accessKeyForAnotherUser,
];

export const DETECTION_CATALOG = DETECTORS.map((d) => ({
  id: d.id,
  title: d.title,
  severity: d.severity,
  mitre: { ...d.mitre },
}));
