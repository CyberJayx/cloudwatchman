import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeEvents,
  parseInput,
  normalizeEvent,
  DETECTION_CATALOG,
  allSyntheticEvents,
  awsSample,
  azureSample,
  gcpSample,
  DEMO_EXPECTED_REGIONS,
} from '../src/index.js';

const ids = (result) => result.findings.map((f) => f.detectionId);
const only = (event, options) => analyzeEvents([event], options);

function awsEvent(overrides = {}) {
  return {
    eventTime: '2026-01-05T09:00:00Z',
    eventSource: 'iam.amazonaws.com',
    eventName: 'ListUsers',
    awsRegion: 'us-east-1',
    sourceIPAddress: '198.51.100.10',
    userIdentity: { type: 'IAMUser', userName: 'analyst', accountId: '111122223333' },
    recipientAccountId: '111122223333',
    ...overrides,
  };
}

// ---- input parsing / normalization ------------------------------------

test('parseInput accepts CloudTrail, Azure and GCP wrapper shapes', () => {
  assert.equal(parseInput(awsSample).length, awsSample.Records.length);
  assert.equal(parseInput(azureSample).length, azureSample.value.length);
  assert.equal(parseInput(gcpSample).length, gcpSample.entries.length);
  assert.equal(parseInput(JSON.stringify(awsSample)).length, awsSample.Records.length);
  assert.equal(parseInput(awsSample.Records[0]).length, 1);
});

test('parseInput rejects empty and non-JSON input', () => {
  assert.throws(() => parseInput(''), /empty/i);
  assert.throws(() => parseInput('{not json'), /not valid JSON/i);
  assert.throws(() => parseInput(42), /must be/i);
});

test('normalizeEvent identifies provider, actor and region per cloud', () => {
  const aws = normalizeEvent(awsSample.Records[0]);
  assert.equal(aws.provider, 'aws');
  assert.equal(aws.actorType, 'Root');
  const azure = normalizeEvent(azureSample.value[0]);
  assert.equal(azure.provider, 'azure');
  assert.equal(azure.actor, 'contractor@example.com');
  assert.equal(azure.region, 'westeurope');
  const gcp = normalizeEvent(gcpSample.entries[0]);
  assert.equal(gcp.provider, 'gcp');
  assert.equal(gcp.actor, 'ops@example.com');
  assert.equal(gcp.region, 'us-central1');
});

test('catalog lists seven detections, each MITRE-mapped', () => {
  assert.equal(DETECTION_CATALOG.length, 7);
  for (const d of DETECTION_CATALOG) {
    assert.match(d.mitre.id, /^T\d{4}(\.\d{3})?$/);
    assert.ok(d.mitre.name.length > 3);
  }
});

// ---- CW-001 ------------------------------------------------------------

test('CW-001: root console login without MFA is critical', () => {
  const r = only(awsSample.Records[0]);
  assert.deepEqual(ids(r), ['CW-001']);
  assert.equal(r.findings[0].severity, 'critical');
  assert.equal(r.findings[0].mitre.id, 'T1078.004');
});

test('CW-001: non-root console login without MFA is high; with MFA is clean', () => {
  const base = {
    eventSource: 'signin.amazonaws.com', eventName: 'ConsoleLogin',
    userIdentity: { type: 'IAMUser', userName: 'analyst', accountId: '111122223333' },
  };
  const noMfa = only(awsEvent({ ...base, additionalEventData: { MFAUsed: 'No' } }));
  assert.equal(noMfa.findings[0].severity, 'high');
  const withMfa = only(awsEvent({ ...base, additionalEventData: { MFAUsed: 'Yes' } }));
  assert.equal(withMfa.summary.totalFindings, 0);
});

test('CW-001: failed console login does not fire', () => {
  const r = only(awsEvent({
    eventSource: 'signin.amazonaws.com', eventName: 'ConsoleLogin',
    errorCode: 'FailedAuthentication',
    userIdentity: { type: 'Root', accountId: '111122223333' },
    additionalEventData: { MFAUsed: 'No' },
  }));
  assert.equal(r.summary.totalFindings, 0);
});

// ---- CW-002 ------------------------------------------------------------

test('CW-002: AttachUserPolicy AdministratorAccess fires critical', () => {
  const r = only(awsSample.Records[1]);
  assert.deepEqual(ids(r), ['CW-002']);
  assert.equal(r.findings[0].severity, 'critical');
  assert.equal(r.findings[0].mitre.id, 'T1098');
  assert.equal(r.findings[0].evidence.beneficiary, 'deploy-bot');
});

test('CW-002: scoped policy attach and wildcard inline policy', () => {
  const scoped = only(awsEvent({
    eventName: 'AttachUserPolicy',
    requestParameters: { userName: 'analyst', policyArn: 'arn:aws:iam::aws:policy/ReadOnlyAccess' },
  }));
  assert.equal(scoped.summary.totalFindings, 0);
  const wildcard = only(awsEvent({
    eventName: 'PutUserPolicy',
    requestParameters: {
      userName: 'analyst', policyName: 'all',
      policyDocument: JSON.stringify({ Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }] }),
    },
  }));
  assert.deepEqual(ids(wildcard), ['CW-002']);
});

test('CW-002: Azure Owner role assignment fires (name and built-in GUID)', () => {
  assert.deepEqual(ids(only(azureSample.value[0])), ['CW-002']);
  const byGuid = structuredClone(azureSample.value[0]);
  byGuid.properties = {
    principalId: 'p1',
    roleDefinitionId: '/subscriptions/x/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635',
  };
  assert.deepEqual(ids(only(byGuid)), ['CW-002']);
});

// ---- CW-003 ------------------------------------------------------------

test('CW-003: security group open to 0.0.0.0/0 on SSH is critical', () => {
  const r = only(awsSample.Records[2]);
  assert.deepEqual(ids(r), ['CW-003']);
  assert.equal(r.findings[0].severity, 'critical');
  assert.equal(r.findings[0].mitre.id, 'T1562.007');
  assert.deepEqual(r.findings[0].evidence.sensitivePorts, [22]);
});

test('CW-003: world-open non-sensitive port is high; private CIDR is clean', () => {
  const mk = (cidr, port) => awsEvent({
    eventSource: 'ec2.amazonaws.com', eventName: 'AuthorizeSecurityGroupIngress', awsRegion: 'us-east-1',
    requestParameters: { groupId: 'sg-1', ipPermissions: { items: [{ fromPort: port, toPort: port, ipRanges: { items: [{ cidrIp: cidr }] } }] } },
  });
  assert.equal(only(mk('0.0.0.0/0', 8080)).findings[0].severity, 'high');
  assert.equal(only(mk('::/0', 3389)).findings[0].severity, 'critical');
  assert.equal(only(mk('10.0.0.0/8', 22)).summary.totalFindings, 0);
});

test('CW-003: GCP firewall insert open to the world fires', () => {
  const r = only(gcpSample.entries[1]);
  assert.ok(ids(r).includes('CW-003'));
});

// ---- CW-004 ------------------------------------------------------------

test('CW-004: S3 bucket policy with Principal * fires', () => {
  const r = only(awsSample.Records[3]);
  assert.deepEqual(ids(r), ['CW-004']);
  assert.equal(r.findings[0].mitre.id, 'T1537');
  assert.equal(r.findings[0].evidence.bucket, 'synthetic-customer-exports');
});

test('CW-004: public-read ACL, deleted public-access block, private policy', () => {
  const acl = only(awsEvent({
    eventSource: 's3.amazonaws.com', eventName: 'PutBucketAcl',
    requestParameters: { bucketName: 'b', 'x-amz-acl': 'public-read' },
  }));
  assert.deepEqual(ids(acl), ['CW-004']);
  const block = only(awsEvent({
    eventSource: 's3.amazonaws.com', eventName: 'DeletePublicAccessBlock',
    requestParameters: { bucketName: 'b' },
  }));
  assert.deepEqual(ids(block), ['CW-004']);
  const priv = only(awsEvent({
    eventSource: 's3.amazonaws.com', eventName: 'PutBucketPolicy',
    requestParameters: {
      bucketName: 'b',
      bucketPolicy: { Statement: [{ Effect: 'Allow', Principal: { AWS: 'arn:aws:iam::111122223333:user/analyst' }, Action: 's3:GetObject' }] },
    },
  }));
  assert.equal(priv.summary.totalFindings, 0);
});

test('CW-004: Azure allowBlobPublicAccess and GCP allUsers bucket fire', () => {
  assert.deepEqual(ids(only(azureSample.value[1])), ['CW-004']);
  assert.deepEqual(ids(only(gcpSample.entries[0])), ['CW-004']);
});

// ---- CW-005 ------------------------------------------------------------

test('CW-005: StopLogging is critical; weakened trail settings are high', () => {
  const stop = only(awsSample.Records[5]);
  assert.deepEqual(ids(stop), ['CW-005']);
  assert.equal(stop.findings[0].severity, 'critical');
  assert.equal(stop.findings[0].mitre.id, 'T1562.008');
  const weakened = only(awsEvent({
    eventSource: 'cloudtrail.amazonaws.com', eventName: 'UpdateTrail',
    requestParameters: { name: 'org-trail', isMultiRegionTrail: false },
  }));
  assert.equal(weakened.findings[0].severity, 'high');
  const healthy = only(awsEvent({
    eventSource: 'cloudtrail.amazonaws.com', eventName: 'UpdateTrail',
    requestParameters: { name: 'org-trail', isMultiRegionTrail: true, includeGlobalServiceEvents: true },
  }));
  assert.equal(healthy.summary.totalFindings, 0);
});

test('CW-005: Azure diagnostic settings delete fires', () => {
  assert.deepEqual(ids(only(azureSample.value[2])), ['CW-005']);
});

// ---- CW-006 ------------------------------------------------------------

test('CW-006: unexpected region fires only when expectedRegions is given', () => {
  const event = awsEvent({
    eventSource: 'ec2.amazonaws.com', eventName: 'RunInstances', awsRegion: 'ap-southeast-2',
  });
  assert.equal(only(event).summary.totalFindings, 0);
  const r = only(event, { expectedRegions: ['us-east-1'] });
  assert.deepEqual(ids(r), ['CW-006']);
  assert.equal(r.findings[0].severity, 'medium');
  assert.equal(only(event, { expectedRegions: ['ap-southeast-2'] }).summary.totalFindings, 0);
});

test('CW-006: global IAM events are not flagged as regional surprises', () => {
  const iam = awsEvent({ eventName: 'CreateUser', awsRegion: 'us-east-1' });
  assert.equal(only(iam, { expectedRegions: ['eu-west-1'] }).summary.totalFindings, 0);
});

// ---- CW-007 ------------------------------------------------------------

test('CW-007: access key created for another user fires; own key does not', () => {
  const other = only(awsSample.Records[4]);
  assert.deepEqual(ids(other), ['CW-007']);
  assert.equal(other.findings[0].mitre.id, 'T1098.001');
  assert.equal(other.findings[0].evidence.targetUser, 'finance-admin');
  const own = only(awsEvent({
    eventName: 'CreateAccessKey',
    userIdentity: { type: 'IAMUser', userName: 'analyst' },
    requestParameters: { userName: 'analyst' },
  }));
  assert.equal(own.summary.totalFindings, 0);
});

test('CW-007: GCP service-account key creation fires', () => {
  assert.deepEqual(ids(only(gcpSample.entries[2])), ['CW-007']);
});

// ---- whole-pack behaviour ----------------------------------------------

test('benign control event produces no findings', () => {
  const r = analyzeEvents([awsSample.Records[6]], { expectedRegions: DEMO_EXPECTED_REGIONS });
  assert.equal(r.summary.totalFindings, 0);
});

test('full synthetic set: counts, sorting and summary are consistent', () => {
  const r = analyzeEvents(allSyntheticEvents, { expectedRegions: DEMO_EXPECTED_REGIONS });
  assert.equal(r.eventsAnalyzed, 13);
  assert.deepEqual(r.providers, { aws: 7, azure: 3, gcp: 3 });
  assert.equal(r.summary.totalFindings, 14);
  assert.deepEqual(r.summary.bySeverity, { critical: 7, high: 5, medium: 2, low: 0, info: 0 });
  const severities = r.findings.map((f) => f.severity);
  assert.equal(severities[0], 'critical');
  assert.equal(severities[severities.length - 1], 'medium');
  // Every detection in the catalog fires at least once on the samples.
  for (const d of DETECTION_CATALOG) assert.ok(r.summary.byDetection[d.id] >= 1, d.id);
});

test('every finding carries evidence, MITRE mapping and a playbook', () => {
  const r = analyzeEvents(allSyntheticEvents, { expectedRegions: DEMO_EXPECTED_REGIONS });
  for (const f of r.findings) {
    assert.ok(f.summary.length > 20);
    assert.match(f.mitre.id, /^T\d{4}/);
    assert.ok(f.playbook.length >= 3);
    assert.equal(f.recommendation, f.playbook[0]);
    assert.ok(f.evidence && typeof f.evidence === 'object');
  }
});

test('invalid entries are counted, not crashed on', () => {
  const r = analyzeEvents([null, 'junk', awsSample.Records[5]]);
  assert.equal(r.invalidEvents, 2);
  assert.equal(r.eventsAnalyzed, 1);
  assert.deepEqual(ids(r), ['CW-005']);
});
