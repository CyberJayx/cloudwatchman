// Bundled SYNTHETIC sample events — invented for demonstration and tests.
// Account IDs, IPs (TEST-NET 203.0.113.0/24), names and emails are fake
// (example.com / example.invalid). They imitate the *shape* of AWS
// CloudTrail, Azure Activity Log and GCP audit log records; they are not
// captures from any real account. Field coverage is a subset of what the
// real services emit — see README "Limitations".

export const SYNTHETIC_NOTICE =
  'Synthetic sample data invented for CloudWatchman demos/tests. Not from a real cloud account.';

export const awsSample = {
  Records: [
    {
      eventTime: '2026-01-05T09:14:00Z',
      eventSource: 'signin.amazonaws.com',
      eventName: 'ConsoleLogin',
      awsRegion: 'us-east-1',
      sourceIPAddress: '203.0.113.44',
      userIdentity: { type: 'Root', accountId: '111122223333', arn: 'arn:aws:iam::111122223333:root' },
      responseElements: { ConsoleLogin: 'Success' },
      additionalEventData: { MFAUsed: 'No', LoginTo: 'https://console.aws.amazon.com/' },
      recipientAccountId: '111122223333',
    },
    {
      eventTime: '2026-01-05T09:16:00Z',
      eventSource: 'iam.amazonaws.com',
      eventName: 'AttachUserPolicy',
      awsRegion: 'us-east-1',
      sourceIPAddress: '203.0.113.44',
      userIdentity: { type: 'IAMUser', userName: 'deploy-bot', accountId: '111122223333' },
      requestParameters: {
        userName: 'deploy-bot',
        policyArn: 'arn:aws:iam::aws:policy/AdministratorAccess',
      },
      recipientAccountId: '111122223333',
    },
    {
      eventTime: '2026-01-05T09:18:00Z',
      eventSource: 'ec2.amazonaws.com',
      eventName: 'AuthorizeSecurityGroupIngress',
      awsRegion: 'eu-west-1',
      sourceIPAddress: '203.0.113.44',
      userIdentity: { type: 'IAMUser', userName: 'deploy-bot', accountId: '111122223333' },
      requestParameters: {
        groupId: 'sg-0synthetic00001',
        ipPermissions: {
          items: [
            {
              ipProtocol: 'tcp',
              fromPort: 22,
              toPort: 22,
              ipRanges: { items: [{ cidrIp: '0.0.0.0/0' }] },
            },
          ],
        },
      },
      recipientAccountId: '111122223333',
    },
    {
      eventTime: '2026-01-05T09:20:00Z',
      eventSource: 's3.amazonaws.com',
      eventName: 'PutBucketPolicy',
      awsRegion: 'us-east-1',
      sourceIPAddress: '203.0.113.44',
      userIdentity: { type: 'IAMUser', userName: 'deploy-bot', accountId: '111122223333' },
      requestParameters: {
        bucketName: 'synthetic-customer-exports',
        bucketPolicy: {
          Statement: [
            { Sid: 'PublicRead', Effect: 'Allow', Principal: '*', Action: 's3:GetObject', Resource: 'arn:aws:s3:::synthetic-customer-exports/*' },
          ],
        },
      },
      recipientAccountId: '111122223333',
    },
    {
      eventTime: '2026-01-05T09:22:00Z',
      eventSource: 'iam.amazonaws.com',
      eventName: 'CreateAccessKey',
      awsRegion: 'us-east-1',
      sourceIPAddress: '203.0.113.44',
      userIdentity: { type: 'IAMUser', userName: 'deploy-bot', accountId: '111122223333' },
      requestParameters: { userName: 'finance-admin' },
      responseElements: { accessKey: { accessKeyId: 'AKIASYNTHETIC00001', userName: 'finance-admin' } },
      recipientAccountId: '111122223333',
    },
    {
      eventTime: '2026-01-05T09:25:00Z',
      eventSource: 'cloudtrail.amazonaws.com',
      eventName: 'StopLogging',
      awsRegion: 'us-east-1',
      sourceIPAddress: '203.0.113.44',
      userIdentity: { type: 'IAMUser', userName: 'deploy-bot', accountId: '111122223333' },
      requestParameters: { name: 'organization-trail' },
      recipientAccountId: '111122223333',
    },
    {
      // Benign control event: read-only, expected region, MFA present.
      eventTime: '2026-01-05T10:00:00Z',
      eventSource: 's3.amazonaws.com',
      eventName: 'ListBuckets',
      awsRegion: 'us-east-1',
      sourceIPAddress: '198.51.100.10',
      userIdentity: {
        type: 'IAMUser', userName: 'analyst', accountId: '111122223333',
        sessionContext: { attributes: { mfaAuthenticated: 'true' } },
      },
      recipientAccountId: '111122223333',
    },
  ],
};

export const azureSample = {
  value: [
    {
      eventTimestamp: '2026-01-05T11:02:00Z',
      operationName: { value: 'Microsoft.Authorization/roleAssignments/write' },
      caller: 'contractor@example.com',
      status: { value: 'Succeeded' },
      location: 'westeurope',
      resourceId: '/subscriptions/00000000-0000-0000-0000-000000000000/providers/Microsoft.Authorization/roleAssignments/synthetic-1',
      properties: {
        principalId: 'synthetic-principal-1',
        roleDefinitionId: '/subscriptions/00000000-0000-0000-0000-000000000000/providers/Microsoft.Authorization/roleDefinitions/owner',
        roleName: 'roles/owner',
        ipAddress: '203.0.113.90',
      },
    },
    {
      eventTimestamp: '2026-01-05T11:05:00Z',
      operationName: { value: 'Microsoft.Storage/storageAccounts/write' },
      caller: 'contractor@example.com',
      status: { value: 'Succeeded' },
      location: 'westeurope',
      resourceId: '/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/synthetic-rg/providers/Microsoft.Storage/storageAccounts/syntheticstore',
      properties: { allowBlobPublicAccess: true, ipAddress: '203.0.113.90' },
    },
    {
      eventTimestamp: '2026-01-05T11:09:00Z',
      operationName: { value: 'Microsoft.Insights/diagnosticSettings/delete' },
      caller: 'contractor@example.com',
      status: { value: 'Succeeded' },
      location: 'westeurope',
      resourceId: '/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/synthetic-rg/providers/microsoft.insights/diagnosticSettings/synthetic-diag',
      properties: { ipAddress: '203.0.113.90' },
    },
  ],
};

export const gcpSample = {
  entries: [
    {
      timestamp: '2026-01-05T12:01:00Z',
      logName: 'projects/synthetic-project/logs/cloudaudit.googleapis.com%2Factivity',
      resource: { type: 'gcs_bucket', labels: { bucket_name: 'synthetic-exports', location: 'us-central1' } },
      protoPayload: {
        serviceName: 'storage.googleapis.com',
        methodName: 'storage.setIamPolicy',
        resourceName: 'projects/_/buckets/synthetic-exports',
        authenticationInfo: { principalEmail: 'ops@example.com' },
        requestMetadata: { callerIp: '203.0.113.120' },
        request: {
          policy: {
            bindings: [{ role: 'roles/storage.objectViewer', members: ['allUsers'] }],
          },
        },
        status: {},
      },
    },
    {
      timestamp: '2026-01-05T12:04:00Z',
      logName: 'projects/synthetic-project/logs/cloudaudit.googleapis.com%2Factivity',
      resource: { type: 'gce_firewall_rule', labels: { location: 'asia-east1' } },
      protoPayload: {
        serviceName: 'compute.googleapis.com',
        methodName: 'v1.compute.firewalls.insert',
        resourceName: 'projects/synthetic-project/global/firewalls/synthetic-open-ssh',
        authenticationInfo: { principalEmail: 'ops@example.com' },
        requestMetadata: { callerIp: '203.0.113.120' },
        request: {
          name: 'synthetic-open-ssh',
          sourceRanges: ['0.0.0.0/0'],
          allowed: [{ IPProtocol: 'tcp', ports: ['22'] }],
        },
        status: {},
      },
    },
    {
      timestamp: '2026-01-05T12:07:00Z',
      logName: 'projects/synthetic-project/logs/cloudaudit.googleapis.com%2Factivity',
      resource: { type: 'service_account', labels: { location: 'us-central1' } },
      protoPayload: {
        serviceName: 'iam.googleapis.com',
        methodName: 'google.iam.admin.v1.CreateServiceAccountKey',
        resourceName: 'projects/synthetic-project/serviceAccounts/deploy@synthetic-project.iam.gserviceaccount.com',
        authenticationInfo: { principalEmail: 'ops@example.com' },
        requestMetadata: { callerIp: '203.0.113.120' },
        request: {},
        status: {},
      },
    },
  ],
};

/** All synthetic samples flattened, for demos. */
export const allSyntheticEvents = [
  ...awsSample.Records,
  ...azureSample.value,
  ...gcpSample.entries,
];

export const DEMO_EXPECTED_REGIONS = ['us-east-1', 'us-west-2', 'westeurope', 'us-central1'];
