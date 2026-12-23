// CloudWatchman — event normalization.
// Defensive, offline analysis of audit-log JSON the operator already has.
// No cloud API calls, no active scanning, no credential handling.

export const MAX_EVENTS = 10000;

/**
 * Accept the shapes operators actually paste/export:
 *  - a JSON string
 *  - an array of events
 *  - AWS CloudTrail: { Records: [...] }
 *  - Azure Activity Log export: { value: [...] }
 *  - GCP Cloud Logging export: { entries: [...] }
 *  - a single event object
 * Returns a flat array of raw event objects.
 */
export function parseInput(input) {
  let value = input;
  if (typeof input === 'string') {
    const trimmed = input.trim();
    if (!trimmed) throw new TypeError('Input is empty: paste or provide audit-log JSON.');
    try {
      value = JSON.parse(trimmed);
    } catch {
      throw new TypeError('Input is not valid JSON.');
    }
  }
  if (Array.isArray(value)) return cap(value);
  if (value && typeof value === 'object') {
    for (const key of ['Records', 'value', 'entries', 'events']) {
      if (Array.isArray(value[key])) return cap(value[key]);
    }
    return [value];
  }
  throw new TypeError('Input must be a JSON string, an array of events, or a single event object.');
}

function cap(events) {
  if (events.length > MAX_EVENTS) {
    throw new RangeError(`Refusing to analyse ${events.length} events in one batch (limit ${MAX_EVENTS}). Split the export.`);
  }
  return events;
}

function str(v) {
  return typeof v === 'string' && v.trim() ? v.trim() : null;
}

function lower(v) {
  return typeof v === 'string' ? v.toLowerCase() : '';
}

/** Best-effort provider identification from event shape. */
export function detectProvider(raw) {
  if (!raw || typeof raw !== 'object') return 'unknown';
  if (raw.protoPayload || raw.insertId && raw.logName) return 'gcp';
  if (raw.eventSource || raw.eventName && raw.awsRegion !== undefined || raw.userIdentity) return 'aws';
  if (raw.operationName || raw.resourceProviderName || raw.caller !== undefined && raw.resourceId) return 'azure';
  if (raw.provider && ['aws', 'azure', 'gcp'].includes(lower(raw.provider))) return lower(raw.provider);
  return 'unknown';
}

/**
 * Normalize one raw event into a common shape detectors can reason about.
 * The original object is kept on `raw` for evidence; detectors never mutate it.
 */
export function normalizeEvent(raw, index = 0) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return {
      index, provider: 'unknown', eventName: null, eventSource: null, time: null,
      actor: null, actorType: null, region: null, sourceIp: null, success: null,
      resource: null, raw, valid: false,
    };
  }
  const provider = detectProvider(raw);
  if (provider === 'aws') return normalizeAws(raw, index);
  if (provider === 'azure') return normalizeAzure(raw, index);
  if (provider === 'gcp') return normalizeGcp(raw, index);
  return {
    index, provider, valid: true,
    eventName: str(raw.eventName) || str(raw.operation) || str(raw.action),
    eventSource: str(raw.eventSource) || str(raw.service),
    time: str(raw.eventTime) || str(raw.timestamp) || str(raw.time),
    actor: str(raw.actor) || str(raw.user) || str(raw.principal),
    actorType: str(raw.actorType),
    region: str(raw.region) || str(raw.awsRegion) || str(raw.location),
    sourceIp: str(raw.sourceIp) || str(raw.sourceIPAddress) || str(raw.ip),
    success: typeof raw.success === 'boolean' ? raw.success : null,
    resource: str(raw.resource),
    raw,
  };
}

function normalizeAws(raw, index) {
  const identity = raw.userIdentity && typeof raw.userIdentity === 'object' ? raw.userIdentity : {};
  const sessionAttrs = identity.sessionContext?.attributes ?? {};
  const actor =
    str(identity.userName) ||
    str(identity.arn) ||
    str(identity.principalId) ||
    (lower(identity.type) === 'root' ? 'root' : null);
  return {
    index, provider: 'aws', valid: true,
    eventName: str(raw.eventName),
    eventSource: str(raw.eventSource),
    time: str(raw.eventTime),
    actor,
    actorType: str(identity.type),
    accountId: str(raw.recipientAccountId) || str(identity.accountId),
    region: str(raw.awsRegion),
    sourceIp: str(raw.sourceIPAddress),
    // CloudTrail: errorCode present => the call failed.
    success: raw.errorCode ? false : true,
    mfaAuthenticated:
      typeof sessionAttrs.mfaAuthenticated === 'boolean'
        ? sessionAttrs.mfaAuthenticated
        : lower(sessionAttrs.mfaAuthenticated) === 'true'
          ? true
          : lower(sessionAttrs.mfaAuthenticated) === 'false'
            ? false
            : null,
    resource: firstAwsResource(raw),
    raw,
  };
}

function firstAwsResource(raw) {
  if (Array.isArray(raw.resources) && raw.resources.length) {
    const r = raw.resources[0];
    return str(r?.ARN) || str(r?.arn) || str(r?.resourceName);
  }
  const p = raw.requestParameters ?? {};
  return str(p.bucketName) || str(p.groupId) || str(p.userName) || str(p.name) || null;
}

function normalizeAzure(raw, index) {
  const op = raw.operationName;
  const eventName = str(typeof op === 'object' ? op?.value : op) || str(raw.operation);
  const status = raw.status;
  const statusValue = lower(typeof status === 'object' ? status?.value : status);
  const props = raw.properties && typeof raw.properties === 'object' ? raw.properties : {};
  return {
    index, provider: 'azure', valid: true,
    eventName,
    eventSource: str(raw.resourceProviderName) || str(raw.category?.value) || str(raw.category),
    time: str(raw.eventTimestamp) || str(raw.timestamp) || str(raw.time),
    actor: str(raw.caller) || str(raw.claims?.upn) || str(raw.claims?.name),
    actorType: str(raw.callerType) || (raw.caller ? 'user' : null),
    region: str(raw.location) || str(props.location) || regionFromAzureResourceId(raw.resourceId),
    sourceIp: str(props.ipAddress) || str(raw.httpRequest?.clientIpAddress) || str(props.sourceIp),
    success: statusValue ? ['succeeded', 'success', 'successful'].includes(statusValue) : null,
    mfaAuthenticated:
      typeof props.mfaAuthenticated === 'boolean' ? props.mfaAuthenticated
      : lower(props.mfaAuthenticated) === 'true' ? true
      : lower(props.mfaAuthenticated) === 'false' ? false
      : null,
    resource: str(raw.resourceId) || str(props.resource),
    raw,
  };
}

function regionFromAzureResourceId(resourceId) {
  // Resource IDs do not reliably carry a region; only trust an explicit
  // /locations/<region>/ segment when present.
  const m = typeof resourceId === 'string' && resourceId.match(/\/locations\/([^/]+)/i);
  return m ? m[1] : null;
}

function normalizeGcp(raw, index) {
  const payload = raw.protoPayload && typeof raw.protoPayload === 'object' ? raw.protoPayload : {};
  const auth = payload.authenticationInfo ?? {};
  const requestMetadata = payload.requestMetadata ?? {};
  const labels = raw.resource?.labels ?? {};
  const status = payload.status;
  return {
    index, provider: 'gcp', valid: true,
    eventName: str(payload.methodName) || str(raw.methodName),
    eventSource: str(payload.serviceName),
    time: str(raw.timestamp) || str(payload.timestamp),
    actor: str(auth.principalEmail) || str(auth.principalSubject),
    actorType: auth.principalEmail ? 'user' : null,
    region: str(labels.location) || str(labels.region) || str(payload.request?.location) || regionFromGcpResource(payload.resourceName),
    sourceIp: str(requestMetadata.callerIp),
    // GCP audit: absent/empty status or code 0 means success.
    success: !status || status.code === 0 || status.code === undefined ? true : false,
    mfaAuthenticated:
      typeof auth.mfaAuthenticated === 'boolean' ? auth.mfaAuthenticated : null,
    resource: str(payload.resourceName) || str(raw.resource?.type),
    raw,
  };
}

function regionFromGcpResource(resourceName) {
  const m = typeof resourceName === 'string' && resourceName.match(/\/locations\/([^/]+)/);
  return m && m[1] !== 'global' ? m[1] : null;
}

/** Deep-search a value for a string matching a predicate (bounded). */
export function deepFind(value, predicate, depth = 0) {
  if (depth > 8 || value === null || value === undefined) return null;
  if (typeof value === 'string') return predicate(value) ? value : null;
  if (Array.isArray(value)) {
    for (const item of value) {
      const hit = deepFind(item, predicate, depth + 1);
      if (hit !== null) return hit;
    }
    return null;
  }
  if (typeof value === 'object') {
    for (const item of Object.values(value)) {
      const hit = deepFind(item, predicate, depth + 1);
      if (hit !== null) return hit;
    }
  }
  return null;
}

export { lower as _lower, str as _str };
