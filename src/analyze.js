// CloudWatchman — analysis orchestration.

import { parseInput, normalizeEvent } from './normalize.js';
import { DETECTORS, SEVERITY_ORDER } from './detectors.js';

/**
 * Analyse audit-log events.
 *
 * @param {string|object|object[]} input  JSON string, event array,
 *   { Records: [...] } (CloudTrail), { value: [...] } (Azure),
 *   { entries: [...] } (GCP), or a single event object.
 * @param {object} [options]
 * @param {string[]} [options.expectedRegions]  Regions the team normally
 *   operates in. When provided, activity elsewhere raises CW-006.
 *   When omitted, CW-006 stays silent rather than guessing.
 * @returns {{eventsAnalyzed:number, providers:object, summary:object, findings:object[]}}
 */
export function analyzeEvents(input, options = {}) {
  const rawEvents = parseInput(input);
  const findings = [];
  const providers = {};
  let invalid = 0;

  rawEvents.forEach((raw, index) => {
    const event = normalizeEvent(raw, index);
    if (!event.valid) {
      invalid += 1;
      return;
    }
    providers[event.provider] = (providers[event.provider] ?? 0) + 1;
    for (const detector of DETECTORS) {
      const result = detector.detect(event, options);
      if (result) findings.push(result);
    }
  });

  findings.sort((a, b) =>
    (SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]) ||
    String(a.time ?? '').localeCompare(String(b.time ?? '')) ||
    a.detectionId.localeCompare(b.detectionId));

  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const byDetection = {};
  for (const f of findings) {
    bySeverity[f.severity] = (bySeverity[f.severity] ?? 0) + 1;
    byDetection[f.detectionId] = (byDetection[f.detectionId] ?? 0) + 1;
  }

  return {
    eventsAnalyzed: rawEvents.length - invalid,
    invalidEvents: invalid,
    providers,
    summary: {
      totalFindings: findings.length,
      bySeverity,
      byDetection,
      highestSeverity: findings.length ? findings[0].severity : null,
    },
    findings,
  };
}
