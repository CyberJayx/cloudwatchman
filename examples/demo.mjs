// CloudWatchman demo — analyses the bundled SYNTHETIC samples.
// Run: node examples/demo.mjs
import {
  analyzeEvents,
  allSyntheticEvents,
  DEMO_EXPECTED_REGIONS,
  SYNTHETIC_NOTICE,
} from '../src/index.js';

console.log('CloudWatchman — cloud audit-log detection pack (demo)');
console.log(SYNTHETIC_NOTICE);
console.log(`Expected regions: ${DEMO_EXPECTED_REGIONS.join(', ')}`);
console.log('');

const result = analyzeEvents(allSyntheticEvents, { expectedRegions: DEMO_EXPECTED_REGIONS });

console.log(
  `Analysed ${result.eventsAnalyzed} events ` +
  `(${Object.entries(result.providers).map(([p, n]) => `${p}: ${n}`).join(', ')}) ` +
  `-> ${result.summary.totalFindings} findings ` +
  `(critical ${result.summary.bySeverity.critical}, high ${result.summary.bySeverity.high}, medium ${result.summary.bySeverity.medium})`,
);
console.log('');

for (const f of result.findings) {
  console.log(`[${f.severity.toUpperCase()}] ${f.detectionId} ${f.title} (${f.provider}, MITRE ${f.mitre.id})`);
  console.log(`  ${f.summary}`);
  console.log(`  First playbook step: ${f.recommendation}`);
}

console.log('');
console.log('Defensive/offline only: no cloud API calls, no scanning, no credentials handled.');
