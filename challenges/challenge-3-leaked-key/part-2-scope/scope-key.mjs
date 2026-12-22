// STEP 1: this part never calls AWS. It reads the log from part 1 and answers "what did the stranger do?".
import '../../../toolkit/guard-offline.js';
import { main } from '../../../toolkit/part.js';
import { countBy, loadEvents } from '../part-1-event-log/inspect-log.mjs';

export const title = 'Challenge 3, part 2: scope the damage';

export const LEAKED_KEY = 'AKIADAFTARLEAK000001';
export const TRUSTED_IPS = ['198.51.100.10']; // the CI server, where this key legitimately lives

// 's3.amazonaws.com' + 'GetObject' -> 's3:GetObject'
const serviceOf = (e) => e.eventSource.split('.')[0];
const callName = (e) => `${serviceOf(e)}:${e.eventName}`;
const distinct = (values) => [...new Set(values)].sort();

// STEP 2: everything the key did from an address we do not trust (your turn).
// Returns { keyId, owner, trustedCalls, suspect: { calls, failed, firstSeen, lastSeen, sourceIps, regions,
//           byEvent: [[name, count], ...], objectsRead, instancesLaunched, writes } }
//   byEvent         every call; a failed one is counted apart, as "service:name (errorCode)"
//   failed          calls with an errorCode
//   objectsRead     distinct "bucket/key" read by a successful GetObject
//   instancesLaunched  ids in the responseElements.instances of successful RunInstances calls
//   writes          names of successful calls that are not read-only, sorted and distinct
// Part 3 also needs these for the plan and the runbook:
//   logEvents, logKeys  size of the whole log          trustedIps  the addresses we trusted
//   suspect.succeeded, minutes, services, bucketsRead, reads (successful read-only calls)
//   suspect.instances       [{ id, region }] for each server that really started
//   suspect.failedByEvent   [["service:name region errorCode", count], ...]: tried, but did not happen
export function scopeKey(events, keyId, trustedIps) {
  const mine = events.filter((e) => e.userIdentity.accessKeyId === keyId);
  const suspect = mine.filter((e) => !trustedIps.includes(e.sourceIPAddress));
  const failed = suspect.filter((e) => e.errorCode);
  const succeeded = suspect.filter((e) => !e.errorCode);

  const times = suspect.map((e) => e.eventTime).sort();
  const firstSeen = times[0] ?? null;
  const lastSeen = times.at(-1) ?? null;

  // Only successful calls count as something the stranger did.
  const objects = succeeded.filter((e) => callName(e) === 's3:GetObject').map((e) => e.requestParameters);
  const instances = succeeded
    .filter((e) => callName(e) === 'ec2:RunInstances')
    .flatMap((e) => (e.responseElements?.instances ?? []).map((id) => ({ id, region: e.awsRegion })));

  return {
    keyId,
    owner: mine[0]?.userIdentity.userName ?? null,
    logEvents: events.length,
    logKeys: distinct(events.map((e) => e.userIdentity.accessKeyId)).length,
    trustedIps,
    trustedCalls: mine.length - suspect.length,
    suspect: {
      calls: suspect.length,
      failed: failed.length,
      succeeded: succeeded.length,
      firstSeen,
      lastSeen,
      minutes: suspect.length ? Math.round((Date.parse(lastSeen) - Date.parse(firstSeen)) / 60000) : 0,
      sourceIps: distinct(suspect.map((e) => e.sourceIPAddress)),
      regions: distinct(suspect.map((e) => e.awsRegion)),
      services: distinct(suspect.map(serviceOf)),
      byEvent: countBy(suspect, (e) => (e.errorCode ? `${callName(e)} (${e.errorCode})` : callName(e))),
      failedByEvent: countBy(failed, (e) => `${callName(e)} ${e.awsRegion} ${e.errorCode}`),
      objectsRead: new Set(objects.map((o) => `${o.bucketName}/${o.key}`)).size,
      bucketsRead: distinct(objects.map((o) => o.bucketName)),
      instancesLaunched: new Set(instances.map((i) => i.id)).size,
      instances,
      reads: distinct(succeeded.filter((e) => e.readOnly).map((e) => e.eventName)),
      writes: distinct(succeeded.filter((e) => !e.readOnly).map((e) => e.eventName)),
    },
  };
}

export async function run() {
  const scope = scopeKey(loadEvents(), LEAKED_KEY, TRUSTED_IPS);
  const s = scope.suspect;
  return {
    facts: [
      ['Key', `${scope.keyId} (belongs to ${scope.owner})`],
      ['Normal calls from the CI server', String(scope.trustedCalls)],
      ['Calls from the stranger', `${s.calls} (${s.succeeded} succeeded, ${s.failed} failed)`],
      ['First and last call', `${s.firstSeen} to ${s.lastSeen} (${s.minutes} minutes)`],
      ['Source addresses and regions', `${s.sourceIps.join(' ')}; ${s.regions.join(' ')}`],
      ['Services called', s.services.join(', ')],
      ['Notes read', `${s.objectsRead} (from ${s.bucketsRead.join(', ') || 'no bucket'})`],
      ['Servers started', `${s.instancesLaunched} (${s.instances.map((i) => `${i.id} in ${i.region}`).join(', ') || 'none'})`],
      ['Read-only calls that worked', s.reads.join(', ') || 'none'],
      ['Things changed', s.writes.join(', ') || 'none'],
    ],
    head: ['Call (service:name)', 'Times'],
    rows: s.byEvent.map(([name, count]) => [name, count]),
    extra: { head: ['Failed attempt (service:name region error)', 'Times'], rows: s.failedByEvent },
    chart: {
      title: 'What the stranger did with the key (calls)',
      unit: 'calls',
      bars: s.byEvent.slice(0, 6).map(([name, count]) => ({ label: name, value: count })),
    },
  };
}

main(import.meta.url, run);
