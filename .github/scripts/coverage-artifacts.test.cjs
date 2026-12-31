'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {select, producerName, listJobs, main} = require('./coverage-artifacts.cjs');
const {TARGETS, prefixFor} = require('./coverage-audit.cjs');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const expected = {sha: 'a'.repeat(40), run: '123', attempt: '3'};
const env = {GITHUB_REPOSITORY: 'owner/repo', GITHUB_RUN_ID: '123', GITHUB_RUN_ATTEMPT: '3',
  GITHUB_SHA: expected.sha, GITHUB_TOKEN: 'test-token'};
function job(profile, target, attempt = 1, start = '2026-12-01T17:28:00Z') {
  return {name: producerName(profile, target, '1.98.1'), head_sha: expected.sha, run_id: 123,
    run_attempt: attempt, status: 'completed', conclusion: 'success', started_at: start,
    completed_at: new Date(Date.parse(start) + 60000).toISOString()};
}
function history(profile) {
  return TARGETS[profile].flatMap(target => {
    const first = job(profile, target);
    return [first, {...first, run_attempt: 2}, {...first, run_attempt: 3}];
  });
}
for (const profile of ['primary', 'tooling', 'extended']) {
  test(profile + ': collector-only reruns use original successful executions', () => {
    const selected = select(profile, history(profile), expected, '1.98.1');
    for (const target of TARGETS[profile]) {
      assert.equal(selected.attempts[target], '1');
      assert.equal(selected.names[target], prefixFor(profile, target) + '-attempt-1');
    }
  });
  test(profile + ': partial producer reruns select mixed original attempts', () => {
    const jobs = history(profile), target = TARGETS[profile].at(-1);
    for (const old of jobs.filter(j => j.name === producerName(profile, target, '1.98.1'))) {
      if (old.run_attempt === 1) old.conclusion = 'cancelled';
      else Object.assign(old, job(profile, target, old.run_attempt, '2026-12-05T15:36:00Z'));
    }
    const selected = select(profile, jobs, expected, '1.98.1');
    assert.equal(selected.attempts[target], '2');
    assert.equal(selected.attempts[TARGETS[profile][0]], '1');
  });
  test(profile + ': full reruns select newly generated evidence', () => {
    const jobs = history(profile);
    for (const current of jobs.filter(j => j.run_attempt === 3)) {
      current.started_at = '2026-12-31T01:00:00Z';
      current.completed_at = '2026-12-31T01:01:00Z';
    }
    assert.ok(Object.values(select(profile, jobs, expected, '1.98.1').attempts).every(a => a === '3'));
  });
}
for (const [label, change, message] of [
  ['latest failed job', j => { j.conclusion = 'failure'; }, /did not succeed/],
  ['latest cancelled job', j => { j.conclusion = 'cancelled'; }, /did not succeed/],
  ['unfinished job', j => { j.status = 'in_progress'; }, /did not succeed/],
  ['different run', j => { j.run_id++; }, /revision\/run mismatch/],
  ['different revision', j => { j.head_sha = 'b'.repeat(40); }, /revision\/run mismatch/],
  ['future attempt', j => { j.run_attempt = 4; }, /Invalid coverage producer attempt/],
  ['invalid attempt', j => { j.run_attempt = '3'; }, /Invalid coverage producer attempt/],
  ['missing execution time', j => { j.started_at = null; }, /execution times/],
]) test('never falls back to older evidence after ' + label, () => {
  const jobs = history('primary');
  change(jobs[2]);
  assert.throws(() => select('primary', jobs, expected, '1.98.1'), message);
});
test('requires every target and an unambiguous producer', () => {
  const jobs = history('primary');
  assert.throws(() => select('primary', jobs.slice(3), expected, '1.98.1'), /Missing coverage producer/);
  assert.throws(() => select('primary', [...jobs, jobs[2]], expected, '1.98.1'), /Ambiguous/);
});
test('reads all job history pages with Actions read authentication', async () => {
  const requests = [];
  const jobs = await listJobs(env, async (url, options) => {
    requests.push(url);
    assert.equal(options.headers.Authorization, 'Bearer test-token');
    return {ok: true, json: async () => ({jobs: requests.length === 1 ? Array(100).fill({}) : history('primary')})};
  });
  assert.equal(jobs.length, 109);
  assert.match(requests[0], /filter=all&per_page=100&page=1$/);
  assert.match(requests[1], /page=2$/);
});
test('API errors are fatal and do not expose credentials', async () => {
  await assert.rejects(listJobs(env, async () => ({ok: false, status: 403})), /^Error: Cannot read coverage producer jobs: HTTP 403$/);
  await assert.rejects(listJobs(env, async () => ({ok: true, json: async () => ({})})), /Invalid GitHub jobs response/);
});
test('entrypoint emits exact artifact names and the attempt map for collectors', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'fs2-artifacts-test-'));
  t.after(() => {
    assert.equal(path.dirname(root), os.tmpdir());
    assert.ok(path.basename(root).startsWith('fs2-artifacts-test-'));
    fs.rmSync(root, {recursive: true, force: true});
  });
  fs.mkdirSync(path.join(root, '.github'));
  fs.writeFileSync(path.join(root, '.github/coverage-policy.json'), JSON.stringify({toolchain: '1.98.1'}));
  const output = path.join(root, 'outputs');
  await main(['tooling'], {...env, GITHUB_OUTPUT: output}, async () => ({ok: true,
    json: async () => ({jobs: history('tooling')})}), root);
  const lines = fs.readFileSync(output, 'utf8').trim().split('\n');
  const attempts = JSON.parse(lines.shift().slice('attempts='.length));
  assert.equal(attempts['aarch64-apple-darwin'], '1');
  assert.ok(lines.includes('aarch64_apple_darwin=coverage-tooling-aarch64-apple-darwin-attempt-1'));

  const event = path.join(root, 'event.json'), prOutput = path.join(root, 'pr-outputs');
  fs.writeFileSync(event, JSON.stringify({pull_request: {head: {sha: expected.sha}}}));
  await main(['tooling'], {...env, GITHUB_OUTPUT: prOutput, GITHUB_SHA: 'b'.repeat(40),
    GITHUB_EVENT_NAME: 'pull_request', GITHUB_EVENT_PATH: event}, async () => ({ok: true,
    json: async () => ({jobs: history('tooling')})}), root);
  assert.equal(fs.readFileSync(prOutput, 'utf8'), fs.readFileSync(output, 'utf8'));
  fs.writeFileSync(event, '{}');
  await assert.rejects(main(['tooling'], {...env, GITHUB_OUTPUT: prOutput,
    GITHUB_EVENT_NAME: 'pull_request', GITHUB_EVENT_PATH: event}, undefined, root), /Invalid workflow run revision/);
});
