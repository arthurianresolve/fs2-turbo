'use strict';

const fs = require('node:fs');
const {TARGETS, prefixFor, readRegular} = require('./coverage-audit.cjs');

function requireValue(value, message) { if (!value) throw new Error(message); }
function producerName(profile, target, toolchain) {
  if (profile === 'primary') return `Coverage / ${target} / Rust ${toolchain}`;
  if (profile === 'tooling') return `Tooling coverage / ${target}`;
  if (profile === 'extended') return `Supplemental coverage / ${target}`;
  throw new Error('Unsupported coverage producer profile');
}

// Select from job history, never from whichever older artifacts happen to exist.
// GitHub copies successful jobs into later attempts with new IDs/run_attempts,
// but preserves their execution timestamps. Follow those copies to the producer.
function select(profile, jobs, expected, toolchain) {
  requireValue(['primary', 'tooling', 'extended'].includes(profile), 'Unsupported coverage producer profile');
  requireValue(/^[1-9]\d*$/.test(expected.attempt), 'Invalid collection attempt');
  const attempts = {}, names = {};
  for (const target of TARGETS[profile]) {
    const name = producerName(profile, target, toolchain);
    const matches = jobs.filter(job => job.name === name);
    requireValue(matches.length, 'Missing coverage producer: ' + name);
    for (const job of matches) {
      requireValue(String(job.run_id) === expected.run && job.head_sha === expected.sha,
        'Coverage producer revision/run mismatch: ' + name);
      requireValue(Number.isSafeInteger(job.run_attempt) && job.run_attempt > 0
        && BigInt(job.run_attempt) <= BigInt(expected.attempt), 'Invalid coverage producer attempt: ' + name);
    }
    const latest = matches.filter(job => job.run_attempt === Math.max(...matches.map(job => job.run_attempt)));
    requireValue(latest.length === 1, 'Ambiguous coverage producer: ' + name);
    const job = latest[0];
    requireValue(job.status === 'completed' && job.conclusion === 'success',
    'Latest coverage producer did not succeed: ' + name);
    requireValue(Number.isFinite(Date.parse(job.started_at)) && Number.isFinite(Date.parse(job.completed_at))
      && Date.parse(job.completed_at) >= Date.parse(job.started_at), 'Invalid coverage execution times: ' + name);
    const execution = matches.filter(previous => previous.started_at === job.started_at
      && previous.completed_at === job.completed_at && previous.status === 'completed' && previous.conclusion === 'success');
    const attempt = Math.min(...execution.map(previous => previous.run_attempt));
    attempts[target] = String(attempt);
    names[target] = prefixFor(profile, target) + '-attempt-' + attempt;
  }
  return {attempts, names};
}

async function listJobs(env, request = fetch) {
  requireValue(/^[\w.-]+\/[\w.-]+$/.test(env.GITHUB_REPOSITORY || '')
    && /^[1-9]\d*$/.test(env.GITHUB_RUN_ID || '') && env.GITHUB_TOKEN,
  'GitHub repository, run ID and Actions read token required');
  const jobs = [];
  for (let page = 1; page <= 100; page++) {
    const url = `${env.GITHUB_API_URL || 'https://api.github.com'}/repos/${env.GITHUB_REPOSITORY}`
      + `/actions/runs/${env.GITHUB_RUN_ID}/jobs?filter=all&per_page=100&page=${page}`;
    const response = await request(url, {headers: {
      Accept: 'application/vnd.github+json', Authorization: 'Bearer ' + env.GITHUB_TOKEN,
      'X-GitHub-Api-Version': '2022-11-28',
    }, signal: AbortSignal.timeout(30000)});
    requireValue(response.ok, 'Cannot read coverage producer jobs: HTTP ' + response.status);
    const result = await response.json();
    requireValue(Array.isArray(result.jobs), 'Invalid GitHub jobs response');
    jobs.push(...result.jobs);
    if (result.jobs.length < 100) return jobs;
  }
  throw new Error('Coverage producer job history exceeds pagination limit');
}

async function main(args = process.argv.slice(2), env = process.env, request = fetch, root = process.cwd()) {
  requireValue(args.length === 1 && env.GITHUB_OUTPUT, 'Usage: coverage-artifacts.cjs PROFILE');
  const policy = JSON.parse(readRegular(root, '.github/coverage-policy.json'));
  // PR job metadata identifies the head commit; receipts identify GITHUB_SHA,
  // the tested merge commit. The collector still checks that exact checkout.
  const runSha = env.GITHUB_EVENT_NAME === 'pull_request'
    ? JSON.parse(fs.readFileSync(env.GITHUB_EVENT_PATH, 'utf8')).pull_request?.head?.sha
    : env.GITHUB_SHA;
  requireValue(/^[a-f0-9]{40}$/.test(runSha || ''), 'Invalid workflow run revision');
  const selected = select(args[0], await listJobs(env, request), {
    sha: runSha, run: env.GITHUB_RUN_ID, attempt: env.GITHUB_RUN_ATTEMPT,
  }, policy.toolchain);
  const outputs = ['attempts=' + JSON.stringify(selected.attempts),
    ...Object.entries(selected.names).map(([target, name]) => target.replaceAll('-', '_') + '=' + name)];
  fs.appendFileSync(env.GITHUB_OUTPUT, outputs.join('\n') + '\n');
  console.log(JSON.stringify({profile: args[0], producer_attempts: selected.attempts}));
}

module.exports = {producerName, select, listJobs, main};
if (require.main === module) main().catch(error => { console.error(error.message); process.exitCode = 1; });
