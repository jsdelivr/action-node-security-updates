import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import semver from 'semver';
import { findUpdates, loadSources, updatePackage } from '../src/updates.js';

const index = [
	{ version: 'v26.2.1', date: '2026-06-02', security: true },
	{ version: 'v24.4.0', date: '2026-06-03', security: false },
	{ version: 'v24.3.1', date: '2026-06-02', security: true },
	{ version: 'v24.2.1', date: '2026-05-02', security: true },
	{ version: 'v22.8.1', date: '2026-06-02', security: true },
];

async function find (range, options = {}) {
	return findUpdates(range, { index, ...options });
}

test('selects security fixes within the existing major, excluding normal releases', async () => {
	let result = await find('>=24.0.0 <25');
	assert.equal(result.range, '^24.3.1');
	assert.deepEqual(result.updates.map(update => update.version), [ '24.3.1' ]);
});

test('updates independent OR branches for any security release', async () => {
	let result = await find('^22.0.0 || ^24.0.0');
	assert.equal(result.range, '^22.8.1 || ^24.3.1');
});

test('does nothing when the minimum already includes all security fixes', async () => {
	let result = await find('>=24.3.1', {});
	assert.equal(result.range, '>=24.3.1');
	assert.deepEqual(result.updates, []);
});

test('handles common engines notations', async () => {
	assert.equal((await find('24')).range, '^24.3.1');
	assert.equal((await find('^24')).range, '^24.3.1');
	assert.equal((await find('>= 24')).range, '>=24.3.1');
});

test('does not turn an open-ended minimum into an upgrade to another major', async () => {
	assert.equal((await find('>=24')).range, '>=24.3.1');
});

test('advances exact versions and normalizes major wildcards without adding majors', async () => {
	assert.equal((await find('24.0.0')).range, '24.3.1');
	assert.equal((await find('24.x')).range, '^24.3.1');
});

test('uses caret notation for equivalent major bounds while retaining other constraints', async () => {
	for (let [ before, after ] of [
		[ '~24', '^24.3.1' ],
		[ '>=24.0.0 <25.0.0-0', '^24.3.1' ],
		[ '>=24.0.0 <24.4', '>=24.3.1 <24.4' ],
		[ '~24.3', '>=24.3.1 <24.4.0-0' ],
		[ '24.3.x', '>=24.3.1 <24.4.0-0' ],
		[ '>=24.0.0 <=25.0.0', '>=24.3.1 <=25.0.0' ],
		[ '>=24.0.0 <25.0.0-beta.1', '>=24.3.1 <25.0.0-beta.1' ],
	]) {
		let result = await find(before);
		assert.equal(result.range, after, before);

		for (let version of [ '24.3.0', '24.3.1', '24.3.9', '24.4.0', '24.9.0', '25.0.0-alpha.1', '25.0.0' ]) {
			assert.equal(semver.satisfies(version, result.range), semver.gte(version, '24.3.1') && semver.satisfies(version, before), `${before}: ${version}`);
		}
	}
});

test('rewrites updated major-only OR branches as independent caret ranges', async () => {
	let result = await find('22 || 24');
	assert.equal(result.range, '^22.8.1 || ^24.3.1');
	assert.equal((await find(result.range)).range, result.range);
});

for (let range of [ '~24', '~24.x', '~24.3', '~24.3.0' ]) {
	test(`preserves the upper bound when raising ${range}`, async () => {
		let result = await find(range);
		assert.equal(semver.minVersion(result.range).version, '24.3.1');

		for (let version of [ '24.3.1', '24.3.9', '24.4.0', '24.9.0', '25.0.0' ]) {
			assert.equal(semver.satisfies(version, result.range), semver.satisfies(version, range), version);
		}
	});
}

test('preserves tilde upper bounds inside OR ranges', async () => {
	let result = await find('~24 || ^26.0.0');
	assert.equal(semver.satisfies('24.9.0', result.range), true);
	assert.equal(semver.satisfies('25.0.0', result.range), false);
	assert.equal(semver.satisfies('26.3.0', result.range), true);
});

test('unpublished fixes and normal releases alone do not qualify', async () => {
	let result = await find('>=24', { index: index.filter(release => !release.security) });
	assert.deepEqual(result.updates, []);
});

test('accepts published security releases without advisory data', async () => {
	let result = await findUpdates('^22.23.4 || ^24.22.1', {
		index: [
			{ version: 'v22.23.5', security: true },
			{ version: 'v24.22.3', security: true },
		],
	});
	assert.equal(result.range, '^22.23.5 || ^24.22.3');
});

test('combines published security releases with CVE fixes across CIRCL pages and sources', async (t) => {
	let affected = { vendor: 'NodeJS', product: 'Node', defaultStatus: 'unaffected' };
	let range = { version: '26.0.0', status: 'affected', versionType: 'semver' };
	let record = (id, items, state = 'PUBLISHED') => [ id, { cveMetadata: { state }, containers: { cna: { affected: items } } }];
	let fix = record('cve-2026-143945', [{ ...affected, versions: [{ ...range, lessThan: '26.15.1' }] }]);
	let other = record('other', [{
		...affected,
		versions: [
			{ ...range, version: '26.0', lessThan: '26.15.3' },
			{ ...range, version: '26.15.2', lessThan: '26.15.2' },
			{ ...range, version: '25.0.0', lessThan: '25.*' },
			{ ...range, lessThanOrEqual: '26.15.2' },
			{ ...range, status: 'unaffected', lessThan: '26.15.4' },
			{ ...range, version: '26.15.4', versionType: 'custom', lessThan: '26.15.5' },
			{ ...range, version: '26.16.0-rc.0', lessThan: '26.16.0-rc.1' },
		],
	}]);
	let item = { ...affected, versions: [{ ...range, lessThan: '26.15.2' }] };
	let unrelated = record('unrelated', [
		{ ...item, product: 'other' },
		{ ...item, vendor: 'other' },
		{ ...item, defaultStatus: 'affected' },
	]);
	let rejected = record('rejected', [ item ], 'REJECTED');

	t.mock.method(globalThis, 'fetch', async (url) => {
		if (url === 'https://nodejs.org/dist/index.json') {
			return Response.json([ ...index, { version: 'v26.15.1', security: false }, { version: 'v26.15.2', security: false }]);
		}

		assert.match(url, /^https:\/\/cve\.circl\.lu\/api\/vulnerability\/search\/nodejs\/node\?page=[12]&per_page=100$/);
		let page = Number(new URL(url).searchParams.get('page'));
		let results = page === 1 ? { nvd: [ other, unrelated, rejected ] } : { nvd: [ fix ], cvelistv5: [ fix ] };
		return Response.json({ page, page_size: 3, total_count: 5, results });
	});

	let sources = await loadSources();
	assert.deepEqual(sources.fixes, new Set([ '26.15.1', '26.15.3' ]));
	let result = await findUpdates('^22.24.0 || ^24.24.0 || ^26.15.0', sources);
	assert.equal(result.range, '^22.24.0 || ^24.24.0 || ^26.15.1');
	assert.equal((await findUpdates('^24.0.0', sources)).range, '^24.3.1');
});

for (let [ name, versions, expected ] of [
	[ 'uses the transition instead of an already unaffected upper bound', [{
		version: '26.0.0',
		lessThan: '26.16.0',
		changes: [{ at: '26.15.1', status: 'unaffected' }],
	}], '26.15.1' ],
	[ 'sorts changes and handles reintroduced vulnerabilities', [{
		version: '26.0.0',
		lessThanOrEqual: '26.16.0',
		changes: [
			{ at: '26.15.3', status: 'unaffected' },
			{ at: '26.15.1', status: 'unaffected' },
			{ at: '26.15.2', status: 'affected' },
		],
	}], '26.15.3' ],
	[ 'rejects a bound covered by another affected range', [
		{ version: '26.0.0', lessThan: '26.15.1' },
		{ version: '26.15.1', lessThan: '26.17.0' },
	], '26.15.0' ],
	[ 'rejects both boundaries of an unknown sibling', [
		{ version: '26.0.0', lessThan: '26.15.1' },
		{ version: '26.15.1', lessThan: '26.15.3', status: 'unknown' },
	], '26.15.0' ],
	[ 'lets custom ranges block fixes without identifying new ones', [
		{ version: '26.0.0', lessThan: '26.15.1' },
		{ version: '26.15.1', lessThan: '26.15.3', versionType: 'custom' },
	], '26.15.0' ],
	[ 'skips ambiguous fixes when an affected range cannot be interpreted', [
		{ version: '26.0.0', lessThan: '26.15.1' },
		{ version: 'unspecified', lessThan: '26.*' },
	], '26.15.0' ],
	[ 'keeps fixes outside an ambiguous interval', [
		{ version: '26.0.0', lessThan: '26.15.1' },
		{ version: 'unspecified', lessThan: '12.0.0' },
	], '26.15.1' ],
	[ 'blocks possible overlaps with unreadable changes', [
		{ version: '26.0.0', lessThan: '26.15.1' },
		{ version: '26.0.0', lessThan: '26.*', status: 'unaffected', changes: [{ at: 'unspecified', status: 'affected' }] },
	], '26.15.0' ],
	[ 'checks exact versions and inclusive bounds', [
		{ version: '26.0.0', lessThan: '26.15.1' },
		{ version: '26.15.1', status: 'unknown' },
		{ version: '26.15.2', lessThan: '26.15.3' },
		{ version: '26.15.3', lessThanOrEqual: '26.15.3', status: 'unknown' },
	], '26.15.0' ],
]) {
	test(name, async (t) => {
		let affected = [{
			vendor: 'nodejs',
			product: 'node',
			defaultStatus: 'unaffected',
			versions: versions.map(entry => ({ status: 'affected', versionType: 'semver', ...entry })),
		}];
		let record = { cveMetadata: { state: 'PUBLISHED' }, containers: { cna: { affected } } };
		let releases = [ '26.15.1', '26.15.3', '26.16.0' ].map(version => ({ version, security: false }));
		t.mock.method(globalThis, 'fetch', async url => Response.json(url.includes('nodejs.org') ? releases
			: { page: 1, page_size: 100, total_count: 1, results: { nvd: [ [ 'cve', record ] ] } }));

		assert.equal((await findUpdates('^26.15.0')).range, `^${expected}`);
	});
}

for (let data of [
	{ results: {} },
	{ page: 1, page_size: 100, total_count: 0, results: {} },
	{ page: 1, page_size: 100, total_count: 2, results: { nvd: [ [ 'other', {}] ] } },
]) {
	test(`rejects invalid CIRCL pagination: ${JSON.stringify(data)}`, async (t) => {
		t.mock.method(globalThis, 'fetch', async () => Response.json(data));
		await assert.rejects(loadSources(), /CIRCL/);
	});
}

for (let index of [ null, {}, [] ]) {
	test(`rejects an invalid release index: ${JSON.stringify(index)}`, async () => {
		await assert.rejects(findUpdates('>=24', { index }), /Invalid Node.js release index/);
	});
}

test('network errors remain errors rather than being treated as no update', async (t) => {
	t.mock.method(globalThis, 'fetch', async () => new Response('unavailable', { status: 503 }));
	await assert.rejects(loadSources(), /HTTP 503/);
});

test('does not widen an upper bound to fit a security update', async () => {
	await assert.rejects(find('>=24.0.0 <24.2'), /upper bound|outside/i);
});

test('rejects missing version floors', async () => {
	await assert.rejects(find('*'), /minimum/i);
});

test('updates only engine values, keeps formatting, and synchronizes lockfile metadata', async (t) => {
	let directory = await mkdtemp(path.join(tmpdir(), 'node-security-'));
	t.after(() => rm(directory, { recursive: true, force: true }));
	let original = '{\r\n  "name": "service",\r\n  "engines": { "node": ">=24", "npm": ">=10" }\r\n}\r\n';
	await writeFile(path.join(directory, 'package.json'), original);
	await writeFile(path.join(directory, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: { '': { engines: { node: '>=24' } }, 'node_modules/test': { version: '1.0.0' } } }));
	let result = await updatePackage(path.join(directory, 'package.json'), { index });
	assert.equal(await readFile(path.join(directory, 'package.json'), 'utf8'), original.replace('>=24', '>=24.3.1'));
	let lock = JSON.parse(await readFile(path.join(directory, 'package-lock.json'), 'utf8'));
	assert.equal(lock.packages[''].engines.node, '>=24.3.1');
	assert.equal(lock.packages['node_modules/test'].version, '1.0.0');
	assert.equal(result.files.length, 2);
});

test('waits for root Dockerfile images before changing a nested manifest or lockfile', async (t) => {
	let directory = await mkdtemp(path.join(tmpdir(), 'node-security-deferred-'));
	t.after(() => rm(directory, { recursive: true, force: true }));
	let filename = path.join(directory, 'packages/service/package.json');
	let lockfile = path.join(path.dirname(filename), 'package-lock.json');
	let original = JSON.stringify({ engines: { node: '24' } });
	let lock = JSON.stringify({ packages: { '': { engines: { node: '24' } } } });
	let workspace = directory;
	await mkdir(path.dirname(filename), { recursive: true });
	await writeFile(path.join(workspace, 'Dockerfile'), 'FROM node:24-slim');
	await writeFile(filename, original);
	await writeFile(lockfile, lock);
	let result = await updatePackage(filename, {
		index,
		workspace,
		inspectImage: async () => ({ os: 'linux', architecture: 'amd64', config: { Env: [ 'NODE_VERSION=24.2.1' ] } }),
	});
	assert.equal(result.range, '24');
	assert.deepEqual(result.updates, []);
	assert.deepEqual(result.files, []);
	assert.equal(result.pendingImages.length, 1);
	assert.equal(await readFile(filename, 'utf8'), original);
	assert.equal(await readFile(lockfile, 'utf8'), lock);

	result = await updatePackage(filename, {
		index,
		workspace,
		inspectImage: async () => ({ config: { Env: [ 'NODE_VERSION=24.3.1' ] } }),
	});

	assert.equal(result.range, '^24.3.1');
	assert.equal(result.files.length, 2);
	assert.equal(JSON.parse(await readFile(filename, 'utf8')).engines.node, '^24.3.1');
	assert.equal(JSON.parse(await readFile(lockfile, 'utf8')).packages[''].engines.node, '^24.3.1');

	result = await updatePackage(filename, { index, workspace, inspectImage: () => { throw new Error('should not inspect without updates'); } });
	assert.deepEqual(result.updates, []);
	assert.deepEqual(result.files, []);
	assert.equal(result.pendingImages, undefined);
});
