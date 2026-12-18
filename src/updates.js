import { readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { applyEdits, modify } from 'jsonc-parser';
import semver from 'semver';
import { checkDockerImages } from './docker-images.js';

async function fetchJson (url) {
	let response = await fetch(url, { signal: AbortSignal.timeout(30_000) });

	if (!response.ok) {
		throw new Error(`Unable to fetch ${url}: HTTP ${response.status}`);
	}

	return response.json();
}

function getFixedVersions (versions) {
	let candidates = [];
	let blocked = [];

	for (let range of versions) {
		let upper = range.lessThan ?? range.lessThanOrEqual;

		if (!upper) {
			if (range.status !== 'unaffected' && semver.valid(range.version)) {
				blocked.push(range.version);
			}

			continue;
		}

		let start = range.version && semver.validRange(range.version) && semver.minVersion(range.version);
		let end = semver.valid(range.lessThan);
		let limit = semver.validRange(end ? `<${end}` : `<=${upper}`);

		if (!start || !limit || range.changes?.some(change => !semver.valid(change.at))) {
			// Use any readable bounds to exclude possible overlaps, without inferring a fix.
			if (range.status !== 'unaffected' || range.changes?.length) {
				blocked.push(`>=${start || '0.0.0'} ${limit || '*'}`);
			}

			continue;
		}

		if (!semver.satisfies(start, limit, { includePrerelease: true })) {
			continue;
		}

		// A concrete exclusive bound returns to the product's default unaffected status.
		let status = range.status;
		let changes = (range.changes ?? []).filter(change => semver.gte(change.at, start)
			&& semver.satisfies(change.at, limit, { includePrerelease: true }))
			.sort((a, b) => semver.compare(a.at, b.at));

		if (end) {
			changes.push({ at: end, status: 'unaffected' });
		}

		for (let change of changes) {
			let at = semver.valid(change.at);

			if (status !== 'unaffected') {
				blocked.push(`>=${start} <${at}`);
			}

			if (range.versionType === 'semver' && status === 'affected' && change.status === 'unaffected' && semver.gt(at, start)) {
				candidates.push(at);
			}

			start = at;
			status = change.status;
		}

		if (status !== 'unaffected') {
			blocked.push(`>=${start} ${limit}`);
		}
	}

	return candidates.filter(version => !semver.prerelease(version) && !blocked.some(range => semver.satisfies(version, range)));
}

async function loadCveFixes () {
	let fixes = new Set();

	for (let page = 1; ; page++) {
		let data = await fetchJson(`https://cve.circl.lu/api/vulnerability/search/nodejs/node?page=${page}&per_page=100`);
		let { results, total_count: total, page_size: size } = data;

		if (data.page !== page || !Number.isInteger(size) || size < 1 || !Number.isInteger(total) || total < 1
			|| !results || typeof results !== 'object' || Array.isArray(results)) {
			throw new Error('Invalid CIRCL vulnerability search response.');
		}

		let records = Object.values(results).flat();

		if (records.length !== Math.min(size, total - (page - 1) * size)) {
			throw new Error('Incomplete CIRCL vulnerability search page.');
		}

		for (let [ , record ] of records) {
			if (record?.cveMetadata?.state !== 'PUBLISHED') {
				continue;
			}

			for (let item of record.containers?.cna?.affected ?? []) {
				if (!/^node\.?js$/i.test(item.vendor) || !/^node(?:\.?js)?$/i.test(item.product) || item.defaultStatus !== 'unaffected') {
					continue;
				}

				for (let fix of getFixedVersions(item.versions ?? [])) {
					fixes.add(fix);
				}
			}
		}

		if (page * size >= total) {
			return fixes;
		}
	}
}

export async function loadSources () {
	let [ index, fixes ] = await Promise.all([ fetchJson('https://nodejs.org/dist/index.json'), loadCveFixes() ]);
	return { index, fixes };
}

export async function findUpdates (range, options = {}) {
	if (typeof range !== 'string' || !semver.validRange(range)) {
		throw new Error('package.json must declare a valid engines.node minimum.');
	}

	let branches = range.split('||').map(part => part.trim());
	let minimums = branches.map(branch => semver.minVersion(branch));

	if (minimums.some(minimum => !minimum || minimum.major === 0 || minimum.prerelease.length)) {
		throw new Error('Each engines.node branch must have a stable, explicit Node.js major minimum.');
	}

	let { index, fixes } = options.index === undefined ? await loadSources() : options;

	if (!Array.isArray(index) || !index.length) {
		throw new Error('Invalid Node.js release index.');
	}

	let updates = [];

	for (let i = 0; i < branches.length; i++) {
		let minimum = minimums[i];
		let candidates = index.filter((release) => {
			let version = semver.valid(release.version);
			return version && (release.security === true || fixes?.has(version))
				&& semver.major(version) === minimum.major && semver.gt(version, minimum);
		}).sort((a, b) => semver.rcompare(a.version, b.version));

		for (let candidate of candidates) {
			let version = semver.clean(candidate.version);

			let branch = branches[i];

			if (!semver.valid(branch) && !semver.satisfies(version, branch)) {
				throw new Error(`Security fix ${version} is outside the engines.node upper bound ${branch}; update that range manually.`);
			}

			if (semver.valid(branch)) {
				branches[i] = version;
			} else if (/^\^\s*\S+/.test(branch)) {
				branches[i] = branch.replace(/^\^\s*\S+/, `^${version}`);
			} else if (/^>=\s*\S+/.test(branch)) {
				branches[i] = branch.replace(/^>=\s*\S+/, `>=${version}`);
			} else {
				let upperBounds = new semver.Range(branch).set[0].filter(comparator => comparator.operator.startsWith('<'));
				branches[i] = [ `>=${version}`, ...upperBounds.map(comparator => comparator.value) ].join(' ');
			}

			let caret = `^${version}`;

			if (semver.validRange(branches[i]) === semver.validRange(caret)) {
				branches[i] = caret;
			}

			updates.push({ version, previous: minimum.version });
			break;
		}
	}

	return { range: updates.length ? branches.join(' || ') : range, updates };
}

export async function updatePackage (filename, options = {}) {
	let source = await readFile(filename, 'utf8');
	let manifest = JSON.parse(source);
	let result = await findUpdates(manifest.engines?.node, options);
	let files = [];

	if (!result.updates.length) {
		return { ...result, files };
	}

	let pendingImages = await checkDockerImages(path.join(options.workspace || path.dirname(filename), 'Dockerfile'), result.updates, options.inspectImage);

	if (pendingImages.length) {
		return { range: manifest.engines.node, updates: [], files, pendingImages };
	}

	let pending = [{ filename, source, jsonPath: [ 'engines', 'node' ] }];

	for (let name of [ 'package-lock.json', 'npm-shrinkwrap.json' ]) {
		let lockfile = path.join(path.dirname(filename), name);
		let lockSource;

		try {
			lockSource = await readFile(lockfile, 'utf8');
		} catch (error) {
			if (error.code === 'ENOENT') {
				continue;
			}

			throw error;
		}

		let lock = JSON.parse(lockSource);

		if (lock.packages?.['']) {
			pending.push({ filename: lockfile, source: lockSource, jsonPath: [ 'packages', '', 'engines', 'node' ] });
		}
	}

	for (let file of pending) {
		let updated = applyEdits(file.source, modify(file.source, file.jsonPath, result.range, {
			formattingOptions: {
				insertSpaces: !/^\t/m.test(file.source),
				tabSize: file.source.match(/^ +(?! )/m)?.[0].length ?? 2,
				eol: file.source.includes('\r\n') ? '\r\n' : '\n',
			},
		}));

		if (updated !== file.source) {
			await writeFile(file.filename, updated);
			files.push(file.filename);
		}
	}

	return { ...result, files };
}
