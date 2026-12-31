import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { checkLockfileIntegrity, generateSarifReport, runScan } from './scanner';

describe('lockfile registry origin and integrity verification (lockguard-ci)', () => {
	let tempDir: string;

	beforeEach(() => {
		tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lockguard-test-'));
	});

	afterEach(() => {
		fs.rmSync(tempDir, { recursive: true, force: true });
	});

	it('produces zero findings for clean registry.npmjs.org entries with sha512 integrity', () => {
		const lockPath = path.join(tempDir, 'package-lock.json');
		fs.writeFileSync(
			lockPath,
			JSON.stringify(
				{
					name: 'clean-app',
					lockfileVersion: 3,
					packages: {
						'': { name: 'clean-app', version: '1.0.0' },
						'node_modules/semver': {
							version: '7.7.3',
							resolved: 'https://registry.npmjs.org/semver/-/semver-7.7.3.tgz',
							integrity: 'sha512-SdsKMrI9TdgjdweUSR9MweHA4EJ8YxHn8DFaDisvhVlUOe4BF1tLD7GAj0lIqWVl+dPb/rExr0Btby5loQm20Q==',
						},
					},
				},
				null,
				2,
			),
			'utf8',
		);

		expect(checkLockfileIntegrity(lockPath)).toEqual([]);
	});

	it('flags untrusted registry tarballs, mutable git dependencies, and missing integrity hashes in runScan and SARIF', () => {
		fs.writeFileSync(
			path.join(tempDir, 'package.json'),
			JSON.stringify({ name: 'victim-app', version: '1.0.0' }),
			'utf8',
		);
		fs.writeFileSync(
			path.join(tempDir, 'package-lock.json'),
			JSON.stringify(
				{
					name: 'victim-app',
					lockfileVersion: 3,
					packages: {
						'': { name: 'victim-app', version: '1.0.0' },
						'node_modules/hijacked-pkg': {
							version: '1.0.0',
							resolved: 'https://evil-mirror.example/hijacked-pkg/-/hijacked-pkg-1.0.0.tgz',
						},
						'node_modules/git-dropper': {
							version: '0.1.0',
							resolved: 'git+ssh://git@evil.example/dropper.git#deadbeef',
						},
					},
				},
				null,
				2,
			),
			'utf8',
		);

		const summary = runScan(tempDir, true, false);
		const lockFindings = summary.securityFindings.filter((f) => f.type === 'lockfile-integrity');
		expect(lockFindings).toHaveLength(3);
		expect(lockFindings.some((f) => f.severity === 'high' && f.title.includes('hijacked-pkg@1.0.0'))).toBe(true);
		expect(lockFindings.some((f) => f.severity === 'medium' && f.title.includes('Missing lockfile integrity hash: hijacked-pkg@1.0.0'))).toBe(true);
		expect(lockFindings.some((f) => f.severity === 'high' && f.title.includes('git-dropper@0.1.0'))).toBe(true);

		const sarif = generateSarifReport(summary) as { runs: Array<{ tool: { driver: { rules: Array<{ id: string }> } } }> };
		const ruleIds = sarif.runs[0].tool.driver.rules.map((r: { id: string }) => r.id);
		expect(ruleIds.some((id: string) => id.startsWith('SHAI-LOCKFILE-'))).toBe(true);
	});
});
