import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { expect, it } from "vitest";

// What `pnpm start` runs is one directory deeper than the source, so a path
// that is right in the tests can be missing in production.
it("runs as built", { timeout: 60_000 }, () => {
	// Inside node_modules, so the built files find the packages they import.
	const outDir = mkdtempSync(join(process.cwd(), "node_modules", ".build-"));
	try {
		execFileSync(process.execPath, ["node_modules/typescript/bin/tsc", "--outDir", outDir]);

		const app = pathToFileURL(join(outDir, "src/index.js")).href;
		const script = `const { default: app } = await import("${app}");
			console.log(await (await app.request("/")).text());`;
		const output = execFileSync(process.execPath, ["--input-type=module", "-e", script], {
			encoding: "utf-8",
		});

		expect(output).toContain('"name":"fibx-server"');
	} finally {
		rmSync(outDir, { recursive: true, force: true });
	}
});
