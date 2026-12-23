// Where a hook's python helper lives. In the image: next to the hook, /opt/aidw-hooks/<name> --
// the sandbox Dockerfile COPYs it there from agent/src (`COPY --from=src`), the one source, or a
// codescan/<name> from the codescan commit the agent pins (`COPY --from=codescan-src`). In a
// checkout (the node tests) the hooks directory holds no copy, so fall back to that source:
// agent/src/gates/<name>, then agent/src/<name>. A hook keeps resolving the same file either way.
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";

export function pyHelper(name, from) {
  for (const rel of [`./${name}`, `../../src/gates/${name}`, `../../src/${name}`]) {
    const path = fileURLToPath(new URL(rel, from));
    if (existsSync(path)) return path;
  }
  return fileURLToPath(new URL(`./${name}`, from)); // the image path; a clear ENOENT if it is missing
}
