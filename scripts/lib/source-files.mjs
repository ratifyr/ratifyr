// Shared by the repo's src/ guards (check-design-system.mjs, check-no-stage-literals.mjs).
import { readdirSync } from "node:fs";
import { join, relative } from "node:path";

/** Every file under `dir` whose name matches `nameRe`, depth first in directory order, as
 * `{ path, name, rel }` with `rel` relative to `root` in forward slashes. */
export function sourceFiles(dir, nameRe, root) {
  const files = [];
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, e.name);
    if (e.isDirectory()) files.push(...sourceFiles(path, nameRe, root));
    else if (nameRe.test(e.name)) files.push({ path, name: e.name, rel: relative(root, path).replaceAll("\\", "/") });
  }
  return files;
}
