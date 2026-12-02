# Third-Party Notices

Shannon incorporates and adapts material from third-party open-source projects.

Shannon as a whole is distributed under the GNU Affero General Public License,
version 3.0 (see LICENSE). Third-party material incorporated into Shannon
remains subject to the attribution and notice requirements of its own license.

## Noto CJK fonts

The report template bundles the unmodified Noto Sans CJK Regular and Bold font
collections (Sans version 2.004), including their Chinese monospace faces.

Project: https://github.com/notofonts/noto-cjk
Copyright: 2010-2012 Google Corporation
License: SIL Open Font License, Version 1.1

The applicable license is reproduced at `LICENSES/OFL-Noto-CJK.txt` and beside
the bundled font files in `apps/worker/templates/typst/assets/fonts/OFL.txt`.

## Pi

Shannon uses Pi as part of its agent framework.

Project: https://github.com/earendil-works/pi
License: MIT

Copyright (c) 2025 Mario Zechner

The applicable license is reproduced at `LICENSES/MIT-Pi.txt`.

## Mantis

Portions of Shannon's Capella agentic SAST implementation, specifically the
agent prompts, are derived from the Mantis project.

- Project:         https://github.com/google/mantis
- Upstream commit: 876a0c8c6b92c92f34e0041b7dbbc0e4cccddc52
- Retrieved:       2026-08-25
- License:         Apache License, Version 2.0

The Apache License, Version 2.0 is reproduced at LICENSES/Apache-2.0.txt.

The Mantis-derived files are individually marked with a provenance header and
reside under:

- apps/worker/prompts/partials/      (capella-*.hbs prompt partials)
- apps/worker/prompts/sast/capella/  (prompt templates)

The Mantis-derived material has been substantially modified by Keygraph
for use within Shannon, including adaptation to Shannon's agent
architecture and the Pi agent framework.

Copyright and attribution notices from the original Mantis material
remain the property of their respective copyright holders.

Modifications:
Copyright © 2026 Keygraph, Inc.

## Java security rule models

The `find_security_candidates` rule set
(`apps/worker/src/services/java-security/data/java-security-rules.json`) ships 2146 rules
(schema version 1, `ruleVersion` `jsec-5b46b3a7b0465dc3`). 179 rules are curated by this
project under the same AGPL-3.0-or-later terms as Shannon (each records
`origin.repository: "shannon:curated"`); the remaining rules are normalized from upstream
Java models and keep their upstream `origin` (repository, commit, file, original rule, licence).

### CodeQL Java library models

- Project:         https://github.com/github/codeql
- Upstream commit: 089a29c62d9183de8634b2c243515c63f9f7002b (branch `main`)
- Retrieved:       2026-12-02
- Licence:         MIT
- Model path:      `java/ql/lib/ext/**/*.model.yml`
- Shipped rules:   1543 (default artifact)

The MIT licence text is reproduced at `LICENSES/MIT-CodeQL.txt`.

### Tai-e taint configuration

- Project:         https://github.com/pascal-lab/Tai-e
- Upstream commit: 407994d1efae8d31d844791057bb071b43693438 (branch `master`)
- Retrieved:       2026-12-02
- Licence:         LGPL-3.0-only
- Model path:      `src/main/resources/commonly-used-taint-config/{source,sink}/injection/**/*.yml`
- Shipped rules:   425 (default artifact)

The task brief expected Apache-2.0, but the pinned repository's `COPYING`/`COPYING.LESSER`
are LGPL-3.0-only. The import is blocked by default and was acknowledged explicitly with
`--allow-license-mismatch taie`; the deviation is recorded in `import-report.json`
(`approvedLicenseMismatch`) and documented in `docs/java-security-rule-expansion.md`. The
licence texts reproduced from the pinned commit are `LICENSES/LGPL-3.0-Tai-e.txt`
(`COPYING.LESSER`) and `LICENSES/GPL-3.0-Tai-e.txt` (`COPYING`, the GPL-3.0 text the LGPL-3.0
incorporates by reference).

### Find Security Bugs (local only, not distributed)

- Project:         https://github.com/find-sec-bugs/find-sec-bugs
- Upstream commit: aa1293a6339a04ddf954670fc550847d1bcd83be (branch `master`)
- Licence:         LGPL-3.0-only
- Shipped rules:   0 in this repository

Find Security Bugs sink lists are converted into a local-only artifact
(`local-with-fsb.json`) that is never committed or bundled. Only the parser and synthetic tests
live in the repository; no FSB rule text or converted rule is distributed.

### Reproducing the rule set

```bash
node scripts/sync-java-security-rules.mjs --workspace "$HOME/.cache/shannon-rule-upstreams" \
  --out-dir /tmp/shannon-rules --allow-license-mismatch taie
node scripts/audit-java-security-rules.mjs \
  --lock apps/worker/src/services/java-security/data/upstream-rules.lock.json \
  --rules /tmp/shannon-rules/production.json \
  --report /tmp/shannon-rules/import-report.json
```

The pinned commits, per-file SHA-256 digests and licence files live in
`apps/worker/src/services/java-security/data/upstream-rules.lock.json`; the category mapping is
`apps/worker/src/services/java-security/data/upstream-kind-map.json`.
