# Shannon Java security symbol resolver

An offline, read-only batch process that gives Shannon's Java security candidate retriever real
method/receiver type evidence. It parses a target's Java sources with
[JavaParser](https://github.com/javaparser/javaparser) + Symbol Solver and prints type evidence for the
call sites that the Tree-sitter indexer already located. It never builds, compiles, executes or
downloads the target, and never uses the network.

The TypeScript host side lives in
`apps/worker/src/services/java-security/symbol-resolver.ts` (subprocess protocol) and
`symbol-dependencies.ts` (offline JAR collection).

## Build

```bash
mvn -B package        # produces target/java-security-symbol-resolver.jar (shaded, runnable)
mvn -B test           # unit + protocol integration tests
```

Requires JDK 21 and Maven 3.9+. The build downloads pinned dependencies from Maven Central; the
*resulting JAR* is then fully offline and is shipped in the default worker image at
`/app/tools/java-security-symbol-resolver/java-security-symbol-resolver.jar`.

## Protocol

One JSON request on stdin, one JSON line per requested site on stdout, then one `summary` line.
`protocol_version` is `1`.

Request (built and validated by the TypeScript host):

```json
{
  "protocol_version": 1,
  "source_root": "/target",
  "source_roots": ["/target/src/main/java"],
  "jars": ["/target/libs/example.jar"],
  "files": [{
    "file": "src/main/java/Example.java",
    "sha256": "<hex>",
    "sites": [{
      "site_id": "<hex>",
      "kind": "call",
      "name": "getForObject",
      "name_start_byte": 120, "name_end_byte": 132,
      "node_start_byte": 100, "node_end_byte": 160
    }]
  }]
}
```

Response site record (unknown fields are omitted, never filled with a guessed type):

```json
{"kind":"site","site_id":"<hex>","file":"src/main/java/Example.java","file_sha256":"<hex>",
 "status":"resolved","method_name":"getForObject",
 "receiver_type":"org.springframework.web.client.RestTemplate",
 "declaring_type":"org.springframework.web.client.RestTemplate",
 "parameter_types":["java.lang.String","java.lang.Class"],"varargs":false,
 "return_type":"java.lang.Object","receiver_ancestors":[],"declaring_ancestors":[],
 "receiver_hierarchy_complete":false,"declaring_hierarchy_complete":false,"reason_codes":[]}
{"kind":"summary","requested":1,"emitted":1,"resolved":1,"partial":0,"unresolved":0,"resolver_version":"1.0.0"}
```

- `status` is `resolved | partial | unresolved`. `resolved` means the method/constructor declaration
  and its parameter types resolved; it does **not** mean every ancestor resolved.
- `reason_codes` uses the fixed vocabulary `missing_dependency`, `parse_error`, `unresolved_symbol`,
  `ambiguous_symbol`, `hierarchy_incomplete`, `position_unmatched`, `file_changed`,
  `unsupported_syntax`, `internal_error`. The host may additionally record `timeout`, `process_error`,
  `protocol_error`, `disabled`.
- A site is matched only when exactly one parsed call/constructor node agrees on its UTF-8 byte range
  and name; the node range is the strongest key. A constructor and a method call never match each
  other. When a byte range cannot be uniquely matched the site is reported `unresolved` /
  `position_unmatched` rather than guessed.
- `*_hierarchy_complete` is `true` only when every ancestor resolved and the traversal completed;
  otherwise the matcher treats the list as "cannot prove non-inheritance".

A malformed request or an unsupported `protocol_version` exits non-zero and is surfaced by the host as
a protocol failure. An individual unresolvable site never fails the process.

## Pinned dependencies and licences

The shaded JAR bundles these pinned libraries (managed in `pom.xml`):

| Library | Version | Licence |
|---|---|---|
| JavaParser core | 3.28.2 | Apache-2.0 |
| JavaParser symbol-solver-core | 3.28.2 | Apache-2.0 |
| Jackson databind / core / annotations | 2.18.3 | Apache-2.0 |
| Javassist | (transitive, JavaParser) | MPL-2.0 / LGPL-2.1 / Apache-2.0 |
| Guava | (transitive, JavaParser) | Apache-2.0 |
| JSR-305 (jsr305) | (transitive) | BSD-3-Clause |
| checker-qual / jspecify / failureaccess | (transitive) | MIT / Apache-2.0 / Apache-2.0 |

Shannon itself is AGPL-3.0-or-later; the bundled libraries keep their own licences. See
`/usr/share/licenses/shannon/THIRD_PARTY_NOTICES.md` and the `LICENSES/` directory in the repository
root.

## Safety

- Read-only: it never writes to the target tree, never compiles target code, and never touches the
  network.
- The host spawns it with a scrubbed environment (`JAVA_TOOL_OPTIONS`, `CLASSPATH`, … removed), a
  bounded heap and a wall-clock timeout.
- Request paths are canonicalised and confined to the source root; a file whose SHA-256 changed since
  indexing has all of its evidence rejected.
