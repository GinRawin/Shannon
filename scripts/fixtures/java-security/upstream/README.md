# Real upstream Java security-rule fixtures

These tiny Java sources prove that rules shipped in the production rule file
(`apps/worker/src/services/java-security/data/java-security-rules.json`) resolve a real call site
to the correct file and line **without** a `function_name` hint. They contain no exploit data and no
target code; each call is a minimal, compilable invocation.

Every API below is imported from a pinned upstream commit and is **not** one of the 179 curated
`shannon:*` baseline APIs (`data/java-security-rules.curated.json`).

## CodeQL (`089a29c62d9183de8634b2c243515c63f9f7002b`, MIT)

| Call in fixture | Normalized rule | Upstream file | Original rule |
|---|---|---|---|
| `loader.getResourceAsStream(name)` | sink `path`, `(String)` | `java/ql/lib/ext/java.lang.model.json` | `["java.lang","ClassLoader",true,"getResourceAsStream","(String)","","Argument[0]","path-injection[read]","ai-manual"]` |
| `module.getResourceAsStream(name)` | sink `path`, `(String)` | `java/ql/lib/ext/java.lang.model.json` | `["java.lang","Module",true,"getResourceAsStream","(String)","","Argument[0]","path-injection[read]","ai-manual"]` |
| `FileUtils.touch(target)` | sink `path`, `(File)` | `java/ql/lib/ext/generated/modelgenerator/org.apache.commons.io.model.json` | `["org.apache.commons.io","FileUtils",true,"touch","(File)","","Argument[0]","path-injection","df-generated"]` |

## Tai-e (`407994d1efae8d31d844791057bb071b43693438`, LGPL-3.0-only, locally reviewed)

| Call in fixture | Normalized rule | Upstream file | Original rule |
|---|---|---|---|
| `cookie.getComment()` | source `remote_input`, `()` | `src/main/resources/commonly-used-taint-config/source/injection/java/java-net.yml` | `{"kind":"call","method":"<java.net.HttpCookie: java.lang.String getComment()>","index":"result","type":"java.lang.String"}` |
| `packet.getSocketAddress()` | source `remote_input`, `()` | `src/main/resources/commonly-used-taint-config/source/injection/java/java-net.yml` | `{"kind":"call","method":"<java.net.DatagramPacket: java.net.SocketAddress getSocketAddress()>","index":"result","type":"java.net.SocketAddress"}` |
| `wrapper.getParameterValues("a")` | source `remote_input`, `(java.lang.String)` | `src/main/resources/commonly-used-taint-config/source/injection/javax/javax-servlet/HttpServletRequestWrapper.yml` | `{"kind":"call","method":"<javax.servlet.http.HttpServletRequestWrapper: java.lang.String[] getParameterValues(java.lang.String)>","index":"result","type":"java.lang.String[]"}` |

The Tai-e repository's actual top-level licence is LGPL-3.0-only, not the Apache-2.0 the task
brief expected; see `docs/java-security-rule-expansion.md` for the reviewer decision.
