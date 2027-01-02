# Coraza Proxy WASM

Web Application Firewall WASM filter built on top of [Coraza](https://github.com/corazawaf/coraza) and implementing the [proxy-wasm ABI](https://github.com/proxy-wasm/spec). It can be loaded directly from Envoy or also used as an Istio plugin.

Mind that a WAF is not a plug-and-play security solution. It requires a configuration and tuning tailored to the environment and traffic the WAF is meant to protect to be effective. For production usage, it is strongly recommended to be fully aware of the deployed configurations (See [@recommended-conf](./wasmplugin/rules/coraza.conf-recommended.conf) and [@crs-setup-conf](./wasmplugin/rules/crs-setup.conf.example)) and to perform a tuning phase of the rule set used. For more information on tuning the OWASP Core Rule Set (CRS), please refer to the [False Positives and Tuning](https://coreruleset.org/docs/concepts/false_positives_tuning/) guide.

## Getting started

`go run mage.go -l` lists all the available commands:

```bash
▶ go run mage.go -l
Targets:
  build*                  builds the Coraza wasm plugin.
  check                   runs lint and tests.
  coverage                runs tests with coverage, and with the race detector enabled for the native tests.
  doc                     runs godoc, access at http://localhost:6060
  e2e                     runs e2e tests with a built plugin against the example deployment.
  format                  formats code in this repository.
  ftw                     runs ftw tests with a built plugin and Envoy.
  lint                    verifies code quality.
  runEnvoyExample         spins up the test environment, access at http://localhost:8080.
  teardownEnvoyExample    tears down the test environment.
  ReloadEnvoyExample      reloads the test environment.
  test                    runs all unit tests.

* default target
```

### Building requirements

Building the filter requires:

- [Go](https://go.dev/doc/install) `1.27` or later. TinyGo is not used.

### Runtime requirements

The filter is a WASI reactor built with the standard Go toolchain. It needs a proxy whose proxy-wasm host implements all the WASI calls used by the Go runtime:

- Envoy `1.39` or later
- Istio `1.31` or later

Do not run it on older versions: the filter may load, but the Go runtime can crash at the first garbage collection (see [golang/go#78513](https://github.com/golang/go/issues/78513)).

### Container images

Images are published to `ghcr.io/zufardhiyaulhaq/coraza-proxy-wasm`:

| Git event | Image tags |
|---|---|
| Push to `main` | `main`, `main-busybox` |
| Push of a version tag, e.g. `v1.2.3` | `1.2.3`, `1`, `latest` and the same tags with the `-busybox` suffix |

A version tag also creates a GitHub release with the `.wasm` file attached. Images are only published after all the tests pass.

### Building the filter

```bash
go run mage.go build
```

You will find the WASM plugin under `./build/main.wasm`.

### Multiphase

By default, coraza-proxy-wasm runs with multiphase evaluation enabled (See [coraza.rule.multiphase_evaluation](.magefiles/magefile.go) build tag). It enables the evaluation of rule variables in the phases that they are ready for, potentially anticipating the phase the rule is defined for. This feature suits coraza-proxy-wasm, and specifically Envoy request lifecycle, aiming to inspect data that has been received so far as soon as possible. It leads to enforce actions the earliest possible, avoiding WAF bypasses. This functionality, in conjunction with the [early blocking CRS feature](#recommendations-using-crs-with-proxy-wasm), permits to effectively raise the anomaly score and eventually drop the request at the earliest possible phase.

If you want to disable it, set the `MULTIPHASE_EVAL` environment variable to `false` before building the filter.

### Regex engine

The `@rx` operator runs on [RE2](https://github.com/google/re2), translated from C++ to Go, and not on the `regexp` package of Go, which is many times slower with request bodies. Two parts make this possible:

- `internal/rx`: the operator, copied from [coraza-wasilibs](https://github.com/corazawaf/coraza-wasilibs) v0.4.0. It gives the same results as the `@rx` of Coraza v3.9.0. When a new Coraza version changes its `@rx`, update this copy too.
- [zufardhiyaulhaq/go-re2](https://github.com/zufardhiyaulhaq/go-re2/tree/envoy-wasm): RE2, a fork of [wasilibs/go-re2](https://github.com/wasilibs/go-re2) used through a `replace` directive in `go.mod`. Upstream allocates 1 GiB of memory up front, and Envoy does not start.

### Coraza fork

`go.mod` replaces Coraza with [zufardhiyaulhaq/coraza](https://github.com/zufardhiyaulhaq/coraza/tree/main), which is the release v3.9.0 with four open upstream pull requests (1750, 1889, 1946 and 1948) on top. They make most requests 20 to 30% faster and do not change which rules match.

The fork also leaves parts of the audit log out of the WebAssembly build. Together with the build tag that removes `@validateSchema`, this makes the filter 20 MB and not 40 MB. Envoy does not download a filter above 32 MiB, and CI checks this limit.

- To update Coraza: merge the new upstream release into the `main` branch of the fork, push a new tag, and change the version in `go.mod`. Coraza security fixes do not arrive without this step.
- When upstream releases these changes, remove the `replace` directive.

### Running the filter in an Envoy process

In order to run the coraza-proxy-wasm we need to spin up an envoy configuration including this as the filter config

```yaml
    ...

    filter_chains:
    - filters:
        - name: envoy.filters.network.http_connection_manager
          typed_config:
            "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
            stat_prefix: ingress_http
            codec_type: auto
            route_config:
                ...
            http_filters:
                - name: envoy.filters.http.wasm
                typed_config:
                    "@type": type.googleapis.com/envoy.extensions.filters.http.wasm.v3.Wasm
                    config:
                    name: "coraza-filter"
                    root_id: ""
                    configuration:
                        "@type": "type.googleapis.com/google.protobuf.StringValue"
                        value: |
                        {
                            "directives_map": {
                                "default": [
                                    "SecDebugLogLevel 9",
                                    "SecRuleEngine On",
                                    "SecRule REQUEST_URI \"@streq /admin\" \"id:101,phase:1,t:lowercase,deny\""
                                ]
                            },
                            "default_directives": "default"
                        }
                    vm_config:
                        runtime: "envoy.wasm.runtime.v8"
                        vm_id: "coraza-filter_vm_id"
                        code:
                        local:
                            filename: "build/main.wasm"
```

### Logs

The filter writes three kinds of logs to the log of the proxy:

| Log | Turned on by | Format |
|---|---|---|
| Rule matches | The `log` action of a rule | Text, or JSON with `"log_format": "json"` |
| Debug logs | `SecDebugLogLevel` | Text, or JSON with `"log_format": "json"` |
| Audit logs | `SecAuditEngine` | `SecAuditLogFormat`, after an `AuditLog:` prefix. `log_format` does not change them |

The filter does not have the `OCSF` audit log format, the `HTTPS` and `Syslog` audit log types and the `@validateSchema` operator. A configuration that uses one of them does not load.

`log_format` is a field of the plugin configuration, next to `directives_map`. The default is `text`:

```json
{
    "log_format": "json",
    "directives_map": {
        "default": ["Include @recommended-conf", "SecRuleEngine On"]
    },
    "default_directives": "default"
}
```

Each log is one JSON object on one line. `type` is `rule_match` or `debug`:

```json
{"type":"rule_match","message":"SQL Injection Attack Detected via libinjection","action":"warning","phase":2,"severity":"critical","rule_id":942100,"file":"@owasp_crs/REQUEST-942-APPLICATION-ATTACK-SQLI.conf","line":10313,"rev":"","ver":"OWASP_CRS/4.32.0","maturity":0,"accuracy":0,"tags":["attack-sqli"],"data":"Matched Data: ...","client_ip":"198.51.100.7","server_ip":"10.0.0.2","uri":"/search?q=...","tx_id":"UAUytHoNliXeZAIMMpH"}
{"type":"debug","level":"info","message":"Finished","tx_id":"UAUytHoNliXeZAIMMpH","context_id":2}
```

- `action` is what the match did to the request: `denied`, `dropped`, `redirected`, `allowed`, `custom` or `warning` (nothing, which includes every match with `SecRuleEngine DetectionOnly`).
- `tx_id` is the same in all the logs of a request. It is `transaction.id` in the audit log.
- `message`, `data` and `uri` of a rule match are cut after 280 bytes, as in the text format.
- Envoy adds its own prefix to each line, such as `[info][wasm] ... wasm log coraza-filter:`. Parse the line from the first `{`.
- Errors in the configuration, and requests without a matching WAF, are still logged as text.

#### WAF fields in the access log of Envoy

Envoy adds a prefix to every log line of a filter. To get lines that are only JSON, use the access log of Envoy: when a request ends, the filter gives its result to Envoy, and the access log format can read it.

| Field | Value |
|---|---|
| `%FILTER_STATE(wasm.coraza_action:PLAIN)%` | The strongest action of all the matches, see `action` above |
| `%FILTER_STATE(wasm.coraza_rule_ids:PLAIN)%` | The ids of the logged rules that matched, and of the rule that blocked, separated by commas |
| `%FILTER_STATE(wasm.coraza_message:PLAIN)%` | The message of the first rule with that action |
| `%FILTER_STATE(wasm.coraza_tx_id:PLAIN)%` | The `tx_id` of the other logs |

The fields are empty when no rule matched, and also when the WAF did not check the request. This access log has a line only for requests that matched a rule. Add it to `access_log` of the HTTP connection manager, next to your normal one:

```yaml
access_log:
  - name: waf
    filter:
      extension_filter:
        name: envoy.access_loggers.extension_filters.cel
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.access_loggers.filters.cel.v3.ExpressionFilter
          expression: "'wasm.coraza_action' in filter_state"
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog
      log_format:
        json_format:
          time: "%START_TIME%"
          status: "%RESPONSE_CODE%"
          host: "%REQ(:AUTHORITY)%"
          path: "%REQ(:PATH)%"
          waf_action: "%FILTER_STATE(wasm.coraza_action:PLAIN)%"
          waf_rule_ids: "%FILTER_STATE(wasm.coraza_rule_ids:PLAIN)%"
          waf_message: "%FILTER_STATE(wasm.coraza_message:PLAIN)%"
          waf_tx_id: "%FILTER_STATE(wasm.coraza_tx_id:PLAIN)%"
```

Use `json_format` and not a text format: `coraza_message` can have data of the request, and only `json_format` escapes it.

### Using CRS

[Core Rule Set](https://github.com/coreruleset/coreruleset) comes embedded in the extension, in order to use it in the config, you just need to include it directly in the rules:

Loading entire coreruleset:

```yaml
configuration:
    "@type": "type.googleapis.com/google.protobuf.StringValue"
    value: |
    {
        "directives_map": {
            "default": [
                "Include @demo-conf",
                "SecDebugLogLevel 9",
                "SecRuleEngine On",
                "Include @crs-setup-conf",
                "Include @owasp_crs/*.conf"
            ]
        },
        "default_directives": "default"
    }
```

Loading some pieces:

```yaml
configuration:
    "@type": "type.googleapis.com/google.protobuf.StringValue"
    value: |
    {
        "directives_map": {
            "default": [
                "Include @demo-conf",
                "SecDebugLogLevel 9",
                "SecRuleEngine On",
                "Include @crs-setup-conf",
                "Include @owasp_crs/REQUEST-901-INITIALIZATION.conf"
            ]
        },
        "default_directives": "default"
    }
```

#### Recommendations using CRS with coraza-proxy-wasm

- In order to mitigate as much as possible malicious requests (or connections open) sent upstream, it is recommended to keep the [CRS Early Blocking](https://coreruleset.org/20220302/the-case-for-early-blocking/) feature enabled (SecAction [`900120`](./wasmplugin/rules/crs-setup.conf.example)).

#### Updating the embedded CRS

[wasmplugin/rules/crs](./wasmplugin/rules/crs) is a copy of the `rules` directory of a CRS release (currently 4.32.0), with one difference: rules `920539` and `942132` run in phase 1 instead of phase 2. Both prepare state for rules that multiphase evaluation already runs in phase 1. Look for `coraza-proxy-wasm:` comments in the rule files, and keep `CRS_VERSION` in [ftw/Dockerfile](./ftw/Dockerfile) aligned.

### Running go-ftw (CRS Regression tests)

The following command runs the [go-ftw](https://github.com/coreruleset/go-ftw) test suite against the filter with the CRS fully loaded.

```bash
go run mage.go ftw
```

Take a look at its config file [ftw.yml](./ftw/ftw.yml) for details about tests currently excluded.

One can also run a single test by executing:

```bash
FTW_INCLUDE=920410 go run mage.go ftw
```

## Example: Spinning up the coraza-wasm-filter for manual tests

Once the filter is built, via the commands `go run mage.go runEnvoyExample`, `go run mage.go reloadEnvoyExample`, and `go run mage.go teardownEnvoyExample` you can spin up, test, and tear down the test environment. 
Envoy with the coraza-wasm filter will be reachable at `localhost:8080`. 
The filter is configured with the CRS loaded working in Anomaly Scoring mode. 
For details and locally tweaking the configuration refer to [@recommended-conf](./wasmplugin/rules/coraza.conf-recommended.conf) and [@crs-setup-conf](./wasmplugin/rules/crs-setup.conf.example).

In order to individually monitor envoy logs while performing requests, in another terminal you can run:

- Envoy logs: `docker compose -f ./example/envoy/docker-compose.yml logs -f envoy-logs`.
- Critical wasm (audit) logs: `docker compose -f ./example/envoy/docker-compose.yml logs -f wasm-logs`

The Envoy example comes also with a Grafana dashboard that can be accessed at `localhost:3000` (admin/admin) in order to monitor the memory consumption.

### Manual requests

List of requests that can be manually executed and tweaked to grasp the behaviour of the filter:

```bash
# True positive requests:
# Custom rule phase 1
curl -I 'http://localhost:8080/admin'
# Custom rule phase 2
curl -i -X POST 'http://localhost:8080/anything' --data "maliciouspayload"
# Custom rule phase 3
curl -I 'http://localhost:8080/status/406'
# Custom rule phase 4
curl -i -X POST 'http://localhost:8080/anything' --data "responsebodycode"
# XSS phase 1
curl -I 'http://localhost:8080/anything?arg=<script>alert(0)</script>'
# SQLI phase 2 (reading the body request)
curl -i -X POST 'http://localhost:8080/anything' --data "1%27%20ORDER%20BY%203--%2B"
# Triggers a CRS scanner detection rule (913100)
curl -I --user-agent "Grabber/0.1 (X11; U; Linux i686; en-US; rv:1.7)" -H "Host: localhost" -H "Accept: text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,image/png,*/*;q=0.5" localhost:8080

# True negative requests:
# A GET request with a harmless argument
curl -I 'http://localhost:8080/anything?arg=arg_1'
# A payload (reading the body request)
curl -i -X POST 'http://localhost:8080/anything' --data "This is a payload"
# An harmless response body
curl -i -X POST 'http://localhost:8080/anything' --data "Hello world"
# An usual user-agent
curl -I --user-agent "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/105.0.0.0 Safari/537.36" localhost:8080
```

### WAF Metrics

Metrics are exposed in the prometheus format under `localhost:8082` (admin cluster in the envoy config).

```bash
curl -s localhost:8082/stats/prometheus | grep waf_filter
```

and we get the metrics with the corresponding tags:

```bash
# TYPE waf_filter_tx_interruptions counter
waf_filter_tx_interruptions{phase="http_request_headers_identifier",rule_id="101",identifier="global",owner="coraza"} 1
waf_filter_tx_interruptions{phase="http_request_body_identifier",rule_id="102",identifier="global",owner="coraza"} 1
waf_filter_tx_interruptions{phase="http_response_headers_identifier",rule_id="103",identifier="global",owner="coraza"} 1
waf_filter_tx_interruptions{phase="http_response_body_identifier",rule_id="104",identifier="global",owner="coraza"} 1
waf_filter_tx_interruptions{phase="http_request_body_identifier",rule_id="949110",identifier="global",owner="coraza"} 1
waf_filter_tx_interruptions{phase="http_response_headers_identifier",rule_id="949110",identifier="global",owner="coraza"} 1
waf_filter_tx_interruptions{phase="http_request_headers_identifier",rule_id="949111",identifier="global",owner="coraza"} 1
# TYPE waf_filter_tx_total counter
waf_filter_tx_total{} 11
```
