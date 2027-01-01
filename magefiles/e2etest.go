// Copyright The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"cmp"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/magefile/mage/sh"
	"golang.org/x/net/http2"
)

// E2e runs e2e tests. Requires docker.
func E2e() error {
	envoyHost := cmp.Or(os.Getenv("ENVOY_HOST"), "localhost:8080")
	httpbinHost := cmp.Or(os.Getenv("HTTPBIN_HOST"), "localhost:8081")

	if err := runCorazaE2e(envoyHost, httpbinHost); err != nil {
		return err
	}

	if err := runHttpTrailerE2e(envoyHost); err != nil {
		return err
	}
	return nil
}

// runCorazaE2e runs Coraza e2e tests with a built plugin against the example deployment
func runCorazaE2e(envoyHost, httpbinHost string) error {
	dockerComposeFilePath := "e2e/coraza/docker-compose.yml"
	var err error
	if err = sh.RunV("docker", "compose", "--file", dockerComposeFilePath, "up", "-d", "envoy"); err != nil {
		sh.RunV("docker", "compose", "-f", dockerComposeFilePath, "logs", "envoy")
		return err
	}
	defer func() {
		_ = sh.RunV("docker", "compose", "--file", dockerComposeFilePath, "down", "-v")
	}()

	// httpe2e has its own wait, but only for 15s. Its directives answer "/" with a 424.
	if err = waitForEnvoy(http.DefaultClient, "http://"+envoyHost, http.StatusFailedDependency); err != nil {
		sh.RunV("docker", "compose", "-f", dockerComposeFilePath, "logs", "envoy")
		return err
	}

	// httpe2e runs at the Coraza version pinned in go.mod, so the tests match the embedded engine.
	// --nulled-body is needed because coraza-proxy-wasm returns a 200 OK with a nulled body when if the interruption happens after phase 3
	if err = sh.RunV("go", "run", "github.com/corazawaf/coraza/v3/http/e2e/cmd/httpe2e", "--proxy-hostport",
		"http://"+envoyHost, "--httpbin-hostport", "http://"+httpbinHost, "--nulled-body"); err != nil {
		sh.RunV("docker", "compose", "-f", dockerComposeFilePath, "logs", "envoy")
		return err
	}
	return checkAccessLog(dockerComposeFilePath)
}

// checkAccessLog checks that Envoy writes the result of the WAF in its access log, for the requests of httpe2e.
func checkAccessLog(dockerComposeFilePath string) error {
	type entry struct {
		Path    *string `json:"access_log_path"`
		Action  *string `json:"waf_action"`
		RuleIDs *string `json:"waf_rule_ids"`
		TxID    *string `json:"waf_tx_id"`
	}
	var output string
	for range 20 {
		var err error
		if output, err = sh.Output("docker", "compose", "-f", dockerComposeFilePath, "logs", "--no-log-prefix", "envoy"); err != nil {
			return fmt.Errorf("getting envoy logs: %w", err)
		}
		var denied, clean bool
		for line := range strings.Lines(output) {
			var e entry
			if !strings.HasPrefix(line, "{") || json.Unmarshal([]byte(line), &e) != nil || e.Path == nil {
				continue
			}
			if e.Action == nil {
				clean = clean || (e.RuleIDs == nil && e.TxID == nil)
			} else if *e.Path == "/admin" && *e.Action == "denied" && e.RuleIDs != nil && *e.RuleIDs == "101" && e.TxID != nil {
				denied = true
			}
		}
		if denied && clean {
			fmt.Printf("✅ Access log test passed\n")
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("expected a request denied by rule 101 and a request without WAF fields in the access log, got:\n%s", output)
}

// runHttpTrailerE2e runs HTTP trailer E2E tests
// It is meant to check that HTTP2 request payloads with trailers are scanned at phase 2 before being sent to upstream.
// This might happen because the end_of_stream parameter from OnHttpRequestBody is never set to true in HTTP2 if trailers
// are available. In order to mitigate this, OnHttp[Request|Response]Trailers callbacks have been implemented as an enforcement
// point of the body phase rules.
// The test expects Coraza to enforce the interruption (403) during phase="http_request_body" and not phase="http_response_headers",
// which would mean that the payload was sent to upstream before being scanned and was blocked on the way back.
func runHttpTrailerE2e(envoyHost string) error {
	fmt.Printf("Running HTTP trailer test\n")
	dockerComposeFilePath := "e2e/http_trailer/docker-compose.yml"
	if err := sh.RunV("go", "run", "filippo.io/mkcert@v1.4.4", "-key-file", "e2e/http_trailer/server.key",
		"-cert-file", "e2e/http_trailer/server.crt", "example.com"); err != nil {
		return err
	}
	defer func() {
		_ = os.Remove("e2e/http_trailer/server.key")
		_ = os.Remove("e2e/http_trailer/server.crt")
	}()
	if err := sh.RunV("docker", "compose", "--file", dockerComposeFilePath, "up", "-d", "envoy"); err != nil {
		sh.RunV("docker", "compose", "-f", dockerComposeFilePath, "logs", "envoy")
		return err
	}
	defer func() {
		_ = sh.RunV("docker", "compose", "--file", dockerComposeFilePath, "down", "-v")
	}()

	client := &http.Client{
		Transport: &http2.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	if err := waitForEnvoy(client, "https://"+envoyHost, http.StatusOK); err != nil {
		sh.RunV("docker", "compose", "-f", dockerComposeFilePath, "logs", "envoy")
		return err
	}

	// Run the actual test.
	req, err := http.NewRequest("POST", "https://"+envoyHost, strings.NewReader("{\"foo\": \"<script foo>\"}"))
	if err != nil {
		return fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Trailer = http.Header{"Custom-Trailer": {"This is a custom trailer"}}

	resp, err := client.Do(req)
	if err != nil {
		sh.RunV("docker", "compose", "-f", dockerComposeFilePath, "logs", "envoy")
		return fmt.Errorf("sending request: %w", err)
	}
	defer resp.Body.Close()

	output, err := sh.Output("docker", "compose", "-f", dockerComposeFilePath, "logs", "envoy")
	if err != nil {
		return fmt.Errorf("getting envoy logs: %w", err)
	}

	// The request is expected to be blocked at phase 2, before reaching the backend.
	if resp.StatusCode != http.StatusForbidden {
		return fmt.Errorf("unexpected status code: got %d, want %d", resp.StatusCode, http.StatusForbidden)
	}
	if !strings.Contains(output, "phase=\"http_request_body\"") {
		return fmt.Errorf("expected phase=\"http_request_body\" in envoy logs transaction interrupted line, got:\n%s", output)
	}
	fmt.Printf("✅ HTTP trailer test passed\n")

	return nil
}

// waitForEnvoy waits up to 120s for a response with the wanted status: Envoy compiles the whole filter before it
// starts listening.
func waitForEnvoy(client *http.Client, url string, want int) error {
	for range 240 {
		resp, err := client.Get(url)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == want {
				return nil
			}
		}
		time.Sleep(500 * time.Millisecond)
		fmt.Println("Waiting for Envoy to be ready...")
	}
	return fmt.Errorf("timeout waiting for a %d from Envoy at %s", want, url)
}
