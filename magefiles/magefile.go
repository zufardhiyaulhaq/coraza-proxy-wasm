// Copyright The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/magefile/mage/mg"
	"github.com/magefile/mage/sh"
)

var minGoVersion = "1.27"
var addLicenseVersion = "04bfe4ee9ca5764577b029acc6a1957fd1997153" // https://github.com/google/addlicense
var golangCILintVer = "v2.16.0"                                    // https://github.com/golangci/golangci-lint/releases
var gosImportsVer = "v0.3.8"                                       // https://github.com/rinchsan/gosimports/releases/tag/v0.3.1

const (
	// wasmTestTimeout is higher than the default 10m: every wasm test compiles the whole filter.
	wasmTestTimeout = "-timeout=20m"

	// vmTest runs each test as a "go" and a "wasm" subtest, either directly under the test or one level below it.
	skipGoTests   = "-skip=/^go$|//^go$"
	skipWasmTests = "-skip=/^wasm$|//^wasm$"
)

var errCommitFormatting = errors.New("files not formatted, please commit formatting changes")

func init() {
	if err := checkGoVersion(minGoVersion); err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}
}

// checkGoVersion checks the minimum version of Go is supported.
func checkGoVersion(minVersion string) error {
	// Version can/cannot include patch version e.g.
	// - go version go1.19 darwin/arm64
	// - go version go1.19.2 darwin/amd64
	goVersionRegex := regexp.MustCompile("go([0-9]+).([0-9]+).?([0-9]+)?")
	v, err := sh.Output("go", "version")
	if err != nil {
		return fmt.Errorf("unexpected go error: %v", err)
	}
	compare := goVersionRegex.FindStringSubmatch(v)
	if len(compare) != 4 {
		return fmt.Errorf("unexpected go semver: %q", v)
	}

	compare = compare[1:]
	if compare[2] == "" {
		compare[2] = "0"
	}

	base := strings.SplitN(minVersion, ".", 3)
	if len(base) == 2 {
		base = append(base, "0")
	}
	for i := 0; i < 3; i++ {
		baseN, _ := strconv.Atoi(base[i])
		compareN, _ := strconv.Atoi(compare[i])
		if baseN > compareN {
			return fmt.Errorf("unexpected go version, minimum want %q, have %q", minVersion, strings.Join(compare, "."))
		}
		if baseN < compareN {
			break
		}
	}
	return nil
}

// Format formats code in this repository.
func Format() error {
	if err := sh.RunV("go", "mod", "tidy"); err != nil {
		return err
	}
	// addlicense strangely logs skipped files to stderr despite not being erroneous, so use the long sh.Exec form to
	// discard stderr too.
	if _, err := sh.Exec(map[string]string{}, io.Discard, io.Discard, "go", "run", fmt.Sprintf("github.com/google/addlicense@%s", addLicenseVersion),
		"-c", "The OWASP Coraza contributors",
		"-s=only",
		"-y=",
		"-ignore", "**/*.yml",
		"-ignore", "**/*.yaml",
		"-ignore", "examples/**",
		"-ignore", "third_party/**", "."); err != nil {
		return err
	}
	// Everything except third_party, which holds copies of other projects.
	goFiles, err := filepath.Glob("*.go")
	if err != nil {
		return err
	}
	args := append([]string{"run", fmt.Sprintf("github.com/rinchsan/gosimports/cmd/gosimports@%s", gosImportsVer),
		"-w",
		"-local",
		"github.com/corazawaf/coraza-proxy-wasm",
		"internal", "magefiles", "wasmplugin"}, goFiles...)
	return sh.RunV("go", args...)
}

// Lint verifies code quality.
func Lint() error {
	if err := sh.RunV("go", "run", fmt.Sprintf("github.com/golangci/golangci-lint/v2/cmd/golangci-lint@%s", golangCILintVer), "run"); err != nil {
		return err
	}

	mg.SerialDeps(Format)

	if sh.Run("git", "diff", "--exit-code") != nil {
		return errCommitFormatting
	}

	return nil
}

// Test runs all unit tests.
func Test() error {
	// by default multiphase is enabled
	if os.Getenv("MULTIPHASE_EVAL") == "false" {
		return sh.RunV("go", "test", "./...")
	}
	return sh.RunV("go", "test", "-tags=coraza.rule.multiphase_evaluation", "./...")
}

// Coverage runs tests with coverage, and with the race detector enabled for the native tests.
func Coverage() error {
	if err := os.MkdirAll("build", 0755); err != nil {
		return err
	}

	if _, err := os.Stat("build/main.wasm"); err != nil {
		return errors.New("build/main.wasm not found, please run `go run mage.go build`")
	}

	// by default multiphase is enabled
	profile, tags := "build/coverage_multi.txt", "-tags=coraza.rule.multiphase_evaluation"
	if os.Getenv("MULTIPHASE_EVAL") == "false" {
		profile, tags = "build/coverage.txt", "-tags="
	}

	if err := sh.RunV("go", "test", "-race", skipWasmTests, "-coverprofile="+profile, "-covermode=atomic", "-coverpkg=./...", tags, "./..."); err != nil {
		return err
	}
	// The race detector and the coverage cannot see inside the wasm binary. They only instrument the wasm
	// runtime, which makes compiling the filter about 10 times slower.
	if err := sh.RunV("go", "test", wasmTestTimeout, skipGoTests, tags, "."); err != nil {
		return err
	}
	return sh.RunV("go", "tool", "cover", "-html="+profile, "-o", "build/coverage.html")
}

// Doc runs godoc, access at http://localhost:6060
func Doc() error {
	return sh.RunV("go", "run", "golang.org/x/tools/cmd/godoc@latest", "-http=:6060")
}

// Check runs lint and tests.
func Check() {
	mg.SerialDeps(Lint, Test)
}

// Build builds the Coraza wasm plugin.
func Build() error {
	if err := os.MkdirAll("build", 0755); err != nil {
		return err
	}

	buildTags := []string{
		"no_fs_access", // https://github.com/corazawaf/coraza#build-tags
	}
	// By default multiphase evaluation is enabled
	if os.Getenv("MULTIPHASE_EVAL") != "false" {
		buildTags = append(buildTags, "coraza.rule.multiphase_evaluation")
	}
	if os.Getenv("TIMING") == "true" {
		buildTags = append(buildTags, "timing", "proxywasm_timing")
	}
	if os.Getenv("MEMSTATS") == "true" {
		buildTags = append(buildTags, "memstats")
	}

	return sh.RunWithV(map[string]string{"GOOS": "wasip1", "GOARCH": "wasm"}, "go", "build",
		// Builds a WASI reactor, which stays alive after initialization and exports the proxy-wasm callbacks.
		"-buildmode=c-shared",
		// Drops DWARF but keeps function names, needed for readable backtraces in the proxy logs.
		"-ldflags=-w",
		"-trimpath",
		"-tags="+strings.Join(buildTags, ","),
		"-o", filepath.Join("build", "main.wasm"),
		".")
}

// Ftw runs ftw tests with a built plugin and Envoy. Requires docker.
func Ftw() error {
	if err := sh.RunV("docker", "compose", "--file", "ftw/docker-compose.yml", "build", "--pull"); err != nil {
		return err
	}
	defer func() {
		_ = sh.RunV("docker", "compose", "--file", "ftw/docker-compose.yml", "down", "-v")
	}()
	env := map[string]string{
		"FTW_CLOUDMODE": os.Getenv("FTW_CLOUDMODE"),
		"FTW_INCLUDE":   os.Getenv("FTW_INCLUDE"),
		"ENVOY_IMAGE":   os.Getenv("ENVOY_IMAGE"),
	}
	if os.Getenv("ENVOY_NOWASM") == "true" {
		env["ENVOY_CONFIG"] = "/conf/envoy-config-nowasm.yaml"
	}
	task := "ftw"
	if os.Getenv("MEMSTATS") == "true" {
		task = "ftw-memstats"
	}
	return sh.RunWithV(env, "docker", "compose", "--file", "ftw/docker-compose.yml", "run", "--rm", task)
}

// RunEnvoyExample spins up the test environment of envoy, access at http://localhost:8080. Requires docker.
func RunEnvoyExample() error {
	return sh.RunWithV(map[string]string{"ENVOY_IMAGE": os.Getenv("ENVOY_IMAGE")}, "docker", "compose", "--file", "example/envoy/docker-compose.yml", "up")
}

// TeardownEnvoyExample tears down the test environment of envoy. Requires docker.
func TeardownEnvoyExample() error {
	return sh.RunV("docker", "compose", "--file", "example/envoy/docker-compose.yml", "down")
}

// ReloadEnvoyExample reload the test environment (container) of envoy in case of envoy or wasm update. Requires docker.
func ReloadEnvoyExample() error {
	return sh.RunV("docker", "compose", "--file", "example/envoy/docker-compose.yml", "restart")
}

var Default = Build
