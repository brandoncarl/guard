package hooks

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Harness enumerates the 5 supported coding-agent harnesses.
type Harness string

const (
	Claude      Harness = "claude"
	Codex       Harness = "codex"
	Antigravity Harness = "antigravity"
	OpenCode    Harness = "opencode"
	Pi          Harness = "pi"
)

// AllHarnesses lists all 5 supported harnesses in stable order.
var AllHarnesses = []Harness{Claude, Codex, Antigravity, OpenCode, Pi}

// InstallOptions controls hook installation.
type InstallOptions struct {
	Home       string
	BinPath    string
	Harnesses  []Harness
	ReplaceDCG bool
}

// InstallResult reports what was updated for a single harness.
type InstallResult struct {
	Harness Harness  `json:"harness"`
	Path    string   `json:"path"`
	Changed bool     `json:"changed"`
	Removed []string `json:"removed,omitempty"`
}

// HarnessStatus reports doctor health for a single harness.
type HarnessStatus struct {
	Harness    Harness `json:"harness"`
	Status     string  `json:"status"` // "ok" or "error"
	Path       string  `json:"path"`
	Configured string  `json:"configured,omitempty"`
	Detail     string  `json:"detail,omitempty"`
}

// DoctorReport aggregates health across all 5 harnesses.
type DoctorReport struct {
	Ok        bool            `json:"ok"`
	Harnesses []HarnessStatus `json:"harnesses"`
}

// Install wires fleet-guard into the requested harnesses idempotently.
func Install(opts InstallOptions) ([]InstallResult, error) {
	if opts.Home == "" {
		return nil, errors.New("home directory is required")
	}
	if opts.BinPath == "" {
		return nil, errors.New("binary path is required")
	}
	targets := opts.Harnesses
	if len(targets) == 0 {
		targets = AllHarnesses
	}
	var results []InstallResult
	for _, h := range targets {
		var (
			res InstallResult
			err error
		)
		switch h {
		case Claude:
			res, err = installClaude(opts.Home, opts.BinPath, opts.ReplaceDCG)
		case Codex:
			res, err = installCodex(opts.Home, opts.BinPath, opts.ReplaceDCG)
		case Antigravity:
			res, err = installAntigravity(opts.Home, opts.BinPath, opts.ReplaceDCG)
		case OpenCode:
			res, err = installOpenCode(opts.Home, opts.BinPath, opts.ReplaceDCG)
		case Pi:
			res, err = installPi(opts.Home, opts.BinPath, opts.ReplaceDCG)
		default:
			err = fmt.Errorf("unknown harness %q", h)
		}
		if err != nil {
			return results, err
		}
		results = append(results, res)
	}
	return results, nil
}

// Doctor checks all 5 harness configurations and verifies configured executables.
func Doctor(home string) DoctorReport {
	report := DoctorReport{Ok: true}
	checks := []func(string) HarnessStatus{
		doctorClaude,
		doctorCodex,
		doctorAntigravity,
		doctorOpenCode,
		doctorPi,
	}
	for _, fn := range checks {
		st := fn(home)
		if st.Status != "ok" {
			report.Ok = false
		}
		report.Harnesses = append(report.Harnesses, st)
	}
	return report
}

// --- Claude Code (~/.claude/settings.json) ---

func claudePath(home string) string {
	return filepath.Join(home, ".claude", "settings.json")
}

func installClaude(home, binPath string, replaceDCG bool) (InstallResult, error) {
	path := claudePath(home)
	root, orig, err := readJSONMap(path)
	if err != nil {
		return InstallResult{}, err
	}
	changed := updatePreToolUse(root, "Bash|PowerShell|Monitor", binPath, replaceDCG)
	if err := writeJSONMapIfChanged(path, root, orig, changed); err != nil {
		return InstallResult{}, err
	}
	return InstallResult{Harness: Claude, Path: path, Changed: changed}, nil
}

func doctorClaude(home string) HarnessStatus {
	path := claudePath(home)
	return doctorPreToolUseFile(Claude, path, "Bash|PowerShell|Monitor")
}

// --- Codex (~/.codex/hooks.json) ---

func codexPath(home string) string {
	return filepath.Join(home, ".codex", "hooks.json")
}

func installCodex(home, binPath string, replaceDCG bool) (InstallResult, error) {
	path := codexPath(home)
	root, orig, err := readJSONMap(path)
	if err != nil {
		return InstallResult{}, err
	}
	changed := updatePreToolUse(root, "Bash", binPath, replaceDCG)
	if err := writeJSONMapIfChanged(path, root, orig, changed); err != nil {
		return InstallResult{}, err
	}
	return InstallResult{Harness: Codex, Path: path, Changed: changed}, nil
}

func doctorCodex(home string) HarnessStatus {
	path := codexPath(home)
	return doctorPreToolUseFile(Codex, path, "Bash")
}

// --- Antigravity (~/.gemini/config/hooks.json) ---

func antigravityPath(home string) string {
	return filepath.Join(home, ".gemini", "config", "hooks.json")
}

func installAntigravity(home, binPath string, replaceDCG bool) (InstallResult, error) {
	path := antigravityPath(home)
	root, orig, err := readJSONMap(path)
	if err != nil {
		return InstallResult{}, err
	}
	res := InstallResult{Harness: Antigravity, Path: path}
	changed := false
	if replaceDCG {
		if _, ok := root["dcg"]; ok {
			delete(root, "dcg")
			res.Removed = append(res.Removed, "key:dcg")
			changed = true
		}
	}
	want := map[string]any{
		"PreToolUse": []any{
			map[string]any{
				"matcher": "run_command",
				"hooks": []any{
					map[string]any{
						"type":    "command",
						"command": binPath,
					},
				},
			},
		},
	}
	wantJSON, _ := json.Marshal(want)
	curJSON, _ := json.Marshal(root["fleet-guard"])
	if string(curJSON) != string(wantJSON) {
		root["fleet-guard"] = want
		changed = true
	}
	if err := writeJSONMapIfChanged(path, root, orig, changed); err != nil {
		return InstallResult{}, err
	}
	res.Changed = changed
	return res, nil
}

func doctorAntigravity(home string) HarnessStatus {
	path := antigravityPath(home)
	st := HarnessStatus{Harness: Antigravity, Path: path, Status: "error"}
	root, _, err := readJSONMap(path)
	if err != nil {
		st.Detail = err.Error()
		return st
	}
	fg, ok := root["fleet-guard"].(map[string]any)
	if !ok {
		st.Detail = "missing fleet-guard entry"
		return st
	}
	cmd, found := findPreToolUseCommand(fg["PreToolUse"], "run_command")
	if !found {
		st.Detail = "missing run_command PreToolUse hook"
		return st
	}
	return checkConfiguredBinary(st, cmd)
}

// --- OpenCode (~/.config/opencode/plugins/fleet-guard.js) ---

func openCodePath(home string) string {
	return filepath.Join(home, ".config", "opencode", "plugins", "fleet-guard.js")
}

func openCodePluginSource(binPath string) string {
	binJSON, _ := json.Marshal(binPath)
	return fmt.Sprintf(`// fleet-guard-opencode-plugin: generated by `+"`fleet-guard install --opencode`"+` — do not edit.
// Supports OpenCode v1 <= 1.3.3 (named FleetGuard), v1 >= 1.3.4 (default.server), and v2 (default.setup).
import { spawnSync } from "node:child_process";

const FLEET_GUARD_BIN = %s;

function envFlag(name) {
  const value = process.env[name];
  return typeof value === "string" && ["1", "true", "yes", "y", "on"].includes(value.trim().toLowerCase());
}

function noVerdict(detail) {
  const setting = process.env.FLEET_GUARD_CRASH_DECISION;
  if (typeof setting === "string" && setting.trim().toLowerCase() === "allow") {
    console.error("[fleet-guard] OpenCode guard got no verdict (" + detail + "); allowed by FLEET_GUARD_CRASH_DECISION=allow");
    return null;
  }
  console.error("[fleet-guard] OpenCode guard got no verdict (" + detail + "); blocking");
  return "Blocked by fleet-guard: no verdict (" + detail + "). Set FLEET_GUARD_CRASH_DECISION=allow to fail open.";
}

function denyReason(command) {
  if (typeof command !== "string" || command.length === 0) return null;
  let result;
  try {
    result = spawnSync(process.env.FLEET_GUARD_BIN || FLEET_GUARD_BIN, {
      input: JSON.stringify({ tool_name: "Bash", tool_input: { command }, explicit_verdict: true }),
      encoding: "utf8",
      env: { ...process.env, OPENCODE: "1" },
      timeout: 10000,
    });
  } catch (err) {
    console.error("[fleet-guard] could not run binary: " + err);
    return null;
  }
  if (!result) return null;
  if (result.error && result.status == null && !result.signal) {
    console.error("[fleet-guard] could not spawn binary: " + result.error);
    return null;
  }

  const text = (result.stdout || "").trim();
  let decision = null;
  if (text) {
    try {
      decision = JSON.parse(text);
    } catch {
      decision = null;
    }
  }
  const hso = decision && typeof decision === "object" ? decision.hookSpecificOutput : undefined;
  const verdict = hso && hso.permissionDecision;
  if (verdict === "deny" || verdict === "ask") {
    return (hso && hso.permissionDecisionReason) || "Blocked by fleet-guard";
  }

  const stderr = (result.stderr || "").trim().slice(-500);
  const tail = stderr ? ": " + stderr : "";
  if (result.signal) {
    return noVerdict("killed by " + result.signal + tail);
  }
  if (result.status !== 0) return noVerdict("exited " + result.status + tail);
  if (!text) return noVerdict("empty stdout" + tail);
  if (decision && typeof decision === "object" && (decision.verdict === "allow" || decision.dcg_verdict === "allow")) {
    return null;
  }
  return noVerdict("unrecognized stdout");
}

function guardTool(tool, args) {
  if (envFlag("FLEET_GUARD_BYPASS")) return;
  const knownShell = tool === "bash" || tool === "shell";
  const hasCommand = args !== null && typeof args === "object" && "command" in args;
  if (!knownShell && !hasCommand) return;
  const command = hasCommand ? args.command : undefined;
  if (typeof command !== "string" || command.trim().length === 0) {
    throw new Error("Blocked by fleet-guard: incompatible OpenCode shell payload; expected a non-empty command string.");
  }
  const reason = denyReason(command);
  if (reason) throw new Error(reason);
}

function v1Hooks() {
  return {
    "tool.execute.before": async (input, output) => {
      guardTool(input?.tool, output?.args);
    },
  };
}

export const FleetGuard = async () => v1Hooks();

export default {
  id: "fleet-guard",
  server: async () => v1Hooks(),
  async setup(ctx) {
    if (typeof ctx?.tool?.hook !== "function") {
      throw new Error("[fleet-guard] Incompatible OpenCode v2 tool hook API.");
    }
    await ctx.tool.hook("execute.before", async (event) => {
      guardTool(event?.tool, event?.input);
    });
  },
};
`, string(binJSON))
}

func installOpenCode(home, binPath string, replaceDCG bool) (InstallResult, error) {
	path := openCodePath(home)
	res := InstallResult{Harness: OpenCode, Path: path}
	changed, err := writeFileIfChanged(path, []byte(openCodePluginSource(binPath)), 0o644)
	if err != nil {
		return res, err
	}
	res.Changed = changed
	if replaceDCG {
		old := filepath.Join(home, ".config", "opencode", "plugins", "dcg-guard.js")
		removed, err := removeIfExistsReport(old)
		if err != nil {
			return res, err
		}
		if removed {
			res.Removed = append(res.Removed, old)
			res.Changed = true
		}
	}
	return res, nil
}

func doctorOpenCode(home string) HarnessStatus {
	path := openCodePath(home)
	return doctorJSConstFile(OpenCode, path, "const FLEET_GUARD_BIN = ")
}

// --- Pi (~/.pi/agent/extensions/fleet-guard.ts) ---

func piPath(home string) string {
	return filepath.Join(home, ".pi", "agent", "extensions", "fleet-guard.ts")
}

func piExtensionSource(binPath string) string {
	binJSON, _ := json.Marshal(binPath)
	return fmt.Sprintf(`// Pi extension routing bash tool_call events through fleet-guard.
// Standalone module: MUST import only node:* built-ins.
import { spawnSync } from "node:child_process";
import type { SpawnSyncReturns } from "node:child_process";
import { existsSync } from "node:fs";

const FLEET_GUARD_BIN = %s;

export interface FleetGuardBlockResult {
  block: true;
  reason: string;
}

interface HookOutput {
  permissionDecision?: string;
  permissionDecisionReason?: string;
}

interface HookPayload {
  verdict?: string;
  dcg_verdict?: string;
  hookSpecificOutput?: HookOutput;
}

interface PiToolCallEvent {
  toolName?: string;
  input?: { command?: string };
}

interface PiExtensionApi {
  on(event: "tool_call", handler: (event: PiToolCallEvent) => FleetGuardBlockResult | undefined): void;
}

function isStringValue(value: unknown): value is string {
  return Object.prototype.toString.call(value) === "[object String]";
}

function resolveBin(override?: string): string {
  if (override && override.length > 0) return override;
  const fromEnv = process.env.FLEET_GUARD_BIN;
  if (fromEnv && fromEnv.length > 0) return fromEnv;
  return existsSync(FLEET_GUARD_BIN) ? FLEET_GUARD_BIN : "fleet-guard";
}

function allowOnCrash(): boolean {
  const setting = process.env.FLEET_GUARD_CRASH_DECISION;
  return Boolean(setting && setting.trim().toLowerCase() === "allow");
}

function runGuard(command: string, bin?: string): SpawnSyncReturns<string> | null {
  try {
    return spawnSync(resolveBin(bin), [], {
      input: JSON.stringify({
        tool_name: "Bash",
        tool_input: { command },
        explicit_verdict: true,
      }),
      encoding: "utf8",
      timeout: 10_000,
    });
  } catch {
    return null;
  }
}

export function evaluateFleetGuardCommand(command: string, bin?: string): FleetGuardBlockResult | undefined {
  if (command.length === 0) return undefined;
  const res = runGuard(command, bin);
  if (!res || (res.error && res.status === null && !res.signal)) return undefined;

  const stdout = (res.stdout ?? "").trim();
  if (stdout.length > 0) {
    try {
      const parsed: HookPayload | null = JSON.parse(stdout);
      const hso = parsed?.hookSpecificOutput;
      const decision = hso?.permissionDecision;
      if (decision === "deny" || decision === "ask") {
        const reason = hso?.permissionDecisionReason;
        return {
          block: true,
          reason: isStringValue(reason) && reason.length > 0 ? reason : "Blocked by fleet-guard",
        };
      }
      if (
        res.status === 0 &&
        !res.signal &&
        (parsed?.verdict === "allow" || parsed?.dcg_verdict === "allow" || decision === "allow")
      ) {
        return undefined;
      }
    } catch {
      // Fall through.
    }
  }

  if (allowOnCrash()) return undefined;
  const stderr = (res.stderr ?? "").trim().slice(-500);
  return {
    block: true,
    reason: stderr.length > 0 ? stderr : "Blocked by fleet-guard",
  };
}

export default function registerFleetGuard(pi: PiExtensionApi): void {
  pi.on("tool_call", (event) => {
    if (event.toolName !== "bash") return undefined;
    const command = event.input?.command;
    if (!isStringValue(command)) return undefined;
    return evaluateFleetGuardCommand(command);
  });
}
`, string(binJSON))
}

func installPi(home, binPath string, replaceDCG bool) (InstallResult, error) {
	path := piPath(home)
	res := InstallResult{Harness: Pi, Path: path}
	changed, err := writeFileIfChanged(path, []byte(piExtensionSource(binPath)), 0o644)
	if err != nil {
		return res, err
	}
	res.Changed = changed
	if replaceDCG {
		for _, old := range []string{
			filepath.Join(home, ".pi", "agent", "extensions", "dcg-guard.ts"),
			filepath.Join(home, ".omp", "agent", "extensions", "dcg-guard.ts"),
		} {
			removed, err := removeIfExistsReport(old)
			if err != nil {
				return res, err
			}
			if removed {
				res.Removed = append(res.Removed, old)
				res.Changed = true
			}
		}
	}
	return res, nil
}

func doctorPi(home string) HarnessStatus {
	path := piPath(home)
	return doctorJSConstFile(Pi, path, "const FLEET_GUARD_BIN = ")
}

// --- Shared JSON & file helpers ---

func updatePreToolUse(root map[string]any, matcher, binPath string, replaceDCG bool) bool {
	hooksMap, ok := root["hooks"].(map[string]any)
	if !ok {
		hooksMap = map[string]any{}
		root["hooks"] = hooksMap
	}
	rawList, _ := hooksMap["PreToolUse"].([]any)
	changed := false
	found := false

	out := make([]any, 0, len(rawList)+1)
	for _, entryAny := range rawList {
		entry, ok := entryAny.(map[string]any)
		if !ok {
			out = append(out, entryAny)
			continue
		}
		innerRaw, _ := entry["hooks"].([]any)
		newInner := make([]any, 0, len(innerRaw))
		for _, hAny := range innerRaw {
			h, ok := hAny.(map[string]any)
			if !ok {
				newInner = append(newInner, hAny)
				continue
			}
			cmd, _ := h["command"].(string)
			if replaceDCG && strings.Contains(cmd, "fleet hook confirm") && strings.Contains(cmd, "--wrap-dcg") {
				updated := replaceWrapDCGArg(cmd, binPath)
				if updated != cmd {
					h["command"] = updated
					changed = true
				}
				found = true
				newInner = append(newInner, h)
				continue
			}
			if isFleetGuardCommand(cmd) {
				if cmd != binPath {
					h["command"] = binPath
					changed = true
				}
				found = true
				newInner = append(newInner, h)
				continue
			}
			if replaceDCG && isDCGCommand(cmd) {
				changed = true
				continue
			}
			newInner = append(newInner, h)
		}
		if len(newInner) == 0 && len(innerRaw) > 0 {
			changed = true
			continue
		}
		entry["hooks"] = newInner
		out = append(out, entry)
	}

	if !found {
		fgEntry := map[string]any{
			"matcher": matcher,
			"hooks": []any{
				map[string]any{
					"type":    "command",
					"command": binPath,
				},
			},
		}
		out = append([]any{fgEntry}, out...)
		changed = true
	}
	hooksMap["PreToolUse"] = out
	return changed
}

func doctorPreToolUseFile(h Harness, path, matcher string) HarnessStatus {
	st := HarnessStatus{Harness: h, Path: path, Status: "error"}
	root, _, err := readJSONMap(path)
	if err != nil {
		st.Detail = err.Error()
		return st
	}
	hooksMap, ok := root["hooks"].(map[string]any)
	if !ok {
		st.Detail = "missing hooks map"
		return st
	}
	cmd, found := findPreToolUseCommand(hooksMap["PreToolUse"], matcher)
	if !found {
		st.Detail = "missing fleet-guard PreToolUse hook"
		return st
	}
	return checkConfiguredBinary(st, cmd)
}

func findPreToolUseCommand(preAny any, matcher string) (string, bool) {
	list, _ := preAny.([]any)
	for _, entryAny := range list {
		entry, ok := entryAny.(map[string]any)
		if !ok {
			continue
		}
		m, _ := entry["matcher"].(string)
		if m != matcher && matcher != "" {
			continue
		}
		inner, _ := entry["hooks"].([]any)
		for _, hAny := range inner {
			h, ok := hAny.(map[string]any)
			if !ok {
				continue
			}
			cmd, _ := h["command"].(string)
			if strings.Contains(cmd, "fleet hook confirm") && strings.Contains(cmd, "--wrap-dcg") {
				if wrapped := extractWrapDCGArg(cmd); isFleetGuardCommand(wrapped) {
					return wrapped, true
				}
				continue
			}
			if isFleetGuardCommand(cmd) {
				return cmd, true
			}
		}
	}
	return "", false
}

func doctorJSConstFile(h Harness, path, prefix string) HarnessStatus {
	st := HarnessStatus{Harness: h, Path: path, Status: "error"}
	data, err := os.ReadFile(path)
	if err != nil {
		st.Detail = err.Error()
		return st
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, prefix) {
			raw := strings.TrimSuffix(strings.TrimPrefix(line, prefix), ";")
			var bin string
			if err := json.Unmarshal([]byte(raw), &bin); err != nil {
				st.Detail = "could not parse binary constant"
				return st
			}
			return checkConfiguredBinary(st, bin)
		}
	}
	st.Detail = "missing FLEET_GUARD_BIN constant"
	return st
}

func checkConfiguredBinary(st HarnessStatus, binPath string) HarnessStatus {
	st.Configured = binPath
	info, err := os.Stat(binPath)
	if err != nil {
		st.Detail = fmt.Sprintf("binary missing: %s", binPath)
		return st
	}
	if info.IsDir() || info.Mode()&0o111 == 0 {
		st.Detail = fmt.Sprintf("binary not executable: %s", binPath)
		return st
	}
	st.Status = "ok"
	return st
}

func isFleetGuardCommand(cmd string) bool {
	return filepath.Base(strings.TrimSpace(cmd)) == "fleet-guard"
}

func isDCGCommand(cmd string) bool {
	return filepath.Base(strings.TrimSpace(cmd)) == "dcg"
}

func replaceWrapDCGArg(cmd, binPath string) string {
	fields := strings.Fields(cmd)
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == "--wrap-dcg" {
			fields[i+1] = binPath
			return strings.Join(fields, " ")
		}
	}
	return cmd
}

func extractWrapDCGArg(cmd string) string {
	fields := strings.Fields(cmd)
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == "--wrap-dcg" {
			return fields[i+1]
		}
	}
	return ""
}

func readJSONMap(path string) (map[string]any, []byte, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return map[string]any{}, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(string(data)) == "" {
		return map[string]any{}, data, nil
	}
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, nil, fmt.Errorf("invalid JSON in %s: %w", path, err)
	}
	// Decode again with numbers kept as text: float64 rounds large ones.
	root = nil
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		return nil, nil, fmt.Errorf("invalid JSON in %s: %w", path, err)
	}
	if root == nil {
		root = map[string]any{}
	}
	return root, data, nil
}

func writeJSONMapIfChanged(path string, root map[string]any, orig []byte, changed bool) error {
	if !changed && orig != nil {
		return nil
	}
	var encoded bytes.Buffer
	enc := json.NewEncoder(&encoded)
	enc.SetEscapeHTML(false) // keep && in hook commands readable
	enc.SetIndent("", "  ")
	if err := enc.Encode(root); err != nil {
		return err
	}
	_, err := writeFileIfChanged(path, encoded.Bytes(), 0o644)
	return err
}

func writeFileIfChanged(path string, data []byte, defaultMode os.FileMode) (bool, error) {
	// Write through a symlink, such as one into a dotfiles repo, instead of replacing it.
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	mode := defaultMode
	if existing, err := os.ReadFile(path); err == nil {
		if string(existing) == string(data) {
			return false, nil
		}
		if info, statErr := os.Stat(path); statErr == nil {
			mode = info.Mode().Perm()
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".fleet-guard-tmp-*")
	if err != nil {
		return false, err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return false, err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return false, err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return false, err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return false, err
	}
	return true, nil
}

func removeIfExistsReport(path string) (bool, error) {
	err := os.Remove(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}
