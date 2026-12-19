package installscripts

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func shell(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh is not installed")
	}
	return path
}
func runShell(t *testing.T, script string, env ...string) string {
	t.Helper()
	file, err := filepath.Abs("install.sh")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(shell(t), "-c", script, "test", filepath.ToSlash(file))
	cmd.Env = append(os.Environ(), append([]string{"NN_INSTALL_LIBRARY=1"}, env...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("shell: %v\n%s", err, out)
	}
	return string(out)
}
func TestShellSyntax(t *testing.T) {
	out, err := exec.Command(shell(t), "-n", "install.sh").CombinedOutput()
	if err != nil {
		t.Fatalf("syntax: %v\n%s", err, out)
	}
}
func TestSetupCodeParse(t *testing.T) {
	fields := "server=https://10.0.0.5:7443\nfingerprint=" + strings.Repeat("a", 64) + "\nspki=" + strings.Repeat("A", 43) + "=\nsession=0123456789abcdef\nsecret=" + strings.Repeat("s", 43) + "\ntoken=join-token\nname=web01\nkind=agent\nversion=v0.1.0\nexpires=2099-01-01T00:00:00Z\nfuture=ignored\n"
	code := func(text string) string { return "nnsetup1:" + base64.RawURLEncoding.EncodeToString([]byte(text)) }
	out := runShell(t, `. "$1"; parse_code "$CODE"; [ "$name" = web01 ]; [ "$server" = https://10.0.0.5:7443 ]; [ "$spki" = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' ]; printf ok`, "CODE="+code(fields))
	if out != "ok" {
		t.Fatalf("parse: %q", out)
	}
	for _, invalid := range []string{"nnsetup1:!", code(strings.ReplaceAll(fields, "name=web01\n", "")), code(fields + "name=duplicate\n"), code(strings.ReplaceAll(fields, "name=web01", "name=$(touch /tmp/nn-injection)")), code(strings.ReplaceAll(fields, "server=https://10.0.0.5:7443", "server=https://host';id;#"))} {
		runShell(t, `. "$1"; if parse_code "$CODE"; then exit 1; fi`, "CODE="+invalid)
	}
}
func TestRollbackJournal(t *testing.T) {
	shell(t)
	root := t.TempDir()
	fake := filepath.Join(root, "fake")
	if err := os.Mkdir(fake, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"systemctl", "useradd", "userdel", "id"} {
		body := "#!/bin/sh\nprintf '%s\\n' \"" + name + " $*\" >> \"$CALLS\"\n"
		if name == "id" {
			body += "exit 0\n"
		}
		if err := os.WriteFile(filepath.Join(fake, name), []byte(body), 0700); err != nil {
			t.Fatal(err)
		}
	}
	root = filepath.ToSlash(root)
	fake = filepath.ToSlash(fake)
	script := `. "$1"
install_root=$ROOT/install; unit_root=$ROOT/units; journal=$ROOT/install/web01.journal
mkdir "$install_root" "$unit_root"
: > "$journal"
make_dir "$install_root/web01"
record user nni-test
useradd nni-test
make_file "$install_root/web01/config"
printf data > "$install_root/web01/config"
# The service can make runtime files after installation.
printf state > "$install_root/web01/runtime"
make_file "$unit_root/nn-web01.service"
printf unit > "$unit_root/nn-web01.service"
record unit nn-web01.service
rollback
[ ! -e "$journal" ] && [ ! -e "$install_root/web01" ] && [ ! -e "$unit_root/nn-web01.service" ]
`
	runShell(t, script, "ROOT="+root, "CALLS="+root+"/calls", "PATH="+fake+string(os.PathListSeparator)+os.Getenv("PATH"))
	b, err := os.ReadFile(filepath.FromSlash(root + "/calls"))
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	for _, want := range []string{"useradd nni-test", "systemctl stop nn-web01.service", "systemctl disable nn-web01.service", "userdel nni-test", "systemctl daemon-reload"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %s:\n%s", want, got)
		}
	}
	if strings.Index(got, "systemctl stop") > strings.Index(got, "userdel") {
		t.Fatalf("wrong rollback order:\n%s", got)
	}
}

func TestDownloadFailureAbortsWithoutRemovingExistingInstall(t *testing.T) {
	root := filepath.ToSlash(t.TempDir())
	out := runShell(t, `. "$1"
work=$ROOT/work; mkdir "$work"
journal=$ROOT/existing.journal; printf 'existing install\n' > "$journal"
armed=1; success=0; journal_active=0; stage=download
secret=must-not-be-printed; token=must-not-be-printed
session_call() { printf '%s %s\n' "$1" "$2" >> "$ROOT/calls"; }
set +e
(trap cleanup EXIT; exit 7)
rc=$?
set -e
[ "$rc" -eq 7 ]
[ -f "$journal" ] && [ ! -e "$work" ]
[ "$(cat "$ROOT/calls")" = 'POST /step
POST /abort' ]
printf ok`, "ROOT="+root)
	if strings.Contains(out, "must-not-be-printed") || !strings.HasSuffix(out, "ok") {
		t.Fatalf("failure cleanup: %s", out)
	}
}

func TestRollbackFailureKeepsJournalAndAborts(t *testing.T) {
	root := filepath.ToSlash(t.TempDir())
	out := runShell(t, `. "$1"
work=$ROOT/work; mkdir "$work"
install_root=$ROOT/install; unit_root=$ROOT/units
journal=$ROOT/failed.journal
printf 'file|/outside-the-install-root\n' > "$journal"
armed=1; success=0; journal_active=1; stage=service
secret=must-not-be-printed
systemctl() { return 0; }
session_call() { printf '%s %s\n' "$1" "$2" >> "$ROOT/calls"; }
set +e
(trap cleanup EXIT; exit 9)
rc=$?
set -e
[ "$rc" -ne 0 ] && [ -f "$journal" ]
grep -q '^POST /abort$' "$ROOT/calls"
printf ok`, "ROOT="+root)
	if !strings.Contains(out, "Rollback had errors") || strings.Contains(out, "must-not-be-printed") {
		t.Fatalf("rollback errors were hidden or leaked a secret: %s", out)
	}
}

func TestPowerShellSyntax(t *testing.T) {
	path := ""
	for _, name := range []string{"pwsh", "powershell"} {
		if p, err := exec.LookPath(name); err == nil {
			path = p
			break
		}
	}
	if path == "" {
		t.Skip("PowerShell is not installed")
	}
	// A binary on PATH may still be unusable (for example, a sandbox can
	// prevent the PowerShell host from initializing). Probe separately so a
	// real parser error below is never mistaken for an unavailable runtime.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, path, "-NoProfile", "-NonInteractive", "-Command", "exit 0").CombinedOutput(); err != nil {
		t.Skipf("PowerShell cannot run: %v (%s)", err, out)
	}
	file, err := filepath.Abs("install.ps1")
	if err != nil {
		t.Fatal(err)
	}
	command := fmt.Sprintf(`$tokens=$null; $errors=$null; [System.Management.Automation.Language.Parser]::ParseFile('%s',[ref]$tokens,[ref]$errors) | Out-Null; if ($errors.Count) { $errors | Out-String | Write-Output; exit 1 }`, strings.ReplaceAll(file, "'", "''"))
	out, err := exec.Command(path, "-NoProfile", "-NonInteractive", "-Command", command).CombinedOutput()
	if err != nil {
		t.Fatalf("syntax: %v\n%s", err, out)
	}
}

func TestBootstrapCannotBeReplaced(t *testing.T) {
	runShell(t, `. "$1"
server=https://genuine; spki=pin; fingerprint=cert
if check_bootstrap; then exit 1; fi
NN_EXPECTED_SERVER=$server; NN_EXPECTED_SPKI=$spki; NN_EXPECTED_FINGERPRINT=$fingerprint
check_bootstrap
server=https://attacker; if check_bootstrap; then exit 1; fi
server=$NN_EXPECTED_SERVER; spki=attacker; if check_bootstrap; then exit 1; fi
spki=$NN_EXPECTED_SPKI; fingerprint=attacker; if check_bootstrap; then exit 1; fi
`)
}

func TestArchiveRequiresUniqueRegularMembers(t *testing.T) {
	for _, kind := range []string{"regular", "missing-unit", "duplicate", "symlink", "duplicate-link", "hardlink"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			f, err := os.Create(filepath.Join(root, "release.tar.gz"))
			if err != nil {
				t.Fatal(err)
			}
			gz := gzip.NewWriter(f)
			tw := tar.NewWriter(gz)
			add := func(name string, typ byte) {
				t.Helper()
				h := &tar.Header{Name: name, Typeflag: typ, Mode: 0755}
				if typ == tar.TypeSymlink || typ == tar.TypeLink {
					h.Linkname = "/outside"
				}
				if err := tw.WriteHeader(h); err != nil {
					t.Fatal(err)
				}
			}
			typ := byte(tar.TypeReg)
			if kind == "symlink" {
				typ = tar.TypeSymlink
			}
			if kind == "hardlink" {
				typ = tar.TypeLink
			}
			add("package/nn-agent", typ)
			if kind != "missing-unit" {
				add("package/nn-agent.service", tar.TypeReg)
			}
			if kind == "duplicate" {
				add("package/nn-agent", tar.TypeReg)
			}
			if kind == "duplicate-link" {
				add("package/nn-agent", tar.TypeSymlink)
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			if err := gz.Close(); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			expect := "bad"
			if kind == "regular" {
				expect = "ok"
			}
			runShell(t, `. "$1"; cd "$ROOT"; work=.; result=bad; if check_archive_members release.tar.gz package/nn-agent package/nn-agent.service; then result=ok; fi; [ "$result" = "$EXPECT" ]`, "ROOT="+filepath.ToSlash(root), "EXPECT="+expect)
		})
	}
}

func TestPowerShellBootstrapAndReparseSafety(t *testing.T) {
	path, err := exec.LookPath("powershell")
	if err != nil {
		t.Skip("PowerShell unavailable")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, path, "-NoProfile", "-NonInteractive", "-Command", "exit 0").CombinedOutput(); err != nil {
		t.Skipf("PowerShell cannot run: %v %s", err, out)
	}
	root := t.TempDir()
	library, err := filepath.Abs("install.ps1")
	if err != nil {
		t.Fatal(err)
	}
	script := `$ErrorActionPreference='Stop'
$library=[IO.File]::ReadAllText($args[0]).Split(@('$Code = $env:NN_SETUP_CODE'),[StringSplitOptions]::None)[0]
. ([scriptblock]::Create($library))
$fields=@{server='https://genuine';spki='pin';fingerprint='cert'}
Assert-Bootstrap $fields 'https://genuine' 'pin' 'cert'
foreach ($values in @(@('','pin','cert'),@('https://attacker','pin','cert'),@('https://genuine','bad','cert'),@('https://genuine','pin','bad'))) {
 $rejected=$false
 try { Assert-Bootstrap $fields $values[0] $values[1] $values[2] } catch { $rejected=$true }
 if (-not $rejected) { throw 'Bootstrap substitution accepted.' }
}
$outside=Join-Path $args[1] 'outside';$tree=Join-Path $args[1] 'tree'
$null=New-Item -ItemType Directory -Path $outside,$tree
$sentinel=Join-Path $outside 'keep';[IO.File]::WriteAllText($sentinel,'keep')
$link=Join-Path $tree 'link'
$null=New-Item -ItemType Junction -Path $link -Target $outside
$rejected=$false
try { Remove-SafeTree $tree } catch { $rejected=$true }
if (-not $rejected -or -not [IO.File]::Exists($sentinel)) { throw 'Rollback followed a reparse point.' }
[IO.Directory]::Delete($link,$false)
Remove-SafeTree $tree
if ([IO.Directory]::Exists($tree) -or -not [IO.File]::Exists($sentinel)) {throw 'Safe removal failed.'}
`
	file := filepath.Join(root, "security.ps1")
	if err := os.WriteFile(file, []byte(script), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(ctx, path, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", file, library, root).CombinedOutput(); err != nil {
		t.Fatalf("security helpers: %v\n%s", err, out)
	}
}

// Windows PowerShell 5.1 runs on .NET Framework, which has no
// String.Split(string[], int) overload. A call like $s.Split(@('='), 2)
// binds to Split(string[], StringSplitOptions) there and fails with
// "cannot convert 2 to StringSplitOptions". pwsh accepts it, so the
// syntax test cannot catch this; forbid the pattern statically.
func TestPowerShellSplitCompatibleWithWindowsPowerShell(t *testing.T) {
	b, err := os.ReadFile("install.ps1")
	if err != nil {
		t.Fatal(err)
	}
	for i, line := range strings.Split(string(b), "\n") {
		if strings.Contains(line, ".Split(@(") {
			t.Errorf("install.ps1:%d: use .Split([char[]]'x', n) for Windows PowerShell 5.1: %s", i+1, strings.TrimSpace(line))
		}
	}
}

// Account names such as "NT AUTHORITY\LOCAL SERVICE" are localized on
// non-English Windows, so the task must name the account by SID.
func TestPowerShellTaskUsesLocalServiceSID(t *testing.T) {
	b, err := os.ReadFile("install.ps1")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Contains(s, `-User 'NT AUTHORITY`) || !strings.Contains(s, `New-ScheduledTaskPrincipal -UserId 'S-1-5-19' -LogonType ServiceAccount`) {
		t.Fatal("install.ps1 must register the task for LOCAL SERVICE by SID")
	}
}

func runPull(t *testing.T, script string, env ...string) string {
	t.Helper()
	file, err := filepath.Abs("install-pull.sh")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(shell(t), "-c", script, "test", filepath.ToSlash(file))
	cmd.Env = append(os.Environ(), append([]string{"NN_INSTALL_LIBRARY=1"}, env...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("shell: %v\n%s", err, out)
	}
	return string(out)
}

func TestPullShellSyntax(t *testing.T) {
	for _, name := range []string{"sh", "dash", "bash"} {
		path, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		if out, err := exec.Command(path, "-n", "install-pull.sh").CombinedOutput(); err != nil {
			t.Fatalf("%s syntax: %v\n%s", name, err, out)
		}
	}
}

// The pull installer must work on hosts that cannot reach the server: it has
// no server URL, no onboarding session and no pinned server request.
func TestPullInstallersNeverContactServer(t *testing.T) {
	for _, file := range []string{"install-pull.sh", "install-pull.ps1"} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"/v1/", "pinnedpubkey", "NN_EXPECTED_SERVER", "X-NN-Onboard-Secret", "7443"} {
			if strings.Contains(string(b), bad) {
				t.Errorf("%s contains %q", file, bad)
			}
		}
		if !strings.Contains(string(b), "https://github.com/JulianStremel/NetNoodle/releases/download") {
			t.Errorf("%s: release source changed", file)
		}
	}
}

func TestPullShellValidation(t *testing.T) {
	runPull(t, `. "$1"
for v in 10.1.2.3:7444 0.0.0.0:7444 '[fd00::1]:7444'; do valid_listen "$v" || { echo "listen $v"; exit 1; }; done
for v in rproxy:7444 10.1.2.3 '10.1.2.3:7444;id' '$(id):1' ''; do if valid_listen "$v"; then echo "listen $v"; exit 1; fi; done
for v in 192.168.1.10 10.0.0.0/8 fd00::/64; do valid_net "$v" || { echo "net $v"; exit 1; }; done
for v in 'a b' '1.2.3.4;id' host.example ''; do if valid_net "$v"; then echo "net $v"; exit 1; fi; done
valid_version v0.1.0 && valid_version v0.1.0-rc.3
if valid_version 0.1.0; then exit 1; fi
if valid_version 'v1.2.3;id'; then exit 1; fi
valid_hex64 `+strings.Repeat("a", 64)+`
if valid_hex64 `+strings.Repeat("g", 64)+`; then exit 1; fi
`)
}

func TestPullArchiveMembers(t *testing.T) {
	root := t.TempDir()
	f, err := os.Create(filepath.Join(root, "release.tar.gz"))
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, name := range []string{"nn-agent_v0.1.0_linux_x86_64/nn-agent", "nn-agent_v0.1.0_linux_x86_64/nn-agent-serve.service", "nn-agent_v0.1.0_linux_x86_64/nn-agent.service"} {
		if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0755}); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []io.Closer{tw, gz, f} {
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
	}
	runPull(t, `. "$1"; cd "$ROOT"; work=.
check_archive_members release.tar.gz nn-agent_v0.1.0_linux_x86_64/nn-agent nn-agent_v0.1.0_linux_x86_64/nn-agent-serve.service
if check_archive_members release.tar.gz nn-agent_v0.1.0_linux_aarch64/nn-agent nn-agent_v0.1.0_linux_aarch64/nn-agent-serve.service; then exit 1; fi`, "ROOT="+filepath.ToSlash(root))
}

func TestPullPowerShellSyntax(t *testing.T) {
	path := ""
	for _, name := range []string{"pwsh", "powershell"} {
		if p, err := exec.LookPath(name); err == nil {
			path = p
			break
		}
	}
	if path == "" {
		t.Skip("PowerShell is not installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, path, "-NoProfile", "-NonInteractive", "-Command", "exit 0").CombinedOutput(); err != nil {
		t.Skipf("PowerShell cannot run: %v (%s)", err, out)
	}
	file, err := filepath.Abs("install-pull.ps1")
	if err != nil {
		t.Fatal(err)
	}
	command := fmt.Sprintf(`$tokens=$null; $errors=$null; [System.Management.Automation.Language.Parser]::ParseFile('%s',[ref]$tokens,[ref]$errors) | Out-Null; if ($errors.Count) { $errors | Out-String | Write-Output; exit 1 }`, strings.ReplaceAll(file, "'", "''"))
	if out, err := exec.Command(path, "-NoProfile", "-NonInteractive", "-Command", command).CombinedOutput(); err != nil {
		t.Fatalf("syntax: %v\n%s", err, out)
	}
}
