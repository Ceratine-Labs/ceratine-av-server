//go:build linux

package worker

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

func launcherEnv() []string {
	env := []string{"PATH=/usr/bin:/bin"}
	for _, key := range []string{"DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"} {
		if value := os.Getenv(key); value != "" {
			env = append(env, key+"="+value)
		}
	}
	return env
}

func sandbox(ctx context.Context, executable string) (*exec.Cmd, func(), error) {
	for _, path := range []string{"/usr/bin/systemd-run", "/usr/bin/systemctl", "/usr/bin/bwrap"} {
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
			return nil, nil, fmt.Errorf("%w: trusted sandbox utility missing", ErrUnavailable)
		}
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, nil, err
	}
	unit := fmt.Sprintf("ceratine-av-%x.scope", random)
	mode := "--user"
	if os.Geteuid() == 0 {
		mode = "--system"
	}
	args := []string{mode, "--scope", "--quiet", "--collect", "--unit=" + unit,
		"--property=MemoryMax=268435456", "--property=MemorySwapMax=0", "--property=TasksMax=64",
		"--property=RuntimeMaxSec=300", "--property=KillMode=control-group", executable, "_isolate"}
	cmd := exec.CommandContext(ctx, "/usr/bin/systemd-run", args...)
	cmd.Env = launcherEnv()
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			stopCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			stop := exec.CommandContext(stopCtx, "/usr/bin/systemctl", mode, "kill", "--kill-whom=all", "--signal=KILL", unit)
			stop.Env = cmd.Env
			_ = stop.Run()
		})
	}
	return cmd, cleanup, nil
}

// EnterSandbox runs before reading any rule/file bytes. It checks actual cgroup
// controller files, rather than trusting requested systemd properties, then
// replaces itself with bubblewrap. It is an internal executable entry point.
func EnterSandbox() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	const prSetNoNewPrivs = 38 // Linux prctl ABI, linux/prctl.h.
	membership, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return ErrUnavailable
	}
	var group string
	for _, line := range strings.Split(string(membership), "\n") {
		if strings.HasPrefix(line, "0::/") {
			group = strings.TrimPrefix(line, "0::")
			break
		}
	}
	if group == "" || strings.Contains(group, "..") || !strings.HasPrefix(filepath.Base(group), "ceratine-av-") || !strings.HasSuffix(group, ".scope") {
		return ErrUnavailable
	}
	for _, limit := range []struct {
		name    string
		maximum uint64
	}{{"memory.max", 256 << 20}, {"memory.swap.max", 0}, {"pids.max", 64}} {
		raw, err := os.ReadFile(filepath.Join("/sys/fs/cgroup", group, limit.name))
		if err != nil {
			return ErrUnavailable
		}
		value, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
		if err != nil || value > limit.maximum {
			return ErrUnavailable
		}
	}
	// Set no-new-privileges in the inherited execution context. A transient
	// scope preserves the host's namespace policy; a user service may run under
	// a different AppArmor profile. Neither path changes that host policy.
	if _, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); errno != 0 {
		return ErrUnavailable
	}
	status, err := os.ReadFile("/proc/thread-self/status")
	if err != nil || !strings.Contains(string(status), "NoNewPrivs:\t1\n") {
		return ErrUnavailable
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	args := []string{"/usr/bin/bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--clearenv",
		"--setenv", "CERATINE_ISOLATED_WORKER", "1", "--setenv", "GOMEMLIMIT", "201326592", "--setenv", "GOMAXPROCS", "1",
		"--ro-bind", executable, "/engine", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--chdir", "/", "--", "/engine", "_worker"}
	return syscall.Exec(args[0], args, []string{"PATH=/usr/bin:/bin"})
}
