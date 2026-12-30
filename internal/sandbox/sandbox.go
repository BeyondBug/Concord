// Package sandbox runs one scanner in its own locked-down container: no
// network, a read-only root and source, no capabilities, and CPU, memory,
// process and time limits. The container runs as the worker's own user so it
// can read the checkout; run the worker as a non-root user.
package sandbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

var (
	// ErrTimeout means the scanner ran past its time limit and was killed.
	ErrTimeout = errors.New("scanner exceeded its time limit")
	// ErrOutOfMemory means the scanner ran past its memory limit and was killed.
	ErrOutOfMemory = errors.New("scanner exceeded its memory limit")
)

// maxOutput caps what is kept from a scanner's stdout.
const maxOutput = 64 << 20

// Spec describes one scanner run.
type Spec struct {
	Image string // pin by digest in production
	Args  []string
	// Source is mounted read-only at /src. Output, if set, is mounted writable
	// at /out. Rules, if set, is mounted read-only at /rules.
	Source, Output, Rules string
	Timeout               time.Duration
	CPUs                  float64 // 0 means 1
	MemoryMB              int     // 0 means 1024
}

// Result is a finished run. A non-zero ExitCode is not an error: several
// scanners exit 1 when they find something.
type Result struct {
	ExitCode int
	Stdout   []byte
	Stderr   string
}

// Run executes the scanner and always removes its container.
func Run(ctx context.Context, spec Spec) (Result, error) {
	if spec.Image == "" || spec.Source == "" || spec.Timeout <= 0 {
		return Result{}, errors.New("sandbox needs an image, a source directory and a timeout")
	}
	cpus, memory := spec.CPUs, spec.MemoryMB
	if cpus <= 0 {
		cpus = 1
	}
	if memory <= 0 {
		memory = 1024
	}
	name := "concord-scan-" + strings.ToLower(rand.Text())
	args := []string{"run", "--name", name, "--network", "none", "--read-only",
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
		"--pids-limit", "256", "--cpus", strconv.FormatFloat(cpus, 'f', -1, 64),
		"--memory", fmt.Sprintf("%dm", memory), "--memory-swap", fmt.Sprintf("%dm", memory),
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=256m", "--env", "HOME=/tmp",
		"--mount", "type=bind,source=" + spec.Source + ",target=/src,readonly"}
	if spec.Output != "" {
		args = append(args, "--mount", "type=bind,source="+spec.Output+",target=/out")
	}
	if spec.Rules != "" {
		args = append(args, "--mount", "type=bind,source="+spec.Rules+",target=/rules,readonly")
	}
	args = append(append(args, "--workdir", "/src", spec.Image), spec.Args...)
	defer remove(name)

	runCtx, cancel := context.WithTimeout(ctx, spec.Timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, "docker", args...)
	// Killing the docker client does not stop the container, so kill the container.
	cmd.Cancel = func() error { remove(name); return cmd.Process.Kill() }
	cmd.WaitDelay = 10 * time.Second
	var stdout limited
	var stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	result := Result{Stdout: stdout.Bytes(), Stderr: tail(stderr.String())}

	if errors.Is(runCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
		return result, ErrTimeout
	}
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	if stdout.overflow {
		return result, errors.New("scanner output exceeded 64 MiB")
	}
	if oomKilled(name) {
		return result, ErrOutOfMemory
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		result.ExitCode = exit.ExitCode()
		if result.ExitCode >= 125 && result.ExitCode <= 127 {
			// 125 to 127 come from docker itself: the container never ran its command.
			return result, fmt.Errorf("sandbox could not start the scanner: %s", result.Stderr)
		}
		return result, nil
	}
	return result, err
}

func oomKilled(name string) bool {
	out, err := exec.Command("docker", "inspect", "--format", "{{.State.OOMKilled}}", name).Output()
	return err == nil && strings.TrimSpace(string(out)) == "true"
}

func remove(name string) {
	_ = exec.Command("docker", "rm", "--force", name).Run()
}

func tail(text string) string {
	if len(text) > 2000 {
		return text[len(text)-2000:]
	}
	return text
}

type limited struct {
	bytes.Buffer
	overflow bool
}

func (l *limited) Write(p []byte) (int, error) {
	if l.Len()+len(p) > maxOutput {
		l.overflow = true
		return 0, io.ErrShortWrite
	}
	return l.Buffer.Write(p)
}
