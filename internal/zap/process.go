package zap

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultMemoryMB is the Java heap limit. ZAP needs about 300 MB more
	// outside the heap.
	DefaultMemoryMB = 1024
	minMemoryMB     = 512
	maxMemoryMB     = 4096

	// ZAP is ready after about 6 seconds on a laptop.
	startTimeout = 3 * time.Minute
	stopGrace    = 10 * time.Second
)

// process is a running ZAP.
type process struct {
	api    *api
	home   string
	cancel context.CancelFunc
	exited chan struct{}
	output *tailBuffer
}

// properties is ZAP's start-up configuration. The upstream proxy is part of it,
// so ZAP has no moment without it. It is a file because command lines are
// visible to every user of the machine.
func properties(p *Proxy, apiKey, userAgent string) string {
	return strings.Join([]string{
		"api.disablekey=false",
		"api.key=" + apiKey,
		"start.checkForUpdates=false",
		"start.checkAddonUpdates=false",
		"start.installAddonUpdates=false",
		"network.connection.httpProxy.enabled=true",
		"network.connection.httpProxy.host=127.0.0.1",
		fmt.Sprintf("network.connection.httpProxy.port=%d", p.port()),
		"network.connection.httpProxy.authEnabled=true",
		"network.connection.httpProxy.realm=" + proxyRealm,
		"network.connection.httpProxy.username=" + proxyUser,
		"network.connection.httpProxy.password=" + p.password,
		"network.connection.httpProxy.storePass=true",
		"network.connection.defaultUserAgent=" + strings.NewReplacer("\\", "\\\\", "\r", "", "\n", "").Replace(userAgent),
		// The callback server for out-of-band checks starts even though no rule
		// that uses it is enabled; by default it listens on every interface.
		"oast.callback.localaddr=127.0.0.1",
		"oast.callback.remoteaddr=127.0.0.1",
	}, "\n") + "\n"
}

func javaArgs(install Install, home string, port, memoryMB, proxyPort int) []string {
	return []string{
		fmt.Sprintf("-Xmx%dm", memoryMB),
		"-XX:MaxMetaspaceSize=256m",
		"-XX:+UseSerialGC",
		"-XX:ActiveProcessorCount=2",
		"-XX:+ExitOnOutOfMemoryError",
		"-Djava.awt.headless=true",
		"-Duser.home=" + home,
		"-Djava.io.tmpdir=" + filepath.Join(home, "tmp"),
		// Code that opens a socket itself instead of using ZAP's HTTP client is
		// sent to the scan proxy, which does not speak SOCKS, and fails. Names
		// are not looked up at all: only the hosts file is read.
		"-DsocksProxyHost=127.0.0.1",
		fmt.Sprintf("-DsocksProxyPort=%d", proxyPort),
		"-Djdk.net.hosts.file=" + filepath.Join(home, "hosts"),
		"-jar", filepath.Join(install.Dir, jarName),
		"-daemon", "-silent", "-notel",
		"-dir", filepath.Join(home, "zap"),
		"-host", "127.0.0.1", "-port", fmt.Sprint(port),
		"-configfile", filepath.Join(home, "zap.properties"),
	}
}

// startProcess starts ZAP and waits until its API answers. ZAP is killed when
// ctx ends.
func startProcess(ctx context.Context, install Install, p *Proxy, memoryMB int, userAgent string) (*process, error) {
	home, err := os.MkdirTemp("", "vigil-zap-") // 0700
	if err != nil {
		return nil, err
	}
	z := &process{home: home, exited: make(chan struct{}), output: &tailBuffer{}}
	fail := func(err error) (*process, error) {
		_ = os.RemoveAll(home)
		return nil, err
	}
	for _, d := range []string{"tmp", "zap"} {
		if err := os.Mkdir(filepath.Join(home, d), 0o700); err != nil {
			return fail(err)
		}
	}
	key := randomHex()
	for name, content := range map[string]string{
		"zap.properties": properties(p, key, userAgent),
		"hosts":          "127.0.0.1 localhost\n",
	} {
		if err := os.WriteFile(filepath.Join(home, name), []byte(content), 0o600); err != nil {
			return fail(err)
		}
	}
	port, err := freePort()
	if err != nil {
		return fail(err)
	}
	z.api = newAPI(port, key)

	ctx, z.cancel = context.WithCancel(ctx)
	cmd := exec.CommandContext(ctx, install.Java, javaArgs(install, home, port, memoryMB, p.port())...)
	cmd.Dir = home
	// A bare environment: JAVA_TOOL_OPTIONS or a proxy variable could undo the above.
	cmd.Env = []string{"HOME=" + home, "TMPDIR=" + filepath.Join(home, "tmp"), "PATH=" + os.Getenv("PATH"), "LANG=C.UTF-8"}
	if root := os.Getenv("SystemRoot"); root != "" {
		cmd.Env = append(cmd.Env, "SystemRoot="+root, "TEMP="+filepath.Join(home, "tmp"))
	}
	cmd.Stdout, cmd.Stderr = z.output, z.output
	cmd.WaitDelay = 5 * time.Second
	prepare(cmd)
	started := make(chan error, 1)
	go runTied(cmd, started, z.exited)
	if err := <-started; err != nil {
		z.cancel()
		return fail(fmt.Errorf("start java: %w", err))
	}
	if err := z.waitReady(ctx); err != nil {
		z.stop()
		return nil, err
	}
	return z, nil
}

func (z *process) waitReady(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	for {
		var got struct{ Version string }
		if err := z.api.call(ctx, "core/view/version", nil, &got); err == nil {
			if got.Version != Version {
				return fmt.Errorf("ZAP reports version %q, want %s", got.Version, Version)
			}
			return nil
		}
		select {
		case <-z.exited:
			return fmt.Errorf("ZAP stopped while starting: %s", z.output)
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return fmt.Errorf("ZAP did not start in time: %w", ctx.Err())
			}
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// stop kills ZAP and deletes its files, which hold the traffic of the scan.
func (z *process) stop() {
	z.cancel()
	select {
	case <-z.exited:
	case <-time.After(stopGrace):
	}
	_ = os.RemoveAll(z.home)
}

func freePort() (int, error) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

// tailBuffer keeps the end of what is written to it.
type tailBuffer struct {
	mu  sync.Mutex
	buf []byte
}

var _ io.Writer = (*tailBuffer)(nil)

func (t *tailBuffer) Write(b []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, b...)
	if over := len(t.buf) - 2000; over > 0 {
		t.buf = append([]byte(nil), t.buf[over:]...)
	}
	return len(b), nil
}

func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.TrimSpace(string(t.buf))
}

func run(cmd *exec.Cmd, started chan<- error, exited chan<- struct{}) {
	defer close(exited)
	err := cmd.Start()
	started <- err
	if err == nil {
		_ = cmd.Wait()
	}
}
