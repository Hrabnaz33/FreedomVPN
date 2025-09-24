package vpn

import (
    "bufio"
    "fmt"
    "io"
    "os"
    "os/exec"
    "path/filepath"
    "regexp"
)

type Lyrebird struct{ cmd *exec.Cmd }

func StartLyrebird(appDir string, log func(string)) (int, *Lyrebird, error) {
    exe := filepath.Join(appDir, "lyrebird.exe")
    cmd := exec.Command(exe)
    // Managed Transport Env
    cmd.Env = append(os.Environ(),
        "TOR_PT_CLIENT_TRANSPORTS=obfs4",
        "TOR_PT_MANAGED_TRANSPORT_VER=1",
        "TOR_PT_STATE_LOCATION="+filepath.Join(appDir, "pt_state"),
    )
    stdout, _ := cmd.StdoutPipe()
    stderr, _ := cmd.StderrPipe()
    if err := cmd.Start(); err != nil { return 0, nil, err }

    r := io.MultiReader(stdout, stderr)
    sc := bufio.NewScanner(r)
    re := regexp.MustCompile(`CMETHOD\s+obfs4\s+socks5\s+127\.0\.0\.1:(\d+)`)
    for sc.Scan() {
        line := sc.Text()
        if line != "" { log("lyrebird: " + line) }
        if m := re.FindStringSubmatch(line); m != nil {
            var port int
            fmt.Sscanf(m[1], "%d", &port)
            return port, &Lyrebird{cmd: cmd}, nil
        }
    }
    return 0, nil, fmt.Errorf("lyrebird: kein SOCKS-Port gemeldet")
}

func (l *Lyrebird) Kill() error {
    if l!=nil && l.cmd!=nil && l.cmd.Process!=nil { return l.cmd.Process.Kill() }
    return nil
}
