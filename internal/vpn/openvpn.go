package vpn

import (
    "fmt"
    "os"
    "os/exec"
    "path/filepath"
    "strings"

    "github.com/Hrabnaz33/FreedomVPN/internal/api"
)

type Running struct {
    openvpn *exec.Cmd
    lyre    *Lyrebird
}

func StartOpenVPN(ovpnPath, host string, port, socksPort, iat int, log func(string)) (*Running, error) {
    // socks5_auth (obfs4 cert + iat-mode) -> cert aus EIP laden
    client, err := api.NewRiseupClient()
    if err != nil { return nil, err }
    _, gws, err := client.EIPConfig()
    if err != nil { return nil, err }
    cert := lookupObfs4Cert(gws, host, port)
    if cert == "" { return nil, fmt.Errorf("obfs4 cert nicht gefunden für %s:%d", host, port) }

    work := filepath.Dir(ovpnPath)
    authFile := filepath.Join(work, "socks5_auth.txt")
    content := fmt.Sprintf("cert=%s; iat-mode=%d\n", cert, iat)
    if err := os.WriteFile(authFile, []byte(content), 0600); err != nil { return nil, err }

    // gepatchte OVPN (proto tcp, remote host port)
    patched := filepath.Join(work, "patched.ovpn")
    if err := patchOVPN(ovpnPath, patched, host, port); err != nil { return nil, err }

    args := []string{"--config", patched, "--socks-proxy", "127.0.0.1", fmt.Sprint(socksPort), authFile}
    log("OpenVPN args: " + strings.Join(args, " "))
    ovpn := exec.Command("openvpn.exe", args...)
    stdout, _ := ovpn.StdoutPipe()
    stderr, _ := ovpn.StderrPipe()
    if err := ovpn.Start(); err != nil { return nil, err }

    go pipeLines(stdout, log)
    go pipeLines(stderr, log)

    return &Running{openvpn: ovpn}, nil
}

func (r *Running) Close() error {
    if r.openvpn!=nil && r.openvpn.Process!=nil { _ = r.openvpn.Process.Kill() }
    if r.lyre!=nil { _ = r.lyre.Kill() }
    return nil
}

func patchOVPN(in, out, host string, port int) error {
    b, err := os.ReadFile(in); if err != nil { return err }
    lines := strings.Split(string(b), "\n")
    var outLines []string
    hasProto := false
    for _, ln := range lines {
        t := strings.TrimSpace(ln)
        if strings.HasPrefix(t, "proto ") {
            outLines = append(outLines, "proto tcp"); hasProto = true; continue
        }
        if strings.HasPrefix(t, "remote ") {
            outLines = append(outLines, fmt.Sprintf("remote %s %d", host, port)); continue
        }
        outLines = append(outLines, ln)
    }
    if !hasProto { outLines = append(outLines, "proto tcp") }
    return os.WriteFile(out, []byte(strings.Join(outLines, "\n")), 0600)
}

func lookupObfs4Cert(gws []api.Gateway, host string, port int) string {
    for _, g := range gws {
        if g.Host==host && g.Obfs4!=nil && g.Obfs4.Port==port { return g.Obfs4.Cert }
    }
    return ""
}

func pipeLines(r io.Reader, log func(string)) {
    buf := make([]byte, 4096)
    var line strings.Builder
    for {
        n, err := r.Read(buf)
        if n > 0 {
            for _, b := range buf[:n] {
                if b=='\n' || b=='\r' {
                    s := strings.TrimSpace(line.String())
                    if s != "" { log(s) }
                    line.Reset()
                } else { line.WriteByte(b) }
            }
        }
        if err != nil { break }
    }
}
