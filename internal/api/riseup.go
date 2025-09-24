package api

import (
    "crypto/tls"
    "crypto/x509"
    "encoding/json"
    "errors"
    "fmt"
    "io"
    "net/http"
    "os"
    "path/filepath"
    "regexp"
    "strings"
    "time"
)

// OONI dokumentiert die Endpunkte (CA, eip-service.json).  
const (
    caURL        = "https://black.riseup.net/ca.crt"
    eipConfigURL = "https://api.black.riseup.net:443/3/config/eip-service.json"
    // Client-Zertifikat+Key als kombiniertes PEM (per CA validiert), vgl. How-to.  [1](https://gist.github.com/crass/7952d79b596a89e067292ea68e3f0754)
    certIssueURL = "https://api.black.riseup.net/3/cert"
)

type RiseupClient struct {
    http  *http.Client
    caPEM []byte
}

type EIPConfig struct {
    Gateways []Gateway `json:"gateways"`
    OVPNConf string    `json:"openvpn_configuration"` // manche Provider legen OVPN Settings hier ab (Textblock)
}

type Gateway struct {
    Host       string    `json:"ip_address"`
    Location   string    `json:"location"`
    Country    string    `json:"country_code"`
    Transports []string  `json:"transports"`
    Obfs4      *Obfs4    `json:"obfs4,omitempty"`
    OpenVPN    *OVPNMeta `json:"openvpn,omitempty"`
}

type OVPNMeta struct {
    Ports []int  `json:"ports"`
    Proto string `json:"proto"`
}

type Obfs4 struct {
    Port int    `json:"port"`
    Cert string `json:"cert"`
}

func NewRiseupClient() (*RiseupClient, error) {
    ca, err := httpGet(nil, caURL) // ungepinnt für CA
    if err != nil { return nil, err }
    cp := x509.NewCertPool()
    if !cp.AppendCertsFromPEM(ca) { return nil, errors.New("Riseup CA ungültig") }
    tr := &http.Transport{ TLSClientConfig: &tls.Config{ RootCAs: cp } }
    return &RiseupClient{
        http:  &http.Client{ Timeout: 20 * time.Second, Transport: tr },
        caPEM: ca,
    }, nil
}

func (c *RiseupClient) EIPConfig() (*EIPConfig, []Gateway, error) {
    b, err := httpGet(c.http, eipConfigURL)
    if err != nil { return nil, nil, err }
    var cfg EIPConfig
    if err := json.Unmarshal(b, &cfg); err != nil { return nil, nil, err }
    return &cfg, cfg.Gateways, nil
}

// GenerateOVPN – RC2: nativ per LEAP‑Flow
// 1) /3/cert → PEM (enthält Zertifikat + Privatschlüssel)  [1](https://gist.github.com/crass/7952d79b596a89e067292ea68e3f0754)
// 2) eip-service.json → openvpn_configuration (Cipher/HMAC etc.)  [1](https://gist.github.com/crass/7952d79b596a89e067292ea68e3f0754)
func (c *RiseupClient) GenerateOVPN(log func(string)) (string, error) {
    // 1) Client-Zert/Key holen (PEM)
    log("Hole Client-Zertifikat (PEM) …")
    pem, err := httpGet(c.http, certIssueURL)
    if err != nil { return "", fmt.Errorf("cert fetch: %w", err) }
    // 2) EIP Config lesen (für OVPN-Konfigteil)
    cfg, _, err := c.EIPConfig()
    if err != nil { return "", err }

    // 3) Dateien schreiben (AppData)
    base := filepath.Join(os.Getenv("LOCALAPPDATA"), "FreedomVPN", "profile")
    if err := os.MkdirAll(base, 0700); err != nil { return "", err }
    pemPath := filepath.Join(base, "client.pem")
    if err := os.WriteFile(pemPath, pem, 0600); err != nil { return "", err }

    // 4) Minimale OVPN + openvpn_configuration block anhängen
    ovpn := strings.Builder{}
    ovpn.WriteString("client\n")
    ovpn.WriteString("dev tun\n")
    ovpn.WriteString("nobind\npersist-key\npersist-tun\nresolv-retry infinite\n")
    ovpn.WriteString("remote 127.0.0.1 443\n") // wird später gepatcht
    ovpn.WriteString("proto tcp\n")
    ovpn.WriteString("verb 3\n")
    ovpn.WriteString("auth-user-pass\n") // nicht genutzt, aber benign; wir authen per Zert
    // Zert/Key aus kombinierten PEM lesen (OpenVPN erlaubt inline):
    ovpn.WriteString("<cert>\n")
    ovpn.WriteString(extractPEM(pem, "CERTIFICATE"))
    ovpn.WriteString("</cert>\n<key>\n")
    ovpn.WriteString(extractPEM(pem, "PRIVATE KEY"))
    ovpn.WriteString("</key>\n")
    // Optionale Provider-Defaults aus eip-service.json (Cipher/HMAC etc.)
    if strings.TrimSpace(cfg.OVPNConf) != "" {
        ovpn.WriteString("\n# --- provider openvpn_configuration ---\n")
        ovpn.WriteString(cfg.OVPNConf)
        ovpn.WriteString("\n# --- end provider block ---\n")
    }

    out := filepath.Join(base, "freedomvpn.ovpn")
    if err := os.WriteFile(out, []byte(ovpn.String()), 0600); err != nil { return "", err }
    return out, nil
}

func extractPEM(pem []byte, typ string) string {
    re := regexp.MustCompile(fmt.Sprintf(`-----BEGIN %s-----[\s\S]+?-----END %s-----`, typ, typ))
    m := re.FindAll(pem, -1)
    if len(m) == 0 { return "" }
    var b strings.Builder
    for _, part := range m {
        b.Write(part); b.WriteByte('\n')
    }
    return b.String()
}

// ---------- Gateway-Helpers ----------

var EU = map[string]bool{
    "AT":true,"BE":true,"BG":true,"HR":true,"CY":true,"CZ":true,"DE":true,"DK":true,"EE":true,"ES":true,
    "FI":true,"FR":true,"GR":true,"HU":true,"IE":true,"IT":true,"LT":true,"LU":true,"LV":true,"MT":true,
    "NL":true,"PL":true,"PT":true,"RO":true,"SE":true,"SI":true,"SK":true,
}

func FilterObfs4TCP(gws []Gateway) []Gateway {
    out := make([]Gateway,0,len(gws))
    for _, g := range gws {
        if contains(g.Transports,"obfs4") && g.Obfs4!=nil && g.OpenVPN!=nil && strings.ToLower(g.OpenVPN.Proto)=="tcp" {
            out = append(out, g)
        }
    }
    return out
}

func SortEUFirst(gws []Gateway) []Gateway {
    eu, rest := make([]Gateway,0), make([]Gateway,0)
    for _, g := range gws {
        if EU[strings.ToUpper(g.Country)] { eu = append(eu,g) } else { rest = append(rest,g) }
    }
    return append(eu, rest...)
}

func LabelGateway(g Gateway) string {
    badge := ""
    if EU[strings.ToUpper(g.Country)] { badge = "  \u26ab EU" }
    return fmt.Sprintf("%s:%d  [%s/%s]%s", g.Host, g.Obfs4.Port, g.Country, g.Location, badge)
}

func ParseHostPort(label string) (string, int, error) {
    var host string; var port int
    _, err := fmt.Sscanf(strings.Fields(label)[0], "%[^:]:%d", &host, &port)
    return host, port, err
}

func contains(a []string, s string) bool {
    for _, x := range a { if strings.EqualFold(x,s) { return true } }
    return false
}

// ---------- HTTP helpers ----------

func httpGet(client *http.Client, url string) ([]byte, error) {
    c := client; if c==nil { c = &http.Client{Timeout: 20*time.Second} }
    resp, err := c.Get(url)
    if err != nil { return nil, err }
    defer resp.Body.Close()
    if resp.StatusCode/100 != 2 { return nil, fmt.Errorf("GET %s: %s", url, resp.Status) }
    return io.ReadAll(resp.Body)
}
