package deps

import (
    "archive/zip"
    "crypto/sha256"
    "encoding/hex"
    "fmt"
    "io"
    "net/http"
    "os"
    "os/exec"
    "path/filepath"
    "strings"
)

// TODO: Setze aktuelle URLs + SHA256 vor dem Build.


// OpenVPN Community (x64) – Download (Version bei Bedarf updaten)
const OpenVPNMSIURL    = "https://swupdate.openvpn.org/community/releases/OpenVPN-2.6.14-I004-amd64.msi" // [4](https://sizeof.cat/post/riseup-riseupvpn-to-openvpn/)
const OpenVPNSigURL    = "https://swupdate.openvpn.org/community/releases/OpenVPN-2.6.14-I004-amd64.msi.asc" // verlinkt als „GnuPG Signature“  [2](https://docs.fyne.io/api/v2.5/upgrading.html)

/*
OpenVPN Security Mailing List GPG Key (Fingerprint):
F554 A368 7412 CFFE BDEF E0A3 12F5 F7B4 2F2B 01E7
Quelle (offiziell): https://openvpn.net/community-docs/sig.html
*/
const OpenVPN_GPG_FPR  = "F554A3687412CFFEBDEFE0A312F5F7B42F2B01E7" // ohne Leerzeichen für Vergleiche  [1](https://openvpn.net/community-docs/sig.html)

// NEW: prüft, ob gpg.exe verfügbar ist
func findGPG() (string, error) {
    candidates := []string{"gpg.exe", `C:\Program Files (x86)\GnuPG\bin\gpg.exe`, `C:\Program Files\GnuPG\bin\gpg.exe`}
    for _, p := range candidates {
        if fi, err := os.Stat(p); err == nil && !fi.IsDir() { return p, nil }
        if full, err := exec.LookPath(p); err == nil { return full, nil }
    }
    return "", fmt.Errorf("gpg.exe nicht gefunden – bitte GnuPG installieren (winget install GnuPG.Gpg4win)")
}

// NEW: importiert den OpenVPN-Signing-Key (über keys.openpgp.org) und prüft Fingerprint
func importOpenVPNKey(gpg string) error {
    // Lade Key nach Fingerprint von keys.openpgp.org (OpenVPN-Doku nennt genau diesen Fingerprint)
    //  [1](https://openvpn.net/community-docs/sig.html)
    keyURL := "https://keys.openpgp.org/vks/v1/by-fingerprint/" + OpenVPN_GPG_FPR
    tmp := filepath.Join(os.TempDir(), "openvpn-security.asc")
    if err := download(keyURL, tmp); err != nil { return fmt.Errorf("Key-Download fehlgeschlagen: %w", err) }

    // gpg --import
    cmd := exec.Command(gpg, "--import", tmp)
    if out, err := cmd.CombinedOutput(); err != nil {
        return fmt.Errorf("gpg --import: %v (%s)", err, string(out))
    }

    // Fingerprint prüfen: gpg --with-colons --fingerprint <FPR>
    cmd = exec.Command(gpg, "--with-colons", "--fingerprint", OpenVPN_GPG_FPR)
    out, err := cmd.CombinedOutput()
    if err != nil { return fmt.Errorf("gpg fingerprint: %v (%s)", err, string(out)) }
    if !strings.Contains(strings.ReplaceAll(strings.ToUpper(string(out)), " ", ""), OpenVPN_GPG_FPR) {
        return fmt.Errorf("OpenVPN-GPG-Fingerprint stimmt nicht überein")
    }
    return nil
}

// NEW: prüft .msi gegen .asc (Good signature + richtiger Key)
func verifyOpenVPNSignature(msiPath, ascPath string) error {
    gpg, err := findGPG()
    if err != nil { return err }
    if err := importOpenVPNKey(gpg); err != nil { return err }

    // gpg --verify <sig> <msi>
    cmd := exec.Command(gpg, "--verify", ascPath, msiPath)
    out, err := cmd.CombinedOutput()
    text := string(out)

    if err != nil {
        return fmt.Errorf("gpg --verify fehlgeschlagen: %v\n%s", err, text)
    }
    // Muss „Good signature“ & den erwarteten Key anzeigen
    if !strings.Contains(text, "Good signature") || !strings.Contains(strings.ToLower(text), "security@openvpn.net") {
        return fmt.Errorf("Signatur ungültig oder nicht vom OpenVPN Security-Key:\n%s", text)
    }
    return nil
}

func ensureOpenVPNInstalled(out io.Writer) error {
    if hasOpenVPN() { return nil }

    // 1) MSI & .asc laden
    tmpMSI := filepath.Join(os.TempDir(), "openvpn.msi")
    tmpASC := tmpMSI + ".asc"

    fmt.Fprintln(out, "Lade OpenVPN MSI …")
    if err := download(OpenVPNMSIURL, tmpMSI); err != nil { return err }

    fmt.Fprintln(out, "Lade Signatur (.asc) …")
    if err := download(OpenVPNSigURL, tmpASC); err != nil { return err }

    // 2) PGP-Verifikation
    fmt.Fprintln(out, "Prüfe GPG-Signatur …")
    if err := verifyOpenVPNSignature(tmpMSI, tmpASC); err != nil {
        return fmt.Errorf("OpenVPN Signaturprüfung fehlgeschlagen: %w", err)
    }

    // 3) Silent-Install
    fmt.Fprintln(out, "Installiere OpenVPN (silent) …")
    cmd := exec.Command("msiexec.exe", "/i", tmpMSI, "/qn", "/norestart")
    if b, err := cmd.CombinedOutput(); err != nil {
        return fmt.Errorf("msiexec: %v (%s)", err, string(b))
    }
    if !hasOpenVPN() { return fmt.Errorf("OpenVPN nach Installation nicht gefunden") }
    return nil
}


// Tor Expert Bundle (Windows x86_64, 14.5.5) – offizieller SHA256 aus signierter Liste
const TorBundleURL    = "https://dist.torproject.org/torbrowser/14.5.5/tor-expert-bundle-windows-x86_64-14.5.5.tar.gz"
const TorBundleSHA256 = "6e8d997e7900467a2bd95debcc070339b260e1d9c061f5df6ba89c9347195d65" // sha256sums-signed-build.txt [5](https://dist.torproject.org/torbrowser/14.5.5/sha256sums-signed-build.txt)

const LyrebirdRelPath = "pluggable_transports/lyrebird.exe"

// Tor Pluggable Transports Bundle (lyrebird enthalten).  
const TorBundleURL   = "https://dist.torproject.org/torbrowser/14.0.5/tor-expert-bundle-windows-x86_64-14.0.5.zip"
const TorBundleSHA256= "<SET_ME>"
const LyrebirdRelPath= "pluggable_transports/lyrebird.exe"

func EnsureAll(out io.Writer) error {
    fmt.Fprintln(out, "Prüfe OpenVPN/TAP …")
    if err := ensureOpenVPNInstalled(out); err != nil { return err }
    fmt.Fprintln(out, "Prüfe lyrebird …")
    if err := ensureLyrebirdPresent(out); err != nil { return err }
    return nil
}

func ensureOpenVPNInstalled(out io.Writer) error {
    if hasOpenVPN() { return nil }
    tmp := filepath.Join(os.TempDir(), "openvpn.msi")
    fmt.Fprintln(out, "Lade OpenVPN MSI …")
    if err := download(OpenVPNMSIURL, tmp); err != nil { return err }
    if err := verifySHA256(tmp, OpenVPNSHA256); err != nil { return fmt.Errorf("OpenVPN MSI Hash falsch: %w", err) }
    fmt.Fprintln(out, "Installiere OpenVPN (silent) …")
    cmd := exec.Command("msiexec.exe", "/i", tmp, "/qn", "/norestart")
    if b, err := cmd.CombinedOutput(); err != nil {
        return fmt.Errorf("msiexec: %v (%s)", err, string(b))
    }
    if !hasOpenVPN() { return fmt.Errorf("OpenVPN nach Installation nicht gefunden") }
    return nil
}

func ensureLyrebirdPresent(out io.Writer) error {
    appDir := filepath.Dir(os.Args[0])
    target := filepath.Join(appDir, "lyrebird.exe")
    if fi, err := os.Stat(target); err==nil && !fi.IsDir() { return nil }

    tmp := filepath.Join(os.TempDir(), "tor-pt.zip")
    fmt.Fprintln(out, "Lade Tor PT-Bundle …")
    if err := download(TorBundleURL, tmp); err != nil { return err }
    if err := verifySHA256(tmp, TorBundleSHA256); err != nil { return fmt.Errorf("Tor-Bundle Hash falsch: %w", err) }

    r, err := zip.OpenReader(tmp); if err != nil { return err }
    defer r.Close()
    for _, f := range r.File {
        if strings.HasSuffix(strings.ReplaceAll(f.Name, "\\", "/"), LyrebirdRelPath) {
            if err := extractZipFile(f, target); err != nil { return err }
            break
        }
    }
    if _, err := os.Stat(target); err != nil { return fmt.Errorf("lyrebird.exe nicht gefunden") }
    return nil
}

func hasOpenVPN() bool {
    candidates := []string{
        filepath.Join(os.Getenv("ProgramFiles"), "OpenVPN", "bin", "openvpn.exe"),
        "openvpn.exe",
    }
    for _, p := range candidates {
        if fi, err := os.Stat(p); err==nil && !fi.IsDir() { return true }
    }
    return false
}

func extractZipFile(f *zip.File, dst string) error {
    rc, err := f.Open(); if err != nil { return err }
    defer rc.Close()
    if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil { return err }
    out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755); if err != nil { return err }
    defer out.Close()
    _, err = io.Copy(out, rc)
    return err
}

func download(url, dst string) error {
    resp, err := http.Get(url)
    if err != nil { return err }
    defer resp.Body.Close()
    if resp.StatusCode/100 != 2 { return fmt.Errorf("GET %s: %s", url, resp.Status) }
    f, err := os.Create(dst); if err != nil { return err }
    defer f.Close()
    _, err = io.Copy(f, resp.Body)
    return err
}

func verifySHA256(path, wantHex string) error {
    if wantHex == "<SET_ME>" || wantHex == "" { return fmt.Errorf("SHA256 nicht gesetzt") }
    f, err := os.Open(path); if err != nil { return err }
    defer f.Close()
    h := sha256.New()
    if _, err := io.Copy(h, f); err != nil { return err }
    got := strings.ToLower(hex.EncodeToString(h.Sum(nil)))
    if !strings.EqualFold(got, wantHex) {
        return fmt.Errorf("Mismatch: got=%s want=%s", got, wantHex)
    }
    return nil
}
