package main

import (
    "fmt"
    "os"
    "path/filepath"

    "fyne.io/fyne/v2"
    "fyne.io/fyne/v2/app"
    "fyne.io/fyne/v2/container"
    "fyne.io/fyne/v2/widget"

    "github.com/Hrabnaz33/FreedomVPN/internal/api"
    "github.com/Hrabnaz33/FreedomVPN/internal/deps"
    "github.com/Hrabnaz33/FreedomVPN/internal/logx"
    "github.com/Hrabnaz33/FreedomVPN/internal/vpn"
)

func main() {
    // Installer-Submodus: Dependencies laden/prüfen (OpenVPN MSI+TAP, lyrebird)
    if len(os.Args) > 1 && os.Args[1] == "--install-deps" {
        if err := deps.EnsureAll(os.Stdout); err != nil {
            fmt.Fprintln(os.Stderr, "error")
            fmt.Fprintln(os.Stderr, err)
            os.Exit(1)
        }
        fmt.Println("ok")
        return
    }

    a := app.New()
    w := a.NewWindow("FreedomVPN")
    w.Resize(fyne.NewSize(980, 640))

    logView := widget.NewMultiLineEntry()
    logView.SetPlaceHolder("Logs erscheinen hier …")
    fLog, logPath, _ := logx.OpenDaily()
    log := func(msg string) { logx.Append(logView, fLog, msg) }

    status := widget.NewLabel("Bereit.")
    iatPicker := widget.NewSelect([]string{"IAT 0 (Standard)", "IAT 1", "IAT 2"}, nil)
    iatPicker.SetSelectedIndex(0)

    btnDeps := widget.NewButton("Abhängigkeiten installieren", func() {
        status.SetText("Installiere OpenVPN/TAP & lyrebird …")
        if err := deps.EnsureAll(os.Stdout); err != nil {
            status.SetText("Fehler bei Abhängigkeiten")
            log(err.Error()); return
        }
        status.SetText("Abhängigkeiten OK")
    })

    gwSelect := widget.NewSelect([]string{}, nil)
    btnLoad := widget.NewButton("Gateways laden (API)", func() {
        status.SetText("Lade CA/EIP …")
        client, err := api.NewRiseupClient()
        if err != nil { log(err.Error()); status.SetText("API-Fehler"); return }
        cfg, gws, err := client.EIPConfig()
        if err != nil { log(err.Error()); status.SetText("EIP-Fehler"); return }

        filtered := api.FilterObfs4TCP(gws)        // nur obfs4 + tcp
        ordered := api.SortEUFirst(filtered)       // EU zuerst
        if len(ordered) == 0 {                     // Fallback: global
            log("Keine EU obfs4/TCP Gateways – globaler Fallback.")
            ordered = filtered
        }
        if len(ordered) == 0 { status.SetText("Keine Gateways"); return }

        opts := make([]string, 0, len(ordered))
        for _, g := range ordered { opts = append(opts, api.LabelGateway(g)) }
        gwSelect.Options = opts
        gwSelect.Refresh()
        status.SetText(fmt.Sprintf("%d Gateways geladen", len(opts)))
        _ = cfg
    })

    var ovpnPath string
    btnProfile := widget.NewButton("Profil erzeugen (LEAP)", func() {
        status.SetText("Erzeuge Client-Zertifikat & OVPN …")
        client, err := api.NewRiseupClient()
        if err != nil { log(err.Error()); status.SetText("LEAP: Fehler"); return }
        out, err := client.GenerateOVPN(log) // nativ: /3/cert + eip openvpn_configuration
        if err != nil { log(err.Error()); status.SetText("LEAP: Fehler"); return }
        ovpnPath = out
        status.SetText("Profil erzeugt: " + filepath.Base(out))
    })

    var run *vpn.Running
    btnConnect := widget.NewButton("Verbinden", func() {
        if gwSelect.Selected == "" { status.SetText("Bitte Gateway wählen"); return }
        if ovpnPath == "" { status.SetText("Bitte Profil erzeugen (LEAP)"); return }
        host, port, err := api.ParseHostPort(gwSelect.Selected)
        if err != nil { log(err.Error()); status.SetText("Gateway ungültig"); return }

        iat := iatPicker.SelectedIndex() // 0/1/2
        appDir := filepath.Dir(os.Args[0])

        // lyrebird starten + SOCKS-Port parsen
        status.SetText("Starte lyrebird …")
        lp, lyre, err := vpn.StartLyrebird(appDir, log)
        if err != nil { log(err.Error()); status.SetText("lyrebird: Fehler"); return }

        // OpenVPN über SOCKS + socks5_auth (cert / iat-mode)
        status.SetText("Starte OpenVPN …")
        run, err = vpn.StartOpenVPN(ovpnPath, host, port, lp, iat, log)
        if err != nil { log(err.Error()); _ = lyre.Kill(); status.SetText("OpenVPN: Fehler"); return }

        status.SetText("Verbunden (Aufbau läuft …)")
    })

    btnDisconnect := widget.NewButton("Trennen", func() {
        if run != nil { _ = run.Close() }
        status.SetText("Getrennt.")
    })

    top := container.NewGridWithColumns(4, btnDeps, btnLoad, btnProfile, iatPicker)
    mid := container.NewGridWithColumns(2, gwSelect, container.NewHBox(btnConnect, btnDisconnect))
    w.SetContent(container.NewBorder(container.NewVBox(top, mid), container.NewHBox(widget.NewLabel("Log-Datei: "+logPath), widget.NewLabel(" | "), status), nil, nil, logView))
    w.ShowAndRun()
}
