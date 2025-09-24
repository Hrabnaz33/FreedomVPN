package logx

import (
    "os"
    "path/filepath"
    "time"

    "fyne.io/fyne/v2/widget"
)

func OpenDaily() (*os.File, string, error) {
    base := filepath.Join(os.Getenv("LOCALAPPDATA"), "FreedomVPN", "logs")
    if err := os.MkdirAll(base, 0755); err != nil { return nil, "", err }
    path := filepath.Join(base, "app-"+time.Now().Format("20060102")+".log")
    f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
    return f, path, err
}

func Append(view *widget.MultiLineEntry, file *os.File, msg string) {
    line := time.Now().Format("15:04:05 ") + msg + "\n"
    view.SetText(view.Text + line)
    if file != nil { _, _ = file.WriteString(line) }
}
