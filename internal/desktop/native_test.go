package desktop

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/app"
)

// MyGo needs the process main thread. The Go test runner normally launches
// even non-parallel tests on worker goroutines.
var runNative = make(chan chan error)

func TestMain(m *testing.M) {
	if os.Getenv("CLAM_TEST_NATIVE") != "yes" {
		os.Exit(m.Run())
	}
	done := make(chan int)
	go func() { done <- m.Run() }()
	for {
		select {
		case code := <-done:
			os.Exit(code)
		case result := <-runNative:
			result <- mygo.App.Run()
		}
	}
}

// Opt-in because this creates actual windows in the active desktop session.
func TestNativeSettings(t *testing.T) {
	if os.Getenv("CLAM_TEST_NATIVE") != "yes" {
		t.Skip("needs a Linux desktop session")
	}
	d := testDesktop(t)
	cycles := 0
	mygo.App.WhenReady(func() {
		d.win = mygo.NewWindow(mygo.WindowOptions{Title: "ClamAV Desktop · test", Width: 1050, Height: 732, Content: ui.View(d.view)})
		d.startTray()
		var cycle func()
		cycle = func() {
			d.openSettings(cycles)
			time.AfterFunc(450*time.Millisecond, func() {
				d.win.Update(func() {
					if d.prefs == nil || d.prefs == d.win || !d.prefs.IsVisible() {
						t.Error("no visible settings window")
						mygo.App.Quit()
						return
					}
					if data, err := d.prefs.CapturePage(); err != nil || len(data) < 1000 {
						t.Error("settings not rendered", err)
					}
					d.closeSettings()
					time.AfterFunc(220*time.Millisecond, func() {
						d.win.Update(func() {
							if d.settingsOpen || d.prefs != nil || !d.win.IsVisible() {
								t.Error("settings not closed cleanly")
								mygo.App.Quit()
								return
							}
							cycles++
							if cycles < 3 {
								cycle()
							} else {
								checkTrayWindow(t, d)
							}
						})
					})
				})
			})
		}
		cycle()
	})
	result := make(chan error)
	runNative <- result
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if cycles != 3 {
		t.Fatalf("only %d settings windows", cycles)
	}
}

func checkTrayWindow(t *testing.T, d *desktop) {
	fallback := waylandWithoutPanel()
	if (d.tray == nil) != fallback {
		t.Error("unexpected tray availability")
		mygo.App.Quit()
		return
	}
	d.win.Close()
	// Exercise a real ClamAV match on harmless text with a private test
	// signature. Never write to or load the production signature directory.
	sample := []byte("ClamAV Desktop tray test only.\n")
	db := filepath.Join(d.svc.DB, "tray.hsb")
	file := filepath.Join(d.svc.Home, "example.txt")
	for path, data := range map[string][]byte{db: fmt.Appendf(nil, "%x:%d:Desktop.Tray.Test\n", sha256.Sum256(sample), len(sample)), file: sample} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Error(err)
			mygo.App.Quit()
			return
		}
	}
	// Do not display an actual desktop notification for the test signature.
	d.lastThreat = time.Now()
	d.start(app.Request{Kind: app.Scan, Database: db, Target: file})
	deadline := time.Now().Add(4 * time.Second)
	var check func()
	check = func() {
		if d.job != nil && time.Now().Before(deadline) {
			time.AfterFunc(200*time.Millisecond, func() { d.win.Update(check) })
			return
		}
		if !fallback && d.win.IsVisible() {
			t.Error("close did not hide main window")
		} else if fallback && !d.win.IsVisible() {
			t.Error("window hidden without a tray host")
		}
		if !fallback && (!d.actions.alert.IsVisible() || !d.actions.read.IsVisible() || d.actions.warning.IsVisible()) {
			t.Error("wrong tray alert actions")
		}
		if d.alert == nil || d.report.Findings != 1 || d.report.Failure != "" {
			t.Error("hidden-window alert missed", d.report)
		}
		time.AfterFunc(750*time.Millisecond, func() {
			d.win.Update(func() {
				d.showAlert()
				d.acknowledge()
				if d.alert != nil || d.detail != &d.report || !d.win.IsVisible() {
					t.Error("could not restore and open alert")
				}
				mygo.App.Quit()
			})
		})
	}
	time.AfterFunc(750*time.Millisecond, func() { d.win.Update(check) })
}
