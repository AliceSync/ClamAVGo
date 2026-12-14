package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"clamav-gui/internal/clamav"
	"clamav-gui/internal/installer"
	"clamav-gui/internal/integrity"
)

type RuntimeStatus struct {
	Database, SystemDB            string
	Daily, UserDaily, SystemDaily time.Time
	Daemon                        clamav.Daemon
}

type Status struct {
	Options, SystemOptions clamav.Capabilities `json:"-"`
	RuntimeStatus
	Scanner, Updater, Version, Manager, Verifier string
	Online, CanElevate                           bool
	Managers                                     []string
	SystemScanner, SystemUpdater, SystemVersion  string
	GuardInstalled, GuardBundled, GuardOutdated  bool
	HasDaemon, PortableInstalled                 bool
}

func (s *Service) Inspect() Status {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	e := s.engine()
	scanner, version := e.Find(ctx, "clamscan")
	updater, _ := e.Find(ctx, "freshclam")

	status := Status{GuardInstalled: clamav.GuardInstalled(), Scanner: scanner, Updater: updater, Version: version,
		CanElevate: s.systemDirs.Find("pkexec") != "", Online: s.systemDirs.Find("apt-get") != "" && s.systemDirs.Find("apt-cache") != "" && s.systemDirs.Find("dpkg-query") != "" && s.systemDirs.Find("dpkg-deb") != ""}
	_, bundleErr := embeddedDigest()
	status.GuardBundled = bundleErr == nil
	status.GuardOutdated = status.GuardInstalled && verifyGuard() != nil
	for _, m := range []string{"apt-get", "dnf", "dnf5"} {
		if s.systemDirs.Find(m) != "" {
			status.Managers = append(status.Managers, m)
			if status.Manager == "" {
				status.Manager = m
			}
		}
	}
	for _, m := range []string{"dpkg", "rpm"} {
		if s.systemDirs.Find(m) != "" {
			status.Verifier = m
			break
		}
	}
	status.Options = e.Options(ctx, scanner)
	status.SystemScanner = s.systemDirs.Find("clamscan")
	status.SystemUpdater = s.systemDirs.Find("freshclam")
	if status.SystemScanner == scanner {
		status.SystemOptions = status.Options
		status.SystemVersion = version
	} else if status.SystemScanner != "" {
		status.SystemOptions = e.Options(ctx, status.SystemScanner)
		status.SystemVersion, _ = e.Version(ctx, status.SystemScanner)
	}
	status.PortableInstalled = installer.ValidRuntime(installer.RuntimeDir(s.Dir))
	status.HasDaemon = s.systemDirs.Find("clamd") != ""
	status.RuntimeStatus = runtimeStatus(ctx, e)
	return status
}

type enginePreference struct{ UserOnly bool }

func (s *Service) engine() clamav.Engine {
	var pref enginePreference
	_ = readJSON(filepath.Join(s.Dir, "engine.json"), &pref, 1024)
	return clamav.Engine{Dir: s.Dir, DB: s.DB, Vault: s.Vault, Tools: s.systemDirs, DBDirs: s.dbDirs, UserOnly: pref.UserOnly}
}

func (r Request) scanOptions() clamav.ScanOptions {
	return clamav.ScanOptions{LargeFile: r.LargeFile, Privileged: r.Privileged, Daemon: r.Daemon, Target: r.Target, Database: r.Database, Recursive: r.Recursive, Scope: r.Scope, Policy: r.Policy}
}

func (s *Service) run(ctx context.Context, j *Job, r Request) error {
	if r.Privileged {
		switch r.Kind {
		case Processes, InstallGuard, RemoveGuard, Verify, Scan, ServiceStart, ServiceStop, Protect, Unprotect, Update, Install, Restore, Delete:
		default:
			return errors.New("该操作仅支持普通用户 / User operation only")
		}
	}
	if r.Kind == Unprotect {
		if !r.Privileged {
			return errors.New("该操作需要系统授权 / Authorization required")
		}
		return s.engine().StopOnAccess(ctx, j.Line)
	}
	proxy, err := ParseProxy(r.Proxy)
	if err != nil {
		return err
	}
	checker := integrity.Checker{Dir: s.Dir, Tools: s.systemDirs}
	switch r.Kind {
	case InstallGuard, RemoveGuard:
		if !r.Privileged {
			return errors.New("authorization required")
		}
		return s.changeGuard(ctx, j, r.Kind == InstallGuard)
	case Processes:
		return s.inspectProcesses(ctx, j, r)
	case Scan:
		opts := r.scanOptions()
		opts.Home = s.Home
		opts.Control = j.scan
		return s.engine().Scan(ctx, j, opts)
	case ServiceStart, ServiceStop, Protect:
		if !r.Privileged {
			return errors.New("该操作需要系统授权 / Authorization required")
		}
		e := s.engine()
		switch r.Kind {
		case Protect:
			p := r.Protection
			if p.MaxMiB == 0 {
				p = clamav.DefaultProtection(true)
				p.Include = []string{r.Target}
			}
			if p.Auto {
				if err := verifyGuard(); err != nil {
					return err
				}
			}
			if err := e.OnAccess(ctx, j.Line, p, r.Prevention); err != nil {
				return err
			}
			active := e.Services(ctx)
			j.mu.Lock()
			actor := *j.report.Source
			actor.Policy = protectionPolicy(r.Prevention, p.Auto)
			j.report.Source = &actor
			j.report.Invocation = active.Invocation
			j.mu.Unlock()
			return nil
		default:
			return e.Control(ctx, r.Kind == ServiceStart, j.Line)
		}
	case Update:
		if r.Privileged {
			return s.engine().UpdateSystem(ctx, j.Line, proxy, r.AllowPause)
		}
		return s.engine().Update(ctx, j.Line, proxy)
	case RemovePortable:
		s.monitorMu.Lock()
		defer s.monitorMu.Unlock()
		if s.monitor != nil {
			return errors.New("请先停止文件监控 / Stop watching first")
		}
		path := installer.RuntimeDir(s.Dir)
		if !installer.ValidRuntime(path) {
			return errors.New("用户版引擎校验失败，无法卸载 / Refusing to remove an unverified runtime")
		}
		if err := saveJSON(filepath.Join(s.Dir, "engine.json"), enginePreference{}); err != nil {
			return err
		}
		return os.RemoveAll(path)
	case Install, Portable:
		setup := installer.Installer{WithDaemon: r.WithDaemon, Dir: s.Dir, Tools: s.systemDirs, Version: s.engine().Version, Log: j.Line}
		if r.Kind == Portable {
			err = setup.Portable(ctx, proxy)
		} else {
			setup.Log = j.RepositoryLine
			err = setup.System(ctx, r.Target, proxy)
		}
		if err != nil {
			return err
		}
		return saveJSON(filepath.Join(s.Dir, "engine.json"), enginePreference{UserOnly: r.Kind == Portable})
	case Verify:
		return checker.Local(ctx, j, r.Target, r.Privileged)
	case Online:
		return checker.Online(ctx, j, r.Target, proxy)
	case Isolate:
		return s.isolate(ctx, j, r)
	case Restore, Delete:
		if r.Privileged || r.Automatic {
			return s.automaticAction(ctx, j, r)
		}
		return s.vaultAction(r)
	default:
		return errors.New("unknown action")
	}
}

// Refresh service state and signature timestamps without rehashing the engine.
func (s *Service) RuntimeStatus() RuntimeStatus {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	return runtimeStatus(ctx, s.engine())
}

func runtimeStatus(ctx context.Context, e clamav.Engine) RuntimeStatus {
	var r RuntimeStatus
	r.Database, r.Daily = e.Database()
	r.SystemDB, r.SystemDaily = e.SystemDatabase()
	if r.Database == e.DB {
		r.UserDaily = r.Daily
	}
	r.Daemon = e.Services(ctx)
	return r
}
