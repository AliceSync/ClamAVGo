package desktop

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/egoist/mygo/ui"

	"clamav-gui/internal/app"
)

func matchesText(query string, fields ...string) bool {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return true
	}
	for _, s := range fields {
		if strings.Contains(strings.ToLower(s), q) {
			return true
		}
	}
	return false
}

func sourceLabel(s *app.Source) string {
	if s == nil {
		return ""
	}
	var parts []string
	if s.Reporter != "" {
		parts = append(parts, s.Reporter)
	}
	if s.PID != "" {
		parts = append(parts, "PID "+s.PID)
	}
	if s.UID != "" {
		parts = append(parts, "UID "+s.UID)
	}
	return strings.Join(parts, "  ·  ")
}

func (d *desktop) searchBar(c *ui.Context, query *string, label string) {
	ui.Row(c).Gap(10).Children(func() {
		ui.TextInput(c, query).Label(label).Placeholder(label).Height(36).Grow(1).MinWidth(0).MaxLength(4096)
		if *query != "" && ui.Button(c, d.tr("清除搜索", "Clear search")).Clicked() {
			*query = ""
		}
	})
}

func (d *desktop) matchEvent(r app.Report) bool {
	if !protectionRecord(r) || d.onlyUnread && (!r.Reviewable() || r.Reviewed) || d.currentSession && (d.Daemon.Invocation == "" || d.Daemon.Invocation != r.Invocation) {
		return false
	}
	switch d.eventCategory {
	case 1:
		if r.Kind != app.Watch || r.Findings == 0 || !r.Reviewable() {
			return false
		}
	case 2:
		if r.Kind != app.ProtectionEvent || r.Event == app.QuarantineNotice {
			return false
		}
	case 3:
		if r.Event != app.QuarantineNotice && r.Disposition == "" && r.Kind != app.Isolate && r.Kind != app.Restore && r.Kind != app.Delete {
			return false
		}
	case 4:
		if r.Kind != app.Protect && r.Kind != app.Unprotect && r.Kind != app.RestartProtection && r.Kind != app.ServiceStart && r.Kind != app.ServiceStop && r.Kind != app.InstallGuard && r.Kind != app.RemoveGuard && !(r.Kind == app.Watch && !r.Privileged && r.EventID == "") {
			return false
		}
	}
	if matchesText(d.eventQuery, r.Target, d.reportName(r), sourceLabel(r.Source), r.Invocation, r.EventID, r.Disposition, r.Failure, r.Started.Local().Format("2006-01-02 15:04:05")) {
		return true
	}
	if r.Source != nil && matchesText(d.eventQuery, r.Source.VaultID, r.Source.Unit) {
		return true
	}
	for _, item := range r.Threats {
		if matchesText(d.eventQuery, item.Path, item.Signature) {
			return true
		}
	}
	return matchesText(d.eventQuery, r.Lines...)
}
func (d *desktop) protectionHistory(c *ui.Context) {
	if !d.Daemon.OnAccess || d.Daemon.Invocation == "" {
		d.currentSession = false
	}
	panel(c).Gap(12).Children(func() {
		d.searchBar(c, &d.eventQuery, d.tr("搜索路径、威胁名称、时间、报告进程或 ID", "Search path, signature, time, reporter or ID"))
		ui.RadioGroup(c, func() {
			for i, name := range []string{d.tr("全部", "All"), d.tr("告警", "Threats"), d.tr("提示", "Notices"), d.tr("隔离与还原", "Quarantine"), d.tr("服务与开关", "Controls")} {
				ui.Radio(c.Key(i), &d.eventCategory, i, name)
			}
		}).Row().Wrap().Gap(16)
		ui.Row(c).Wrap().Gap(12).Children(func() {
			ui.Checkbox(c, &d.onlyUnread, d.tr("仅未读", "Unread only"))
			if d.Daemon.OnAccess && d.Daemon.Invocation != "" {
				ui.Checkbox(c, &d.currentSession, d.tr("本次系统防护", "Current system session"))
			}
			ui.Spacer(c)
			if ui.Button(c, d.tr("重置筛选", "Reset filters")).Clicked() {
				d.eventQuery, d.eventCategory, d.onlyUnread, d.currentSession = "", 0, false, false
			}
			if ui.Button(c, d.tr("记录与提醒", "Activity & alerts")).Clicked() {
				d.openSettings(activitySettingsTab)
			}
		})
	})
	var rows []app.Report
	unread := 0
	for _, r := range d.history {
		if d.matchEvent(r) {
			rows = append(rows, r)
			if r.Reviewable() && !r.Reviewed {
				unread++
			}
		}
	}
	if len(rows) == 0 {
		empty(c, shield, d.tr("没有符合条件的防护记录", "No matching protection records"))
		return
	}
	hint(c, fmt.Sprintf(d.tr("匹配 %d 条  ·  %d 条未读  ·  标记已读不改变文件", "%d results  ·  %d unread  ·  Reading does not change files"), len(rows), unread))
	for i := range rows {
		d.recordRow(c, &rows[i])
	}
}

func (d *desktop) attribution(r app.Report) string {
	who := sourceLabel(r.Source)
	switch {
	case r.Source == nil:
		return d.tr("旧记录未保存来源", "Source unavailable in this record")
	case r.Source.Kind == "inotify" || r.Source.Kind == "monitor":
		return d.tr("普通用户监控", "Local monitor") + "  ·  " + who
	case r.Source.Kind == "request":
		return d.tr("桌面操作发起方", "Requested by") + "  ·  " + who
	case who != "":
		return d.tr("日志报告方", "Reported by") + "  ·  " + who
	default:
		return d.tr("系统日志未提供进程信息", "Journal did not supply a reporter")
	}
}
func (d *desktop) facts(r app.Report, private bool) []string {
	status, _ := d.outcome(r)
	mode := d.tr("普通模式", "Standard")
	if r.Privileged {
		mode = d.tr("管理员模式", "Administrator")
	}
	facts := []string{r.Started.Local().Format("2006-01-02 15:04:05.000000 -07:00") + "  ·  " + mode, d.reportName(r) + "  ·  " + status}
	if !private {
		facts = append(facts, d.attribution(r))
		if r.Target != "" {
			facts = append(facts, r.Target)
		}
	}
	if r.Kind == app.Watch && len(r.Threats) == 1 && (!private || !strings.ContainsAny(r.Threats[0].Signature, "/\\ \r\n\t")) {
		facts = append(facts, d.tr("引擎报告  ", "Signature  ")+r.Threats[0].Signature)
	}
	if r.Disposition != "" && !private {
		facts = append(facts, d.tr("处置结果  ", "Action  ")+r.Disposition)
	}
	if r.Source != nil {
		s := r.Source
		if !private && s.Unit != "" {
			facts = append(facts, d.tr("服务单元  ", "Unit  ")+s.Unit)
		}
		if !private && s.FileUID != "" {
			facts = append(facts, fmt.Sprintf(d.tr("检查时文件属主 UID %s  ·  %d 字节", "File owner at scan UID %s  ·  %d bytes"), s.FileUID, s.Size))
		}
		switch s.Trigger {
		case "write":
			facts = append(facts, d.tr("触发条件  ·  写入后关闭", "Trigger  ·  Closed after writing"))
		case "move":
			facts = append(facts, d.tr("触发条件  ·  文件移入", "Trigger  ·  File moved in"))
		case "new-tree":
			facts = append(facts, d.tr("触发条件  ·  新增或移入的目录", "Trigger  ·  Directory created or moved in"))
		}
		switch s.Policy {
		case "block-auto":
			facts = append(facts, d.tr("当时策略  ·  阻断访问并复扫隔离", "Policy  ·  Block and verify for quarantine"))
		case "auto":
			facts = append(facts, d.tr("当时策略  ·  复扫后隔离", "Policy  ·  Verify for quarantine"))
		case "block":
			facts = append(facts, d.tr("当时策略  ·  阻断访问", "Policy  ·  Block access"))
		case "notify":
			facts = append(facts, d.tr("当时策略  ·  仅通知", "Policy  ·  Notify only"))
		}
		if !private && s.VaultID != "" {
			facts = append(facts, d.tr("隔离记录 ID  ", "Quarantine ID  ")+s.VaultID)
		}
	}
	if !private {
		if r.Invocation != "" {
			facts = append(facts, d.tr("防护会话  ", "Session  ")+r.Invocation)
		}
		if r.EventID != "" {
			facts = append(facts, d.tr("事件 ID  ", "Event ID  ")+r.EventID)
		}
	}
	if !r.ReviewedAt.IsZero() {
		facts = append(facts, d.tr("标记已读  ", "Read at  ")+r.ReviewedAt.Local().Format("2006-01-02 15:04:05"))
	}
	return facts
}

func (d *desktop) evidenceView(c *ui.Context, r app.Report) {
	panel(c).Gap(10).Children(func() {
		ui.Row(c).Wrap().Gap(10).Children(func() {
			title(c, d.tr("事件来源与处置", "Source and response"))
			ui.Spacer(c)
			label := d.tr("详细信息", "More details")
			if d.expandSource {
				label = d.tr("收起详情", "Less detail")
			}
			if ui.Button(c, label).Clicked() {
				d.expandSource = !d.expandSource
			}
			if ui.Button(c, d.tr("复制摘要", "Copy summary")).Clicked() {
				c.WriteClipboard(strings.Join(d.facts(r, d.cfg.Activity.PrivateCopy), "\n"))
			}
		})
		ui.Text(c, d.attribution(r)).Bold().Selectable()
		if r.Reviewable() && r.Target != "" && r.Event != app.QuarantineNotice {
			note := d.tr("发起文件访问的程序未知。文件属主、日志进程均不能证明谁操作了文件。", "The accessing process is unknown. Neither the file owner nor the reporter identifies it.")
			if r.Kind == app.Watch && r.Privileged {
				note += d.tr(" 这条命中无法单独证明已阻断、删除或隔离。", " The detection alone cannot confirm a block, deletion or quarantine.")
			}
			hint(c, note)
		}
		if r.Event == app.QuarantineNotice {
			note := d.tr("系统隔离组件未能确认隔离，请检查详细原因。", "System quarantine could not be confirmed. Check the diagnostic.")
			if r.Disposition == "held" {
				note = d.tr("系统隔离组件报告已移入隔离区。", "The system component reported a successful capture.")
			}
			hint(c, note)
		}
		if d.expandSource {
			for i, fact := range d.facts(r, false) {
				if i == 2 || i == 3 && r.Target != "" {
					continue
				}
				hint(c, fact).Selectable()
			}
		}
		if r.Reviewable() && filepath.IsAbs(r.Target) && filepath.Clean(r.Target) == r.Target && !strings.ContainsAny(r.Target, "\r\n\x00") {
			d.pathActions(c, r.Target)
		}
	})
}

// Only inspect metadata at the user's request. A historical pathname can
// refer to an unrelated file now, so never infer a past disposition from it.
func (d *desktop) pathActions(c *ui.Context, path string) {
	select {
	case value := <-d.pathQuery:
		d.pathQuery = nil
		d.pathStatus = value
	default:
	}
	ui.Row(c).Gap(10).Wrap().Children(func() {
		if ui.Button(c, d.tr("查看同路径记录", "Activity for this path")).Clicked() {
			d.navigate(activityPage)
			d.activityTab = protectionActivity
			d.eventQuery, d.eventCategory, d.onlyUnread, d.currentSession = path, 0, false, false
		}
		if ui.Button(c, d.tr("核对原路径现状", "Check path now")).Disabled(d.pathQuery != nil).Clicked() {
			ch := make(chan string, 1)
			d.pathQuery, d.pathStatus = ch, ""
			check := d.tr("核对时间", "Checked")
			found := d.tr("当前有普通文件，大小 %d 字节。无法确定是原文件。", "A regular file of %d bytes exists. Its identity is unknown.")
			missing := d.tr("当前路径不存在，无法判断移走时间和操作方。", "Path missing. Time and actor are unknown.")
			changed := d.tr("当前对象为目录、符号链接或其他类型。", "Current object is a directory, link or other special file.")
			unknown := d.tr("普通账户无法确认当前状态。", "The current account could not verify the path.")
			go func() {
				st, e := os.Lstat(path)
				msg := unknown
				switch {
				case os.IsNotExist(e):
					msg = missing
				case e == nil && st.Mode().IsRegular():
					msg = fmt.Sprintf(found, st.Size())
				case e == nil:
					msg = changed
				}
				ch <- check + " " + time.Now().Format("15:04:05") + "  ·  " + msg
			}()
		}
		if d.pathQuery != nil {
			ui.Spinner(c)
			c.After(140 * time.Millisecond)
		}
	})
	if d.pathStatus != "" {
		hint(c, d.pathStatus).Selectable()
	}
}
