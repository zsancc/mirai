//go:build windows

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf16"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	runRegistryPath   = `Software\Microsoft\Windows\CurrentVersion\Run`
	appRegistryName   = "Mirai"
	autoStartTaskName = "MiraiAutoStart"
)

func runHiddenSchtasks(args ...string) ([]byte, error) {
	cmd := exec.Command("schtasks", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
	}
	return cmd.CombinedOutput()
}

func isTaskAutoStartEnabled() bool {
	_, err := runHiddenSchtasks("/Query", "/TN", autoStartTaskName)
	return err == nil
}

func isRegistryAutoStartEnabled() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, runRegistryPath, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	val, _, err := k.GetStringValue(appRegistryName)
	return err == nil && strings.TrimSpace(val) != ""
}

func isLegacyRunAutoStartOnly() bool {
	return isRegistryAutoStartEnabled() && !isTaskAutoStartEnabled()
}

func isAutoStartEnabled() bool {
	return isTaskAutoStartEnabled() || isRegistryAutoStartEnabled()
}

func xmlEscapeString(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}

// buildAutoStartTaskXML 构造支持最高权限免 UAC 弹窗、兼容笔记本电池模式且无 72 小时强制终止限制的 Windows 任务计划 XML（UTF-16LE + BOM）。
func buildAutoStartTaskXML(exePath, principalSID, triggerUser string) []byte {
	cleanExe := filepath.Clean(exePath)
	workDir := filepath.Dir(cleanExe)

	var triggerUserTag string
	if strings.TrimSpace(triggerUser) != "" {
		triggerUserTag = fmt.Sprintf("\n      <UserId>%s</UserId>", xmlEscapeString(triggerUser))
	}
	var principalUserTag string
	if strings.TrimSpace(principalSID) != "" {
		principalUserTag = fmt.Sprintf("\n      <UserId>%s</UserId>", xmlEscapeString(principalSID))
	}

	doc := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Mirai Client Auto Start</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>%s
      <Delay>PT3S</Delay>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">%s
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>false</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>%s</Command>
      <Arguments>--minimized</Arguments>
      <WorkingDirectory>%s</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
`, triggerUserTag, principalUserTag, xmlEscapeString(cleanExe), xmlEscapeString(workDir))

	u16 := utf16.Encode([]rune(doc))
	out := make([]byte, 2+len(u16)*2)
	out[0] = 0xFF
	out[1] = 0xFE
	for i, code := range u16 {
		binary.LittleEndian.PutUint16(out[2+i*2:], code)
	}
	return out
}

func deleteRegistryAutoStart() error {
	k, err := registry.OpenKey(registry.CURRENT_USER, runRegistryPath, registry.SET_VALUE)
	if err != nil {
		if err == registry.ErrNotExist {
			return nil
		}
		return err
	}
	defer k.Close()
	err = k.DeleteValue(appRegistryName)
	if err == registry.ErrNotExist {
		return nil
	}
	return err
}

func setRegistryAutoStart(exePath string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runRegistryPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringValue(appRegistryName, `"`+filepath.Clean(exePath)+`" --minimized`)
}

func createScheduledAutoStart(exePath string) error {
	var principalSID, triggerUser string
	if u, err := user.Current(); err == nil && u != nil {
		principalSID = strings.TrimSpace(u.Uid)
		triggerUser = strings.TrimSpace(u.Username)
	}
	xmlBytes := buildAutoStartTaskXML(exePath, principalSID, triggerUser)
	tmpFile, err := os.CreateTemp("", "mirai-autostart-*.xml")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)
	if _, err := tmpFile.Write(xmlBytes); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	out, err := runHiddenSchtasks("/Create", "/TN", autoStartTaskName, "/XML", tmpPath, "/F")
	if err != nil {
		return fmt.Errorf("创建计划任务失败: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func setAutoStartForExecutable(enable bool, exePath string) error {
	if !enable {
		_, _ = runHiddenSchtasks("/Delete", "/TN", autoStartTaskName, "/F")
		return deleteRegistryAutoStart()
	}
	if strings.TrimSpace(exePath) == "" {
		var err error
		exePath, err = os.Executable()
		if err != nil {
			return err
		}
	}
	// 优先使用带 HighestAvailable 的登录计划任务，彻底消除每次开机弹 UAC 提权框的打扰，同时移除旧版 Run 注册表项防止重复启动
	if err := createScheduledAutoStart(exePath); err == nil {
		_ = deleteRegistryAutoStart()
		return nil
	}
	// 若当前非管理员或计划任务服务受限，则自动降级回 HKCU\Run 注册表方案
	return setRegistryAutoStart(exePath)
}

func setAutoStartEnabled(enable bool) error {
	return setAutoStartForExecutable(enable, "")
}

// updateAutoStartPathIfEnabled 当客户端因原目录只读或版本号变化而迁移路径后，若开机自启已启用则同步刷新其指向路径。
func updateAutoStartPathIfEnabled(newExePath string) {
	if strings.TrimSpace(newExePath) == "" || !isAutoStartEnabled() {
		return
	}
	_ = setAutoStartForExecutable(true, newExePath)
}

// refreshScheduledAutoStartIfStale 启动时检查已存在的 MiraiAutoStart 计划任务：
// 若任务位于同目录旧版可执行文件，或缺少 <Delay> 登录延迟，则静默刷新为当前可执行文件与最新模板，避免开机与 explorer.exe 抢跑。
func refreshScheduledAutoStartIfStale() {
	out, err := runHiddenSchtasks("/Query", "/TN", autoStartTaskName, "/XML")
	if err != nil || len(out) == 0 {
		return
	}
	curExe, err := os.Executable()
	if err != nil || strings.TrimSpace(curExe) == "" {
		return
	}
	curExe = filepath.Clean(curExe)
	xmlStr := decodeSchtasksXMLOutput(out)
	if !shouldRefreshAutoStartXML(xmlStr, curExe) {
		return
	}
	_ = createScheduledAutoStart(curExe)
}

func decodeSchtasksXMLOutput(raw []byte) string {
	if len(raw) >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
		u16 := make([]uint16, (len(raw)-2)/2)
		for i := range u16 {
			u16[i] = binary.LittleEndian.Uint16(raw[2+i*2:])
		}
		return string(utf16.Decode(u16))
	}
	return string(raw)
}

func shouldRefreshAutoStartXML(xmlText, curExe string) bool {
	idx := strings.Index(xmlText, "<Task")
	if idx < 0 {
		return false
	}
	var parsed struct {
		Triggers struct {
			LogonTrigger struct {
				Delay string `xml:"Delay"`
			} `xml:"LogonTrigger"`
		} `xml:"Triggers"`
		Actions struct {
			Exec struct {
				Command string `xml:"Command"`
			} `xml:"Exec"`
		} `xml:"Actions"`
	}
	if err := xml.Unmarshal([]byte(xmlText[idx:]), &parsed); err != nil {
		return false
	}
	taskExe := filepath.Clean(strings.Trim(strings.TrimSpace(parsed.Actions.Exec.Command), `"`))
	if taskExe == "" || taskExe == "." {
		return false
	}
	// 仅在计划任务指向同一安装目录时才静默刷新（避免在其他临时目录试跑开发包时意外篡改正式自启项）
	if !strings.EqualFold(filepath.Dir(taskExe), filepath.Dir(curExe)) {
		return false
	}
	if !strings.EqualFold(taskExe, curExe) {
		return true
	}
	return strings.TrimSpace(parsed.Triggers.LogonTrigger.Delay) == ""
}
