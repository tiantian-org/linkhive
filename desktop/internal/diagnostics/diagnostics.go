// Package diagnostics builds the redacted diagnostic bundle that the AI
// troubleshooting assistant consumes. It is a direct port of
// desktop/src/main/diagnostics.js.
package diagnostics

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/tiantian-org/linkhive/desktop/internal/desktoputil"
)

// Env describes the runtime environment shown in the bundle header.
type Env struct {
	HomeDir    string
	Platform   string
	Release    string
	Arch       string
	Shell      string
	IsPackaged bool
}

// BundleInput carries the inputs of a diagnostic bundle.
type BundleInput struct {
	State   map[string]any
	Logs    map[string]string
	Secrets []string
	Hint    string
	Env     Env
}

// Bundle is the generated troubleshooting package.
type Bundle struct {
	Prompt   string
	Markdown string
	FullText string
	Filename string
}

// statusText maps a runtime status onto its Chinese label.
var statusText = map[string]string{
	"stopped":  "未连接",
	"starting": "启动中",
	"auth":     "登录中",
	"running":  "已连接",
	"stopping": "停止中",
	"error":    "异常",
}

// RedactSensitive hides credentials with the "<已隐藏>" mask.
func RedactSensitive(text string, secrets []string, homeDir string) string {
	return desktoputil.RedactSensitive(text, desktoputil.RedactOptions{
		Secrets: secrets,
		HomeDir: homeDir,
		Mask:    "<已隐藏>",
	})
}

// BuildPrompt builds the Chinese prompt for the AI troubleshooting assistant.
func BuildPrompt(hint string) string {
	return BuildPromptFor(hint, "windows")
}

// BuildPromptFor builds the Chinese prompt tailored to the target OS.
func BuildPromptFor(hint string, platform string) string {
	issue := strings.TrimSpace(hint)
	if issue == "" {
		issue = "请根据诊断包判断是否有异常。"
	} else {
		issue = "我遇到的问题是：" + issue
	}
	osName := "Windows"
	if platform == "darwin" {
		osName = "macOS"
	}
	return strings.Join([]string{
		"你是 VPN Hub 的排障助手。VPN Hub 是一个基于 LinkHive 的桌面工具：每个 VPN 网关启动一个本地代理进程（只监听 127.0.0.1），登录后按网关返回的资源生成 PAC，自动接管 " + osName + " 系统代理；支持 EasyConnect / aTrust、密码 / 设备特征码（HID）/ TOTP 登录。",
		"",
		issue,
		"",
		"下面是一份脱敏诊断包。请按以下要求分析：",
		"1. 先用 2-4 句话总结当前状态（哪些实例在线/异常，系统代理是否接管）。",
		"2. 按可能性从高到低列出原因，并引用诊断包中的具体证据（状态、错误信息、日志关键字）。",
		"3. 给出逐步可执行的修复操作（优先在 VPN Hub 界面或 " + osName + " 设置中完成），每一步写明预期结果。",
		"4. 如果信息不足，只列出需要补充的一两项信息；不要索要密码、TWFID、设备特征码、短信/动态验证码等凭据。",
		"5. 不要建议关闭杀毒软件/防火墙、安装来源不明的软件，或违反单位网络管理规定的操作。",
		"6. 用中文回答，保持简洁。",
		"",
		"注意：诊断包中的密码、会话令牌、设备特征码已被隐藏；日志中的内网 IP 是排障所需，请勿在回答中扩散。",
	}, "\n")
}

// BuildBundle generates the diagnostic bundle.
func BuildBundle(input BundleInput) Bundle {
	redact := func(text string) string {
		return RedactSensitive(text, input.Secrets, input.Env.HomeDir)
	}
	now := time.Now()
	stamp := fmt.Sprintf("%04d%02d%02d-%02d%02d", now.Year(), int(now.Month()), now.Day(), now.Hour(), now.Minute())

	state := input.State
	runtime := asMap(state["runtime"])
	proxy := asMap(state["proxy"])
	pac := asMap(state["pac"])
	settings := asMap(state["settings"])
	device := asMap(state["deviceProfile"])

	lines := []string{}
	lines = append(lines, "# VPN Hub 诊断包")
	lines = append(lines, "")
	lines = append(lines, "- 生成时间："+now.Format(time.RFC3339))
	packaged := "（开发版）"
	if input.Env.IsPackaged {
		packaged = "（安装版）"
	}
	lines = append(lines, "- 应用版本："+dash(asString(state["appVersion"]))+packaged)
	lines = append(lines, "- 代理内核：linkhive "+dash(asString(state["binaryVersion"])))
	shell := input.Env.Shell
	if shell == "" {
		shell = "-"
	}
	platform := input.Env.Platform
	if platform == "" {
		platform = "windows"
	}
	if platform == "darwin" {
		platform = "macOS"
	}
	lines = append(lines, fmt.Sprintf("- 系统：%s %s %s · %s", platform, input.Env.Release, input.Env.Arch, shell))
	lines = append(lines, "- 数据目录："+redact(asString(state["dataDir"])))
	lines = append(lines, "")

	lines = append(lines, "## 实例状态")
	lines = append(lines, "")
	rows := [][]string{}
	for _, rawInst := range asSlice(state["instances"]) {
		inst := asMap(rawInst)
		rt := asMap(runtime[asString(inst["id"])])
		resources := "未同步"
		if res := asMap(rt["resources"]); res != nil {
			resources = fmt.Sprintf("%v 网段 / %v 域名", numericValue(res["ranges"]), numericValue(res["domains"]))
		}
		rows = append(rows, []string{
			dash(asString(inst["name"])),
			statusLabel(asString(rt["status"])),
			fmt.Sprintf("%v:%v", numericValue(inst["server"]), numericValue(inst["serverPort"])),
			dash(asString(rt["lastAuth"])),
			resources,
			fmt.Sprintf("%v/%v", numericValue(inst["socksPort"]), numericValue(inst["httpPort"])),
			numericValue(inst["priority"]),
			asString(rt["error"]),
		})
	}
	lines = append(lines, table([]string{"名称", "状态", "网关", "认证", "资源", "SOCKS/HTTP", "优先级", "错误"}, rows))
	lines = append(lines, "")

	lines = append(lines, "## 系统代理与 PAC")
	lines = append(lines, "")
	lines = append(lines, "- AutoConfigURL："+redact(orDash(asString(proxy["autoConfigUrl"]))))
	lines = append(lines, fmt.Sprintf("- 由 VPN Hub 接管：%s", yesNo(truthy(proxy["ours"]))))
	lines = append(lines, fmt.Sprintf("- 接管备份存在：%s", yesNo(truthy(proxy["backupExists"]))))
	lines = append(lines, "- 系统代理服务器："+redact(orDash(asString(proxy["proxyServer"]))))
	proxyEnable := "未知"
	if value, ok := proxy["proxyEnable"]; ok && value != nil {
		if fmt.Sprintf("%v", value) == "1" {
			proxyEnable = "开启"
		} else {
			proxyEnable = "关闭（此时 PAC 不生效）"
		}
	}
	lines = append(lines, "- 系统代理开关："+proxyEnable)
	upstream := asString(settings["upstreamProxy"])
	if upstream == "" {
		upstream = "(未设置，未命中流量直连)"
	}
	lines = append(lines, "- 上游代理："+redact(upstream))
	pacRules := asMap(pac["rules"])
	fallback := "DIRECT"
	if value := asString(pacRules["fallback"]); value != "" {
		fallback = value
	}
	lines = append(lines, "- PAC 兜底："+redact(fallback))
	lines = append(lines, fmt.Sprintf(
		"- PAC 服务：127.0.0.1:%s，%v 网段 / %v 域名 / %v 手动规则，%v 字节",
		dash(asString(pac["port"])),
		numericValue(pacRules["ranges"]),
		numericValue(pacRules["domains"]),
		intValue(pacRules["manualIp"])+intValue(pacRules["manualDomain"]),
		numericValue(pac["bytes"]),
	))
	if overlaps := asSlice(pac["overlaps"]); len(overlaps) > 0 {
		items := []string{}
		for i, raw := range overlaps {
			if i >= 6 {
				break
			}
			item := asMap(raw)
			items = append(items, fmt.Sprintf("%v → %v（%v）",
				asString(item["pair"]), asString(item["winner"]), asString(item["overlapText"])))
		}
		lines = append(lines, "- 网段冲突："+strings.Join(items, "；"))
	}
	lines = append(lines, "")

	lines = append(lines, "## 设置（脱敏）")
	lines = append(lines, "")
	deviceProfile := "未配置"
	if truthy(device["present"]) {
		deviceProfile = fmt.Sprintf("已配置（%s，%s）", orDash(asString(device["source"])), asString(device["updatedAt"]))
	}
	settingsView := map[string]any{
		"autoSystemProxy": settings["autoSystemProxy"],
		"protectProxy":    settings["protectProxy"],
		"restoreOnExit":   settings["restoreOnExit"],
		"launchAtLogin":   settings["launchAtLogin"],
		"autoConnect":     settings["autoConnect"],
		"closeToTray":     settings["closeToTray"],
		"debugLogs":       settings["debugLogs"],
		"bindInterface":   orDash(asString(settings["bindInterface"])),
		"extraDirect":     nonNil(settings["extraDirect"]),
		"pacPort":         settings["pacPort"],
		"deviceProfile":   deviceProfile,
		"mcpEnabled":      settings["mcpEnabled"],
	}
	encoded, _ := json.MarshalIndent(settingsView, "", "  ")
	lines = append(lines, "```json")
	lines = append(lines, string(encoded))
	lines = append(lines, "```")
	lines = append(lines, "")

	if adapters := asSlice(state["adapters"]); len(adapters) > 0 {
		lines = append(lines, "## 环境网卡")
		lines = append(lines, "")
		for _, raw := range adapters {
			lines = append(lines, "- "+redact(asString(raw)))
		}
		lines = append(lines, "")
	}

	lines = append(lines, "## 实例详情与日志")
	for _, rawInst := range asSlice(state["instances"]) {
		inst := asMap(rawInst)
		id := asString(inst["id"])
		rt := asMap(runtime[id])
		lines = append(lines, "")
		lines = append(lines, "### "+orDash(asString(inst["name"])))
		lines = append(lines, "")
		lines = append(lines, fmt.Sprintf("- 网关：%v:%v（%v）",
			numericValue(inst["server"]), numericValue(inst["serverPort"]), asString(inst["protocol"])))
		lines = append(lines, "- 账号："+dash(asString(inst["username"])))
		statusLine := statusLabel(asString(rt["status"]))
		if errorText := asString(rt["error"]); errorText != "" {
			statusLine += "，错误：" + errorText
		}
		lines = append(lines, "- 状态："+statusLine)
		lines = append(lines, fmt.Sprintf("- 认证方式：%s；会话：%s",
			dash(asString(rt["lastAuth"])), yesNo(truthy(rt["hasSession"]))))
		lines = append(lines, fmt.Sprintf("- 端口：SOCKS 127.0.0.1:%v / HTTP 127.0.0.1:%v",
			numericValue(inst["socksPort"]), numericValue(inst["httpPort"])))
		if routes := asSlice(inst["extraRoutes"]); len(routes) > 0 {
			parts := []string{}
			for _, route := range routes {
				parts = append(parts, fmt.Sprintf("%v", route))
			}
			lines = append(lines, "- 补充网段："+strings.Join(parts, "、"))
		}
		if forwards := asSlice(inst["forwards"]); len(forwards) > 0 {
			parts := []string{}
			for _, raw := range forwards {
				f := asMap(raw)
				parts = append(parts, fmt.Sprintf("%v %v→%v", asString(f["type"]), numericValue(f["localPort"]), asString(f["remote"])))
			}
			lines = append(lines, "- 端口转发："+strings.Join(parts, "；"))
		}
		logText := input.Logs[id]
		if logText == "" {
			logText = "（暂无日志）"
		}
		lines = append(lines, "")
		lines = append(lines, "最近日志：")
		lines = append(lines, "")
		lines = append(lines, "```text")
		lines = append(lines, redact(logText))
		lines = append(lines, "```")
	}

	markdown := redact(strings.Join(lines, "\n"))
	prompt := BuildPromptFor(input.Hint, input.Env.Platform)
	return Bundle{
		Prompt:   prompt,
		Markdown: markdown,
		FullText: prompt + "\n\n---\n\n" + markdown,
		Filename: "vpn-hub-diag-" + stamp + ".md",
	}
}

// table renders a Markdown table.
func table(headers []string, rows [][]string) string {
	lines := []string{
		"| " + strings.Join(headers, " | ") + " |",
		"| " + strings.Join(repeat("---", len(headers)), " | ") + " |",
	}
	for _, row := range rows {
		cells := make([]string, len(row))
		for index, cell := range row {
			cell = strings.ReplaceAll(cell, "|", "\\|")
			cell = strings.ReplaceAll(cell, "\r", " ")
			cell = strings.ReplaceAll(cell, "\n", " ")
			cells[index] = cell
		}
		lines = append(lines, "| "+strings.Join(cells, " | ")+" |")
	}
	return strings.Join(lines, "\n")
}

// repeat returns a slice containing value n times.
func repeat(value string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = value
	}
	return out
}

// statusLabel maps a status value to its Chinese label.
func statusLabel(status string) string {
	if label, ok := statusText[status]; ok {
		return label
	}
	return dash(status)
}

// dash returns "-" for empty text.
func dash(value string) string {
	if value == "" {
		return "-"
	}
	return value
}

// orDash returns "(空)" for empty text.
func orDash(value string) string {
	if value == "" {
		return "(空)"
	}
	return value
}

// yesNo renders a boolean as "是" or "否".
func yesNo(value bool) string {
	if value {
		return "是"
	}
	return "否"
}

// asMap safely converts a generic map.
func asMap(value any) map[string]any {
	if m, ok := value.(map[string]any); ok {
		return m
	}
	return map[string]any{}
}

// asSlice safely converts a generic slice.
func asSlice(value any) []any {
	if s, ok := value.([]any); ok {
		return s
	}
	return nil
}

// asString converts a generic value to a string.
func asString(value any) string {
	if value == nil {
		return ""
	}
	if text, ok := value.(string); ok {
		return text
	}
	return fmt.Sprintf("%v", value)
}

// numericValue returns the representation of a number or "-".
func numericValue(value any) string {
	if value == nil {
		return "-"
	}
	switch v := value.(type) {
	case float64:
		if v == float64(int64(v)) {
			return fmt.Sprintf("%d", int64(v))
		}
		return fmt.Sprintf("%v", v)
	case int, int32, int64, uint, uint32, uint64:
		return fmt.Sprintf("%v", v)
	case string:
		if v == "" {
			return "-"
		}
		return v
	default:
		return "-"
	}
}

// intValue returns the integer value of a number, or 0.
func intValue(value any) int {
	switch v := value.(type) {
	case float64:
		return int(v)
	case int:
		return v
	case int64:
		return int(v)
	}
	return 0
}

// truthy reports whether a generic value is truthy in the JavaScript sense.
func truthy(value any) bool {
	switch v := value.(type) {
	case nil:
		return false
	case bool:
		return v
	case string:
		return v != ""
	case float64:
		return v != 0
	case int:
		return v != 0
	case map[string]any, []any:
		return true
	default:
		return false
	}
}

// nonNil returns an empty array for nil values so JSON shows [] instead of null.
func nonNil(value any) any {
	if value == nil {
		return []any{}
	}
	return value
}
