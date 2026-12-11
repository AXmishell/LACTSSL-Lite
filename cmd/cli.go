package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/mail"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/term"

	"lactssl/internal/api"
	"lactssl/internal/auth"
	"lactssl/internal/config"
	"lactssl/internal/db"
	"lactssl/internal/paneltls"
	"lactssl/internal/service"
	"lactssl/internal/store"
	"lactssl/internal/util"
)

const (
	// entrySettingKey 是门禁入口在 settings 表中的键名。
	entrySettingKey = "security.entry"
	// publicURLSettingKey 是对外访问地址在 settings 表中的键名。
	publicURLSettingKey = "security.public_url"
	// cliPIDFileName 记录由 CLI 启动的服务进程。
	cliPIDFileName = "lactssl.pid"
	// cliConsoleLog 保存 CLI 后台启动服务的标准输出与错误输出。
	cliConsoleLog = "lactssl-console.log"
)

// cliPID 是 data/lactssl.pid 的内容，用于 stop/restart 前确认进程归属。
type cliPID struct {
	PID       int       `json:"pid"`
	Exe       string    `json:"exe"`
	Config    string    `json:"config"`
	StartedAt time.Time `json:"started_at"`
}

// commandInvocation 识别顶层命令，支持 `lactssl -config 路径 <命令>`。
// 未识别到命令时返回 ok=false，交回正常服务启动流程。
func commandInvocation(args []string) (command string, rest []string, configPath string, ok bool) {
	configPath = config.DefaultPath
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-config" || arg == "--config":
			if i+1 >= len(args) {
				return "", nil, configPath, false
			}
			configPath = args[i+1]
			i++
		case strings.HasPrefix(arg, "-config="):
			configPath = strings.TrimPrefix(arg, "-config=")
		case strings.HasPrefix(arg, "--config="):
			configPath = strings.TrimPrefix(arg, "--config=")
		default:
			if isTopLevelCommand(arg) {
				rest := args[i+1:]
				if len(rest) == 0 {
					rest = nil
				}
				return arg, rest, configPath, true
			}
			return "", nil, configPath, false
		}
	}
	return "", nil, configPath, false
}

// isTopLevelCommand 判断参数是否是 CLI 顶层命令。
func isTopLevelCommand(arg string) bool {
	switch arg {
	case "cli", "start", "stop", "restart", "info", "vacuum", "help", "entry",
		"1", "2", "3", "4", "5", "6", "7", "8", "9", "10":
		return true
	}
	return false
}

// runCommand 分发顶层命令，返回进程退出码。
func runCommand(command string, args []string, configPath string) int {
	if command == "entry" {
		fmt.Fprintln(os.Stderr, cliText("cli.error.entry_removed"))
		return 2
	}
	if command == "cli" {
		return runCLI(args, configPath)
	}
	return runCLIOne(command, args, configPath, newCLIInput())
}

// runCLI 处理 `lactssl cli ...`；无子命令时进入交互菜单。
func runCLI(args []string, defaultConfigPath string) int {
	fs := flag.NewFlagSet("cli", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	configPath := fs.String("config", defaultConfigPath, "path to config.yaml")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), cliText("cli.cli_usage"))
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() == 0 {
		return runCLIInteractive(*configPath)
	}
	return runCLIOne(fs.Arg(0), fs.Args()[1:], *configPath, newCLIInput())
}

// runCLIInteractive 打印菜单并循环执行命令。
func runCLIInteractive(configPath string) int {
	fmt.Println(cliText("cli.menu"))
	input := newCLIInput()
	for {
		line, err := input.line(cliText("cli.prompt_command"))
		if err != nil && !errors.Is(err, io.EOF) {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 {
			if errors.Is(err, io.EOF) {
				fmt.Println(cliText("cli.goodbye"))
				return 0
			}
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "q", "quit", "exit":
			fmt.Println(cliText("cli.goodbye"))
			return 0
		}
		runCLIOne(fields[0], fields[1:], configPath, input)
		if errors.Is(err, io.EOF) {
			fmt.Println(cliText("cli.goodbye"))
			return 0
		}
		fmt.Println()
	}
}

// runCLIOne 执行单个 CLI 命令。
func runCLIOne(command string, args []string, configPath string, input *cliInput) int {
	switch command {
	case "start":
		if len(args) != 0 {
			return cliUsageError()
		}
		return cliStart(configPath)
	case "stop":
		if len(args) != 0 {
			return cliUsageError()
		}
		return cliStop()
	case "restart":
		if len(args) != 0 {
			return cliUsageError()
		}
		return cliRestart(configPath)
	case "1", "user", "username", "email":
		if len(args) > 1 {
			return cliUsageError()
		}
		return cliChangeUser(configPath, firstArg(args), input)
	case "2", "password":
		return cliChangePassword(configPath, args, input)
	case "3":
		if len(args) > 1 {
			return cliUsageError()
		}
		return cliChangeEntry(configPath, firstArg(args), input)
	case "4", "port":
		if len(args) > 1 {
			return cliUsageError()
		}
		return cliChangePort(configPath, firstArg(args), input)
	case "5", "scheduler-start", "scheduler_start":
		if len(args) != 0 {
			return cliUsageError()
		}
		return cliSetScheduler(configPath, "start")
	case "6", "scheduler-stop", "scheduler_stop":
		if len(args) != 0 {
			return cliUsageError()
		}
		return cliSetScheduler(configPath, "stop")
	case "7", "scheduler-restart", "scheduler_restart":
		if len(args) != 0 {
			return cliUsageError()
		}
		return cliSetScheduler(configPath, "restart")
	case "8", "https-off", "https_off":
		if len(args) != 0 {
			return cliUsageError()
		}
		return cliDisableHTTPS(configPath)
	case "9", "info":
		if len(args) != 0 {
			return cliUsageError()
		}
		return cliInfo(configPath)
	case "10", "vacuum":
		if len(args) != 0 {
			return cliUsageError()
		}
		return cliVacuum(configPath)
	case "help":
		fmt.Println(cliText("cli.menu"))
		fmt.Println(cliText("cli.cli_usage"))
		return 0
	default:
		fmt.Fprintln(os.Stderr, cliText("cli.error.unknown_command", "command", command))
		return cliUsageError()
	}
}

// cliUsageError 输出 CLI 用法并返回参数错误退出码。
func cliUsageError() int {
	fmt.Fprintln(os.Stderr, cliText("cli.cli_usage"))
	return 2
}

// firstArg 返回第一个参数，没有时返回空字符串。
func firstArg(args []string) string {
	if len(args) == 0 {
		return ""
	}
	return args[0]
}

// cliInput 统一处理交互菜单与命令提示。
type cliInput struct {
	reader *bufio.Reader
}

func newCLIInput() *cliInput {
	return &cliInput{reader: bufio.NewReader(os.Stdin)}
}

// line 读取一行输入并去除首尾空白。
func (in *cliInput) line(prompt string) (string, error) {
	if prompt != "" {
		fmt.Print(prompt)
	}
	line, err := in.reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// secret 在终端下隐藏输入；非终端环境回退为普通按行读取。
func (in *cliInput) secret(prompt string) (string, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Print(prompt)
		value, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(value)), nil
	}
	return in.line(prompt)
}

// ---------------------------- 服务进程管理 ----------------------------

// cliStart 后台启动 LACTSSL，并写入 PID 文件。
func cliStart(configPath string) int {
	cfg, err := config.LoadFrom(configPath)
	if err != nil {
		return entryFail(fmt.Errorf("%s: %w", cliText("cli.error.load_config"), err))
	}
	if pid, err := readCLIPID(); err == nil {
		if processAlive(pid.PID) && processMatches(pid.PID, pid.Exe) {
			fmt.Println(cliText("cli.start_running", "pid", pid.PID))
			return 1
		}
		removeCLIPID()
	}
	// 没有 PID 文件时，端口已占用通常说明服务由 systemd/Docker 或手动启动。
	if cfg.Addr != "" {
		if conn, dialErr := net.DialTimeout("tcp", displayAddr(cfg.Addr), 500*time.Millisecond); dialErr == nil {
			_ = conn.Close()
			fmt.Println(cliText("cli.start_port_busy", "addr", cfg.Addr))
			return 1
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return entryFail(err)
	}
	if err := os.MkdirAll(config.DataDir, 0o700); err != nil {
		return entryFail(err)
	}
	logPath := filepath.Join(config.DataDir, cliConsoleLog)
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return entryFail(err)
	}
	cmd := exec.Command(exe, "-config", configPath)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = detachSysProcAttr()
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return entryFail(fmt.Errorf("%s: %w", cliText("cli.start_failed", "log", logPath), err))
	}
	_ = logFile.Close()

	pid := &cliPID{
		PID:       cmd.Process.Pid,
		Exe:       exe,
		Config:    configPath,
		StartedAt: time.Now().UTC(),
	}
	if err := writeCLIPID(pid); err != nil {
		_ = cmd.Process.Kill()
		return entryFail(err)
	}
	// 快速失败（如配置错误、端口冲突）时给出明确提示，而不是只留下 PID 文件。
	time.Sleep(time.Second)
	if !processAlive(pid.PID) {
		removeCLIPID()
		fmt.Fprintln(os.Stderr, cliText("cli.start_failed", "log", logPath))
		return 1
	}
	fmt.Println(cliText("cli.start_ok", "pid", pid.PID, "log", logPath))
	return 0
}

// cliStop 停止由 CLI 启动的服务进程。
func cliStop() int {
	pid, err := readCLIPID()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Println(cliText("cli.stop_no_pid"))
			return 1
		}
		fmt.Fprintln(os.Stderr, cliText("cli.pid_invalid", "path", cliPIDPath()))
		return 1
	}
	if !processAlive(pid.PID) {
		removeCLIPID()
		fmt.Println(cliText("cli.stop_not_running"))
		return 1
	}
	if !processMatches(pid.PID, pid.Exe) {
		fmt.Fprintln(os.Stderr, cliText("cli.process_mismatch", "pid", pid.PID))
		return 1
	}
	if err := stopProcess(pid.PID); err != nil {
		fmt.Fprintln(os.Stderr, cliText("cli.stop_failed", "error", err))
		return 1
	}
	removeCLIPID()
	fmt.Println(cliText("cli.stop_ok", "pid", pid.PID))
	return 0
}

// cliRestart 重启由 CLI 管理的服务；未运行时直接启动。
func cliRestart(configPath string) int {
	if pid, err := readCLIPID(); err == nil && processAlive(pid.PID) && processMatches(pid.PID, pid.Exe) {
		if code := cliStop(); code != 0 {
			return code
		}
	} else {
		removeCLIPID()
	}
	return cliStart(configPath)
}

// cliPIDPath 返回 PID 文件路径。
func cliPIDPath() string {
	return filepath.Join(config.DataDir, cliPIDFileName)
}

// readCLIPID 读取 PID 文件；兼容仅写入整数的旧格式。
func readCLIPID() (*cliPID, error) {
	data, err := os.ReadFile(cliPIDPath())
	if err != nil {
		return nil, err
	}
	var pid cliPID
	if err := json.Unmarshal(data, &pid); err == nil && pid.PID > 0 {
		return &pid, nil
	}
	value, parseErr := strconv.Atoi(strings.TrimSpace(string(data)))
	if parseErr == nil && value > 0 {
		return &cliPID{PID: value}, nil
	}
	return nil, fmt.Errorf("invalid pid file")
}

// writeCLIPID 原子性较弱但足够本地使用：PID 文件只由 CLI 读写。
func writeCLIPID(pid *cliPID) error {
	data, err := json.Marshal(pid)
	if err != nil {
		return err
	}
	return os.WriteFile(cliPIDPath(), data, 0o600)
}

// removeCLIPID 删除 PID 文件，忽略不存在错误。
func removeCLIPID() {
	_ = os.Remove(cliPIDPath())
}

// waitProcessExit 轮询等待进程退出。
func waitProcessExit(pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if !processAlive(pid) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// processMatches 校验 PID 确实属于 PID 文件中记录的可执行文件，避免 PID 复用误杀。
func processMatches(pid int, exe string) bool {
	exe = strings.TrimSpace(exe)
	if exe == "" {
		return true
	}
	current := processExe(pid)
	if current == "" {
		return false
	}
	current = filepath.Clean(current)
	exe = filepath.Clean(exe)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(current, exe)
	}
	return current == exe
}

// ---------------------------- 账户管理 ----------------------------

// cliChangeUser 修改唯一管理员账户的邮箱（用户名）。
func cliChangeUser(configPath, value string, input *cliInput) int {
	conn, st, _, err := openCLIStore(configPath)
	if err != nil {
		return entryFail(err)
	}
	defer conn.Close()

	user, err := st.GetUser()
	if err != nil || user == nil {
		fmt.Fprintln(os.Stderr, cliText("cli.user_missing"))
		return 1
	}
	if value == "" {
		value, err = input.line(cliText("cli.prompt_email"))
		if err != nil && !errors.Is(err, io.EOF) {
			return entryFail(err)
		}
	}
	email := strings.ToLower(strings.TrimSpace(value))
	if !validCLIEmail(email) {
		fmt.Fprintln(os.Stderr, cliText("cli.email_invalid"))
		return 1
	}
	if err := st.UpdateEmail(user.ID, email); err != nil {
		return entryFail(err)
	}
	_ = st.DeleteUserSessions(user.ID)
	st.AddLogKey("auth", user.ID, "info", "log.auth.email_changed", map[string]any{"email": email})
	fmt.Println(cliText("cli.user_updated", "email", email))
	return 0
}

// cliChangePassword 修改管理员密码并吊销旧会话与通行密钥。
func cliChangePassword(configPath string, args []string, input *cliInput) int {
	var password string
	if len(args) > 0 {
		password = strings.Join(args, " ")
	} else {
		first, err := input.secret(cliText("cli.prompt_password"))
		if err != nil && !errors.Is(err, io.EOF) {
			return entryFail(err)
		}
		second, err := input.secret(cliText("cli.prompt_password_confirm"))
		if err != nil && !errors.Is(err, io.EOF) {
			return entryFail(err)
		}
		if first != second {
			fmt.Fprintln(os.Stderr, cliText("cli.password_mismatch"))
			return 1
		}
		password = first
	}
	if !validCLIPassword(password) {
		fmt.Fprintln(os.Stderr, cliText("cli.password_length"))
		return 1
	}

	conn, st, _, err := openCLIStore(configPath)
	if err != nil {
		return entryFail(err)
	}
	defer conn.Close()
	user, err := st.GetUser()
	if err != nil || user == nil {
		fmt.Fprintln(os.Stderr, cliText("cli.user_missing"))
		return 1
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return entryFail(err)
	}
	if err := st.UpdatePassword(user.ID, hash); err != nil {
		return entryFail(err)
	}
	_ = st.DeleteUserSessions(user.ID)
	st.AddLogKey("auth", user.ID, "info", "log.auth.password_changed", nil)
	fmt.Println(cliText("cli.password_updated"))
	return 0
}

// validCLIEmail 校验邮箱格式，和 Web API 的规则保持一致。
func validCLIEmail(email string) bool {
	addr, err := mail.ParseAddress(email)
	if err != nil {
		return false
	}
	return strings.EqualFold(addr.Address, email)
}

// validCLIPassword 校验密码长度：至少 8 个字符，且不超过 bcrypt 的 72 字节。
func validCLIPassword(password string) bool {
	return utf8.RuneCountInString(password) >= 8 && len(password) <= 72
}

// ---------------------------- 门禁入口 ----------------------------

// cliChangeEntry 通过 `cli 3` 修改门禁入口；留空时生成随机入口。
func cliChangeEntry(configPath, value string, input *cliInput) int {
	conn, st, cfg, err := openCLIStore(configPath)
	if err != nil {
		return entryFail(err)
	}
	defer conn.Close()

	current, _ := st.GetSetting(entrySettingKey)
	if current == "" {
		fmt.Println(cliText("cli.entry_missing"))
	} else {
		fmt.Println(cliText("cli.entry_current", "entry", current))
	}
	if value == "" {
		line, err := input.line(cliText("cli.prompt_entry"))
		if err != nil && !errors.Is(err, io.EOF) {
			return entryFail(err)
		}
		value = line
	}

	generated := strings.TrimSpace(value) == ""
	if generated {
		value, err = util.GenerateEntry()
		if err != nil {
			return entryFail(err)
		}
	}
	entry, err := util.ValidateEntry(value)
	if err != nil {
		return entryFail(err)
	}
	if err := saveEntry(st, entry); err != nil {
		return entryFail(err)
	}
	if generated {
		fmt.Println(cliText("cli.entry_generated", "entry", entry))
	} else {
		fmt.Println(cliText("cli.entry_updated", "entry", entry))
	}
	warnEntryConfigOverride(cfg, entry)
	return 0
}

// saveEntry 写入门禁入口并记录审计日志。入口明文不写日志。
func saveEntry(st *store.Store, entry string) error {
	previous, _ := st.GetSetting(entrySettingKey)
	if err := st.SetSetting(entrySettingKey, entry); err != nil {
		return fmt.Errorf("%s: %w", cliText("api.error.save_entry_failed"), err)
	}
	if previous != entry {
		st.AddLogKey("settings", 0, "warning", "log.settings.entry_changed", map[string]any{"entry": util.MaskSecret(entry)})
	}
	return nil
}

// warnEntryConfigOverride 提示 config.yaml 中的旧入口会在重启时覆盖数据库值。
func warnEntryConfigOverride(cfg *config.Config, entry string) {
	if strings.Trim(cfg.Entry, "/") == entry {
		return
	}
	if strings.TrimSpace(cfg.Entry) != "" {
		fmt.Fprintln(os.Stderr, cliText("cli.entry_config_override"))
	}
}

// ---------------------------- 端口与 HTTPS ----------------------------

// cliChangePort 修改 config.yaml 中的监听端口。
func cliChangePort(configPath, value string, input *cliInput) int {
	if value == "" {
		line, err := input.line(cliText("cli.prompt_port"))
		if err != nil && !errors.Is(err, io.EOF) {
			return entryFail(err)
		}
		value = line
	}
	port, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || port < 1 || port > 65535 {
		fmt.Fprintln(os.Stderr, cliText("cli.port_invalid"))
		return 1
	}
	if err := config.SetListenPort(configPath, port); err != nil {
		return entryFail(err)
	}
	fmt.Println(cliText("cli.port_updated", "port", port))
	return 0
}

// cliDisableHTTPS 关闭面板证书与 config.yaml 静态 TLS。
func cliDisableHTTPS(configPath string) int {
	conn, st, cfg, err := openCLIStore(configPath)
	if err != nil {
		return entryFail(err)
	}
	defer conn.Close()

	if err := paneltls.Disable(st, []byte(cfg.DatabaseCipherKey)); err != nil {
		return entryFail(err)
	}
	if err := config.ClearServerTLS(configPath); err != nil {
		return entryFail(err)
	}
	st.AddLogKey("settings", 0, "info", "log.settings.panel_tls_disabled_cli", nil)
	fmt.Println(cliText("cli.https_disabled"))
	return 0
}

// ---------------------------- 调度器 ----------------------------

// cliSetScheduler 通过数据库开关控制运行中的调度器。
func cliSetScheduler(configPath, mode string) int {
	conn, st, cfg, err := openCLIStore(configPath)
	if err != nil {
		return entryFail(err)
	}
	defer conn.Close()

	var (
		value   string
		logKey  string
		message string
	)
	switch mode {
	case "start":
		value, logKey, message = "true", "log.system.scheduler_enabled_cli", "cli.scheduler_started"
	case "stop":
		value, logKey, message = "false", "log.system.scheduler_disabled_cli", "cli.scheduler_stopped"
	case "restart":
		value, logKey, message = "true", "log.system.scheduler_restarted_cli", "cli.scheduler_restarted"
	default:
		return cliUsageError()
	}
	if err := st.SetSetting(service.SettingSchedulerEnabled, value); err != nil {
		return entryFail(err)
	}
	st.AddLogKey("system", 0, "info", logKey, nil)

	// 服务未运行时调度器 goroutine 不存在，只保存设置，提示下次启动后生效。
	serviceRunning := false
	if conn, dialErr := net.DialTimeout("tcp", displayAddr(cfg.Addr), 500*time.Millisecond); dialErr == nil {
		_ = conn.Close()
		serviceRunning = true
	}
	if !serviceRunning {
		switch mode {
		case "start", "restart":
			message = "cli.scheduler_started_offline"
		case "stop":
			message = "cli.scheduler_stopped_offline"
		}
	}
	fmt.Println(cliText(message))
	return 0
}

// ---------------------------- 面板信息与数据库维护 ----------------------------

// cliInfo 输出当前实例的关键配置与运行状态。
func cliInfo(configPath string) int {
	conn, st, cfg, err := openCLIStore(configPath)
	if err != nil {
		return entryFail(err)
	}
	defer conn.Close()

	entry, _ := st.GetSetting(entrySettingKey)
	if entry == "" {
		entry = cliText("cli.info_none")
	} else {
		entry = "/" + entry + "/"
	}
	publicURL, _ := st.GetSetting(publicURLSettingKey)
	if publicURL == "" {
		publicURL = cliText("cli.info_none")
	}
	https := cliText("cli.info_https_off")
	if cfg.ServerTLS.Cert != "" {
		https = cliText("cli.info_https_static")
	} else if status, inspectErr := paneltls.Inspect(st, []byte(cfg.DatabaseCipherKey)); inspectErr != nil {
		https = cliText("cli.info_https_invalid", "error", inspectErr)
	} else if status.Enabled {
		https = cliText("cli.info_https_panel")
	}
	serviceState := cliText("cli.info_service_off")
	serviceRunning := false
	if conn, dialErr := net.DialTimeout("tcp", displayAddr(cfg.Addr), 500*time.Millisecond); dialErr == nil {
		_ = conn.Close()
		serviceState = cliText("cli.info_service_on")
		serviceRunning = true
	}
	// 调度器 goroutine 只存在于服务进程内：服务未监听时不能显示“运行中”。
	scheduler := cliText("cli.info_scheduler_offline")
	if serviceRunning {
		if service.SchedulerEnabled(st) {
			scheduler = cliText("cli.info_scheduler_on")
		} else {
			scheduler = cliText("cli.info_scheduler_off")
		}
	}
	email := cliText("cli.info_none")
	if user, userErr := st.GetUser(); userErr == nil && user != nil {
		email = user.Email
	}
	process := cliText("cli.info_stopped")
	if pid, pidErr := readCLIPID(); pidErr == nil && processAlive(pid.PID) && processMatches(pid.PID, pid.Exe) {
		process = cliText("cli.info_running", "pid", pid.PID)
	}
	database := fmt.Sprintf("%s (%s)", cfg.DBPath, formatBytes(fileSize(cfg.DBPath)))
	fmt.Println(cliText("cli.info_block",
		"version", api.Version,
		"config", cfg.File,
		"database", database,
		"listen", cfg.Addr,
		"service", serviceState,
		"entry", entry,
		"public_url", publicURL,
		"https", https,
		"scheduler", scheduler,
		"user", email,
		"process", process,
	))
	return 0
}

// cliVacuum 执行数据库空间回收。
func cliVacuum(configPath string) int {
	conn, st, cfg, err := openCLIStore(configPath)
	if err != nil {
		return entryFail(err)
	}
	defer conn.Close()

	before := fileSize(cfg.DBPath)
	if err := st.Vacuum(); err != nil {
		return entryFail(err)
	}
	after := fileSize(cfg.DBPath)
	st.AddLogKey("settings", 0, "info", "log.settings.database_vacuum", nil)
	fmt.Println(cliText("cli.vacuum_done", "before", formatBytes(before), "after", formatBytes(after)))
	return 0
}

// ---------------------------- 通用辅助 ----------------------------

// openCLIStore 打开数据库并返回仅用于管理操作的 Store。
// 门禁入口与账户字段不需要解锁密钥环，因此这里不初始化 Vault。
func openCLIStore(configPath string) (*db.Handle, *store.Store, *config.Config, error) {
	cfg, err := config.LoadFrom(configPath)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%s: %w", cliText("cli.error.load_config"), err)
	}
	key, err := resolveDatabaseCipherKey(cfg)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("数据库加密密钥配置无效: %w", err)
	}
	cfg.DatabaseCipherKey = key
	conn, err := openConfiguredDB(cfg)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%s: %w", cliText("cli.error.init_db"), err)
	}
	return conn, store.New(conn, nil), cfg, nil
}

// fileSize 返回文件大小，读取失败时返回 0。
func fileSize(path string) int64 {
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return info.Size()
}

// formatBytes 把字节数格式化为便于阅读的单位。
func formatBytes(size int64) string {
	if size <= 0 {
		return "0 B"
	}
	const unit = 1024
	if size < unit {
		return fmt.Sprintf("%d B", size)
	}
	div, exp := int64(unit), 0
	for n := size / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(size)/float64(div), "KMGTPE"[exp])
}

// entryFail 输出错误并返回通用失败退出码。
func entryFail(err error) int {
	fmt.Fprintln(os.Stderr, err)
	return 1
}
