package prelogin

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Device holds a device fingerprint used for HID authentication.
type Device struct {
	HID         string `json:"hid"`
	MAC         string `json:"mac"`
	Host        string `json:"host"`
	DecodedHost string `json:"decodedHost"`
	Source      string `json:"source"`
	SourceFile  string `json:"sourceFile"`
}

// LoginOptions configures one EasyConnect login attempt.
type LoginOptions struct {
	Server         string
	Port           int
	Username       string
	Password       string
	TOTPSecret     string
	Device         *Device
	ManualTwfid    string
	Log            func(line string)
	RequestCode    func(challenge Challenge) (string, error)
	Timeout        time.Duration
	MaxOtpAttempts int
}

// LoginResult is the outcome of a successful login.
type LoginResult struct {
	Twfid string
	RCXML string
	Via   string
}

// RCList is the result of fetching a resource list.
type RCList struct {
	OK     bool
	Status int
	XML    string
	Length int
}

// httpResult mirrors the {status, body} result of curl.js request().
type httpResult struct {
	status int
	body   string
}

// newClient returns an HTTP client with a Chrome uTLS fingerprint.
func newClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Transport: NewTransport(timeout, ""),
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// request performs one HTTP request against the gateway.
func request(ctx context.Context, client *http.Client, opts requestOptions) (httpResult, error) {
	method := opts.method
	if method == "" {
		method = http.MethodGet
	}
	var body io.Reader
	if opts.body != "" {
		body = strings.NewReader(opts.body)
	}
	req, err := http.NewRequestWithContext(ctx, method, opts.url, body)
	if err != nil {
		return httpResult{}, err
	}
	req.Header.Set("User-Agent", "EasyConnect_windows")
	for key, value := range opts.headers {
		req.Header.Set(key, value)
	}
	if opts.body != "" && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := client.Do(req)
	if err != nil {
		return httpResult{}, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
	if err != nil {
		return httpResult{}, err
	}
	return httpResult{status: resp.StatusCode, body: string(raw)}, nil
}

type requestOptions struct {
	url     string
	method  string
	headers map[string]string
	body    string
}

// gatewayURL builds an HTTPS URL on the gateway.
func gatewayURL(server string, port int, path string) string {
	return fmt.Sprintf("https://%s:%d%s", server, port, path)
}

// form encodes a form body the way URLSearchParams does.
func form(values url.Values) string {
	return values.Encode()
}

// rsaEncrypt encrypts text with the gateway's RSA public key (PKCS#1 v1.5),
// returning lowercase hex to match Node's crypto.publicEncrypt().toString('hex').
func rsaEncrypt(modHex, expDec, text string) (string, error) {
	modulusBytes, err := hex.DecodeString(strings.TrimSpace(modHex))
	if err != nil || len(modulusBytes) == 0 {
		return "", fmt.Errorf("无效的 RSA 模数")
	}
	exp := 65537
	if expDec != "" {
		parsed, err := strconv.Atoi(strings.TrimSpace(expDec))
		if err != nil || parsed <= 0 {
			return "", fmt.Errorf("无效的 RSA 指数")
		}
		exp = parsed
	}
	pub := &rsa.PublicKey{
		N: new(big.Int).SetBytes(modulusBytes),
		E: exp,
	}
	encrypted, err := rsa.EncryptPKCS1v15(rand.Reader, pub, []byte(text))
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(encrypted), nil
}

// FetchRCList downloads the resource list of an established session.
func FetchRCList(ctx context.Context, server string, port int, twfid string, timeout time.Duration) (RCList, error) {
	if timeout <= 0 {
		timeout = 40 * time.Second
	}
	res, err := request(ctx, newClient(timeout), requestOptions{
		url:     gatewayURL(server, port, "/por/rclist.csp?apiversion=1"),
		headers: map[string]string{"Cookie": "TWFID=" + twfid},
	})
	if err != nil {
		return RCList{}, err
	}
	ok := res.status == 200 && strings.Contains(res.body, "<Resource")
	xml := ""
	if ok {
		xml = res.body
	}
	return RCList{OK: ok, Status: res.status, XML: xml, Length: len(res.body)}, nil
}

// Login executes the complete EasyConnect pre-login sequence.
func Login(ctx context.Context, opts LoginOptions) (*LoginResult, error) {
	if opts.Server == "" {
		return nil, errorf("CONFIG", "服务器地址为空")
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 40 * time.Second
	}
	if opts.MaxOtpAttempts <= 0 {
		opts.MaxOtpAttempts = 3
	}
	log := opts.Log
	if log == nil {
		log = func(string) {}
	}
	client := newClient(opts.Timeout)

	if opts.ManualTwfid != "" {
		log("尝试手动会话 TWFID")
		rc, err := FetchRCList(ctx, opts.Server, opts.Port, opts.ManualTwfid, opts.Timeout)
		if err != nil {
			return nil, err
		}
		if rc.OK {
			return &LoginResult{Twfid: opts.ManualTwfid, RCXML: rc.XML, Via: "manual-twfid"}, nil
		}
		log(fmt.Sprintf("手动 TWFID 无效（HTTP %d）", rc.Status))
		if opts.Password == "" {
			return nil, errorf("TWFID_INVALID", "手动会话 TWFID 已失效，请更新或清除后使用账号密码登录。")
		}
	}
	if opts.Password == "" {
		return nil, errorf("CONFIG", "密码为空")
	}

	log(fmt.Sprintf("连接网关 %s:%d", opts.Server, opts.Port))
	authRes, err := request(ctx, client, requestOptions{
		url: gatewayURL(opts.Server, opts.Port, "/por/login_auth.csp?apiversion=1"),
	})
	if err != nil {
		return nil, err
	}
	if authRes.status != 200 {
		return nil, &AuthError{
			Code:    "LOGIN_AUTH",
			Message: fmt.Sprintf("网关返回 HTTP %d，请检查地址、端口和网络。", authRes.status),
			Detail:  clip(authRes.body, 300),
		}
	}
	twfid := Tag(authRes.body, "TwfID")
	rsaKey := Tag(authRes.body, "RSA_ENCRYPT_KEY")
	rsaExp := Tag(authRes.body, "RSA_ENCRYPT_EXP")
	if rsaExp == "" {
		rsaExp = "65537"
	}
	csrf := Tag(authRes.body, "CSRF_RAND_CODE")
	captcha := Tag(authRes.body, "RndImg")
	handshake := "无会话"
	if twfid != "" {
		handshake = "已取得会话"
	}
	if captcha == "1" {
		handshake += "，需要图形验证码"
	}
	log(fmt.Sprintf("登录握手：HTTP 200，%s", handshake))
	if twfid == "" || rsaKey == "" {
		return nil, &AuthError{
			Code:    "LOGIN_AUTH",
			Message: "网关未返回预期的登录参数（可能不是 EasyConnect 网关）。",
			Detail:  clip(authRes.body, 300),
		}
	}
	if captcha == "1" {
		return nil, errorf("CAPTCHA_REQUIRED", "该网关要求图形验证码。请先用官方客户端登录，再在「高级」中粘贴会话 TWFID。")
	}

	plain := opts.Password
	if csrf != "" {
		plain += "_" + csrf
	}
	encrypted, err := rsaEncrypt(rsaKey, rsaExp, plain)
	if err != nil {
		return nil, errorf("PASSWORD_FAILED", "RSA 加密失败：%s", err.Error())
	}
	pswRes, err := request(ctx, client, requestOptions{
		url:    gatewayURL(opts.Server, opts.Port, "/por/login_psw.csp?anti_replay=1&encrypt=1"),
		method: http.MethodPost,
		headers: map[string]string{
			"Cookie":       "TWFID=" + twfid,
			"Content-Type": "application/x-www-form-urlencoded",
		},
		body: form(url.Values{
			"svpn_rand_code":    {""},
			"mitm":              {""},
			"svpn_req_randcode": {csrf},
			"svpn_name":         {opts.Username},
			"svpn_password":     {encrypted},
		}),
	})
	if err != nil {
		return nil, err
	}
	auth := ParseAuthResult(pswRes.body)
	info := auth.Info
	if auth.TwfID != "" {
		twfid = auth.TwfID
	}
	passwordLog := fmt.Sprintf("密码校验：HTTP %d", pswRes.status)
	if info.Message != "" {
		passwordLog += "，" + info.Message
	}
	if auth.NextService != "" {
		passwordLog += "，下一步 " + auth.NextService
	}
	if auth.ErrorCode != 0 {
		passwordLog += fmt.Sprintf("（code %d）", auth.ErrorCode)
	}
	log(passwordLog)
	if pswRes.status != 200 {
		return nil, &AuthError{
			Code:    "PASSWORD_FAILED",
			Message: fmt.Sprintf("密码登录请求失败（HTTP %d）。", pswRes.status),
			Detail:  info.Message,
		}
	}

	var hidDone, tokenDone, radiusDone, challengeSucceeded bool
	for round := 0; round < 6; round++ {
		challenge := ChallengeFromAuth(auth)
		if challenge == nil {
			break
		}
		switch challenge.Kind {
		case "sms":
			return nil, errorf("SMS_REQUIRED", "该网关要求短信验证码。请用官方客户端登录后，在「高级」中粘贴会话 TWFID（本工具不处理短信）。")
		case "cert":
			return nil, errorf("CERT_REQUIRED", "该网关要求证书登录，本工具暂不支持。")
		case "hid":
			if hidDone {
				return nil, &AuthError{Code: "HID_FAILED", Message: "设备特征码校验后仍需 HID 认证。", Detail: info.Message}
			}
			if opts.Device == nil || opts.Device.HID == "" {
				return nil, errorf("HID_REQUIRED", "该网关要求设备特征码（HID）。请先在「设置 → 设备特征码」中从本机官方客户端提取，或导入特征码文件。")
			}
			hid, err := submitHID(ctx, client, opts, twfid, log)
			if err != nil {
				return nil, err
			}
			twfid = hid.twfid
			hidDone = true
			challengeSucceeded = true
			auth = ParseAuthResult(hid.body)
			info = auth.Info
			continue
		case "token", "radius":
			done := tokenDone
			label := "动态口令"
			if challenge.Kind == "radius" {
				done = radiusDone
				label = "令牌"
			}
			if done {
				return nil, &AuthError{Code: "AUTH_FAILED", Message: label + "校验后仍需认证。", Detail: info.Message}
			}
			lastError := ""
			accepted := false
			offsets := []int64{0, -30000, 30000}
			for attempt := 1; attempt <= opts.MaxOtpAttempts; attempt++ {
				code := ""
				if challenge.Kind == "token" && opts.TOTPSecret != "" {
					offset := offsets[min(attempt-1, len(offsets)-1)]
					generated, err := TOTP(opts.TOTPSecret, time.Now().Add(time.Duration(offset)*time.Millisecond))
					if err != nil {
						log("已保存的 TOTP 密钥无效，改为手动输入：" + err.Error())
					} else {
						code = generated
					}
				}
				if code == "" {
					if opts.RequestCode == nil {
						return nil, errorf("TOTP_REQUIRED", "该网关要求动态口令，但当前环境无法弹出输入框。")
					}
					message := info.ChallengeMsg
					if message == "" {
						message = info.AuthInfo
					}
					if message == "" {
						if challenge.Kind == "token" {
							message = "请输入 OTP App 当前显示的动态口令。"
						} else {
							message = "请输入令牌或动态口令。"
						}
					}
					userCode, err := opts.RequestCode(Challenge{
						Kind:        challenge.Kind,
						Message:     message,
						Error:       lastError,
						Attempt:     attempt,
						MaxAttempts: opts.MaxOtpAttempts,
					})
					if err != nil {
						return nil, err
					}
					code = strings.TrimSpace(userCode)
					if code == "" {
						continue
					}
				}
				result, err := submitChallenge(ctx, client, opts.Server, opts.Port, twfid, challenge.Kind, code, opts.Timeout, log)
				if err != nil {
					var authErr *AuthError
					if !asAuthError(err, &authErr) || authErr.Code != "CODE_INVALID" {
						return nil, err
					}
					if authErr.Twfid != "" {
						twfid = authErr.Twfid
					}
					lastError = authErr.Message
					log(fmt.Sprintf("%s未通过（第 %d/%d 次）", label, attempt, opts.MaxOtpAttempts))
					continue
				}
				twfid = result.twfid
				auth = result.auth
				info = auth.Info
				accepted = true
				break
			}
			if !accepted {
				message := lastError
				if message == "" {
					message = "动态口令验证失败，请重新连接。"
				}
				return nil, errorf("TOTP_FAILED", "%s", message)
			}
			challengeSucceeded = true
			if challenge.Kind == "token" {
				tokenDone = true
			} else {
				radiusDone = true
			}
			continue
		default:
			return nil, errorf("AUTH_UNSUPPORTED", "不支持的认证方式：%s", challenge.Message)
		}
	}

	hasAuthMarkers := auth.HasErrorCode || info.Result != "" || info.NextAuth != "" || auth.NextService != "" || info.TwfID != ""
	if !challengeSucceeded && hasAuthMarkers {
		if auth.Code >= AuthRedirectStart && auth.Code < AuthRedirectEnd {
			return nil, &AuthError{Code: "AUTH_REDIRECT", Message: "网关要求网页跳转完成认证，当前客户端暂不支持。", Detail: info.Message}
		}
		if auth.Code == AuthNextAction && auth.NextService != "" {
			return nil, &AuthError{Code: "AUTH_UNSUPPORTED", Message: "不支持的下一步认证：" + auth.NextService, Detail: info.Message}
		}
		if auth.Code != AuthSuccess && auth.Code != AuthNextAction {
			message := info.Message
			if message == "" {
				message = fmt.Sprintf("code %d", auth.ErrorCode)
				if auth.ErrorCode == 0 {
					message = fmt.Sprintf("code %d", auth.Code)
				}
			}
			return nil, &AuthError{Code: "LOGIN_REJECTED", Message: "登录被拒绝：" + message, Detail: info.Message}
		}
	}

	rc, err := FetchRCList(ctx, opts.Server, opts.Port, twfid, opts.Timeout)
	if err != nil {
		return nil, err
	}
	if !rc.OK {
		return nil, &AuthError{
			Code:    "RC_LIST",
			Message: fmt.Sprintf("登录后获取资源列表失败（HTTP %d），会话可能未生效。", rc.Status),
			Detail:  info.Message,
		}
	}
	log(fmt.Sprintf("登录成功，资源列表 %d 字节", rc.Length))
	via := "password"
	switch {
	case tokenDone:
		via = "password+token"
	case radiusDone:
		via = "password+radius"
	case hidDone:
		via = "password+hid"
	}
	return &LoginResult{Twfid: twfid, RCXML: rc.XML, Via: via}, nil
}

type hidResult struct {
	twfid string
	body  string
}

// submitHID tries the device fingerprint against the gateway.
func submitHID(ctx context.Context, client *http.Client, opts LoginOptions, twfid string, log func(string)) (hidResult, error) {
	hosts := []string{}
	for _, value := range []string{opts.Device.Host, opts.Device.DecodedHost} {
		if value != "" && !containsString(hosts, value) {
			hosts = append(hosts, value)
		}
	}
	currentTwfid := twfid
	var lastInfo AuthInfo
	for _, host := range hosts {
		hidRes, err := request(ctx, client, requestOptions{
			url:    gatewayURL(opts.Server, opts.Port, "/por/login_hid.csp?manual_submit=1"),
			method: http.MethodPost,
			headers: map[string]string{
				"Cookie":       "TWFID=" + currentTwfid,
				"Content-Type": "application/x-www-form-urlencoded",
			},
			body: form(url.Values{
				"hid":        {opts.Device.HID},
				"hostname":   {host},
				"macaddress": {opts.Device.MAC},
				"ignore":     {"0"},
			}),
		})
		if err != nil {
			return hidResult{}, err
		}
		hidAuth := ParseAuthResult(hidRes.body)
		hidInfo := hidAuth.Info
		if hidAuth.TwfID != "" {
			currentTwfid = hidAuth.TwfID
		}
		line := fmt.Sprintf("HID 校验：HTTP %d", hidRes.status)
		if hidInfo.Message != "" {
			line += "，" + hidInfo.Message
		}
		log(line)
		lastInfo = hidInfo
		if isAuthSuccess(hidAuth) {
			return hidResult{twfid: currentTwfid, body: hidRes.body}, nil
		}

		subRes, err := request(ctx, client, requestOptions{
			url:    gatewayURL(opts.Server, opts.Port, "/por/submithid.csp"),
			method: http.MethodPost,
			headers: map[string]string{
				"Cookie":       "TWFID=" + currentTwfid,
				"Content-Type": "application/x-www-form-urlencoded",
			},
			body: form(url.Values{
				"hid":        {opts.Device.HID},
				"hostname":   {host},
				"macaddress": {opts.Device.MAC},
			}),
		})
		if err != nil {
			return hidResult{}, err
		}
		subAuth := ParseAuthResult(subRes.body)
		subInfo := subAuth.Info
		if subAuth.TwfID != "" {
			currentTwfid = subAuth.TwfID
		}
		line = fmt.Sprintf("HID 提交：HTTP %d", subRes.status)
		if subInfo.Message != "" {
			line += "，" + subInfo.Message
		}
		log(line)
		lastInfo = subInfo
		if isAuthSuccess(subAuth) {
			return hidResult{twfid: currentTwfid, body: subRes.body}, nil
		}
	}
	return hidResult{}, &AuthError{
		Code:    "HID_FAILED",
		Message: "设备特征码未被网关接受。请确认本机已在官方客户端成功登录过该网关，或联系管理员登记设备。",
		Detail:  lastInfo.Message,
	}
}

type challengeResult struct {
	twfid string
	auth  AuthResult
}

var challengeSpecs = map[string]struct {
	path  string
	field string
	label string
}{
	"token":  {path: "/por/login_token.csp", field: "svpn_inputtoken", label: "动态口令"},
	"radius": {path: "/por/login_radius.csp", field: "svpn_inputradius", label: "令牌"},
}

var invalidCodeAuth = map[int]bool{
	0:                     true,
	AuthChallengeFailed:   true,
	AuthTokenFailed:       true,
	AuthChallengeTimeout:  true,
	AuthSMSTimeout:        true,
	AuthWrongPhone:        true,
	AuthNotMatchPhone:     true,
	AuthVerifycodeTimeout: true,
}

// submitChallenge posts a dynamic password or token to the gateway.
func submitChallenge(ctx context.Context, client *http.Client, server string, port int, twfid, kind, code string, timeout time.Duration, log func(string)) (challengeResult, error) {
	if timeout <= 0 {
		timeout = 40 * time.Second
	}
	spec, ok := challengeSpecs[kind]
	if !ok {
		return challengeResult{}, errorf("AUTH_UNSUPPORTED", "不支持的认证挑战：%s", kind)
	}
	res, err := request(ctx, client, requestOptions{
		url:    gatewayURL(server, port, spec.path),
		method: http.MethodPost,
		headers: map[string]string{
			"Cookie":       "TWFID=" + twfid,
			"Content-Type": "application/x-www-form-urlencoded",
		},
		body: form(url.Values{spec.field: {code}}),
	})
	if err != nil {
		return challengeResult{}, err
	}
	auth := ParseAuthResult(res.body)
	line := fmt.Sprintf("%s校验：HTTP %d", spec.label, res.status)
	if auth.Info.Message != "" {
		line += "，" + auth.Info.Message
	}
	if auth.ErrorCode != 0 {
		line += fmt.Sprintf("（code %d）", auth.ErrorCode)
	}
	log(line)
	nextTwfid := auth.TwfID
	if nextTwfid == "" {
		nextTwfid = twfid
	}
	if isAuthSuccess(auth) {
		return challengeResult{twfid: nextTwfid, auth: auth}, nil
	}
	if auth.Code >= AuthRedirectStart && auth.Code < AuthRedirectEnd {
		return challengeResult{}, &AuthError{
			Code: "AUTH_REDIRECT", Message: "网关要求网页跳转完成认证，当前客户端暂不支持。", Detail: auth.Info.Message,
		}
	}
	if auth.HasErrorCode {
		if invalidCodeAuth[auth.ErrorCode] {
			return challengeResult{}, &AuthError{
				Code: "CODE_INVALID", Message: "动态口令不正确或已过期，请重新输入。", Detail: auth.Info.Message, Twfid: nextTwfid,
			}
		}
		message := auth.Info.Message
		if message == "" {
			message = fmt.Sprintf("网关拒绝认证（code %d）", auth.ErrorCode)
		}
		return challengeResult{}, errorf("AUTH_FAILED", "%s", message)
	}
	rc, err := FetchRCList(ctx, server, port, nextTwfid, timeout)
	if err != nil {
		return challengeResult{}, err
	}
	if rc.OK {
		return challengeResult{twfid: nextTwfid, auth: auth}, nil
	}
	return challengeResult{}, &AuthError{
		Code: "CODE_INVALID", Message: "动态口令不正确或已过期，请重新输入。", Detail: auth.Info.Message, Twfid: nextTwfid,
	}
}

// asAuthError unwraps an AuthError from err.
func asAuthError(err error, target **AuthError) bool {
	if err == nil {
		return false
	}
	if authErr, ok := err.(*AuthError); ok {
		*target = authErr
		return true
	}
	return false
}

// containsString reports whether the list contains the value.
func containsString(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

// clip truncates a string to at most n bytes.
func clip(value string, n int) string {
	if len(value) > n {
		return value[:n]
	}
	return value
}

// min returns the smaller of two integers.
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
