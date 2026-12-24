package masking

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

var (
	extraLabelPassportRE = regexp.MustCompile(`^` + extraPassportValue + `$`)
	extraLabelBirthdayRE = regexp.MustCompile(`^(?:` + extraBirthdayValue + `)$`)
	extraLabelUserRE     = regexp.MustCompile(`^` + extraLineUser + `$`)
	extraLabelHostRE     = regexp.MustCompile(`^` + extraHostName + `$`)
	extraLabelSerialRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{5,39}$`)
)

// extraLabelKind recognizes field names that can identify personal values
// without prose cues. It is intentionally limited to the six cue-based kinds.
func extraLabelKind(label string) string {
	var normalized strings.Builder
	normalized.Grow(len(label))
	for _, r := range label {
		if r == '_' || r == '-' || r == ' ' || r == '\t' || r == '.' {
			continue
		}
		_, _ = normalized.WriteRune(r)
	}
	switch strings.ToLower(normalized.String()) {
	case "passport", "passportno", "passportnumber", "passportnum", "reisepass", "reisepassnummer", "护照", "护照号", "护照号码", "護照", "護照號", "護照号码", "護照番号", "パスポート", "パスポート番号":
		return "passport"
	case "birthday", "birthdate", "dateofbirth", "dob", "出生", "出生于", "出生於", "出生日期", "出生年月日", "生日", "誕生日", "生年月日":
		return "birthday"
	case "uscc", "unifiedsocialcreditcode", "统一社会信用代码", "統一社會信用代碼":
		return "uscc"
	case "username", "user", "login", "loginname", "logname", "用户名", "用戶名", "ユーザー名":
		return "username"
	case "hostname", "computername", "machinename", "devicename", "主机名", "主機名", "計算機名", "コンピュータ名", "コンピューター名":
		return "hostname"
	case "serial", "serialno", "serialnumber", "serialnum", "sn", "s/n", "序列号", "序列號", "シリアル番号", "seriennummer":
		return "serial"
	default:
		return ""
	}
}

// extraScanLabelled validates one bounded field value at its original offsets.
func extraScanLabelled(kind, label, value string, year int, emit func(int, int) error) error {
	if kind == "" || kind != extraLabelKind(label) || len(value) > 512 || !utf8.ValidString(value) {
		return nil
	}
	trimmed := strings.TrimLeft(value, " \t\r\n")
	start := len(value) - len(trimmed)
	trimmed = strings.TrimRight(trimmed, " \t\r\n")
	if trimmed == "" {
		return nil
	}
	end := start + len(trimmed)
	valid := false
	switch kind {
	case "passport":
		valid = extraLabelPassportRE.MatchString(trimmed) && extraPassportOK(trimmed)
	case "birthday":
		valid = extraLabelBirthdayRE.MatchString(trimmed) && extraBirthdayOK(trimmed, year)
	case "uscc":
		valid = extraUSCCOK(trimmed)
	case "username":
		valid = extraLabelUserRE.MatchString(trimmed) && extraUserOK(trimmed) && !extraIdentityReference(value, start, end)
	case "hostname":
		valid = extraLabelHostRE.MatchString(trimmed) && extraHostOK(trimmed)
	case "serial":
		valid = extraLabelSerialRE.MatchString(trimmed) && extraSerialOK(trimmed)
	}
	if valid {
		return emit(start, end)
	}
	return nil
}
