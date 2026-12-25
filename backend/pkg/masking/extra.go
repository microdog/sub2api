package masking

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Selected patterns and validation rules adapted from Magpie's
// internal/redact/{more.go,uscc.go}. Copyright (c) 2026 yetone.
// See LICENSE.magpie for the MIT notice.
var extraScanners = map[string]ruleScanner{
	"passport":   extraPassport,
	"iban":       extraIBAN,
	"birthday":   extraBirthday,
	"uscc":       extraUSCC,
	"home_user":  extraHomeUser,
	"username":   extraUsername,
	"hostname":   extraHostname,
	"public_ip":  extraPublicIP,
	"private_ip": extraPrivateIP,
	"mac":        extraMAC,
	"serial":     extraSerial,
	"bucket":     extraBucket,
	"web_url":    extraWebURL,
}

const (
	extraSeparator = `["']?[ \t\x{3000}]*(?:[:#=：][ \t\x{3000}]*)?`
	extraMonths    = `(?i:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\.?`
)

// Candidate work is bounded, and crossing the shared match limit fails
// closed even when earlier candidates were rejected by a validator.
func extraWalk(text string, patterns []*regexp.Regexp, visit func([]int) error) error {
	remaining := maxMatches
	for _, re := range patterns {
		for offset := 0; offset < len(text); {
			loc := re.FindStringSubmatchIndex(text[offset:])
			if loc == nil {
				break
			}
			remaining--
			if remaining < 0 {
				return errBodyTooLarge
			}
			for i, pos := range loc {
				if pos >= 0 {
					loc[i] += offset
				}
			}
			offset = loc[1]
			if err := visit(loc); err != nil {
				return err
			}
		}
	}
	return nil
}

func extraCapture(loc []int) (int, int) {
	for i := 2; i+1 < len(loc); i += 2 {
		if loc[i] >= 0 {
			return loc[i], loc[i+1]
		}
	}
	return loc[0], loc[1]
}

func extraASCIIAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

func extraTokenBoundary(text string, a, b int, punctuation string) bool {
	return (a == 0 || !extraASCIIAlnum(text[a-1]) && !strings.ContainsRune(punctuation, rune(text[a-1]))) &&
		(b == len(text) || !extraASCIIAlnum(text[b]) && !strings.ContainsRune(punctuation, rune(text[b])))
}

var extraPassportRE = regexp.MustCompile(`(?i:\bpassport(?:[ \t_-]*(?:number|num|no\b\.?|#)|\b)|\breisepass(?:nummer)?\b|护照(?:号码|号)?|護照(?:號碼|号码|番号)?|パスポート(?:番号)?)` +
	extraSeparator + `(?:(?i:is|was)[ \t]+|是[ \t]*|は[ \t]*)?["']?(` + extraPassportValue + `)`)

const extraPassportValue = `(?i:[A-Z0-9]{6,9})`

func extraPassportOK(v string) bool {
	if strings.Trim(v, v[:1]) == "" || v == "123456789" || v == "987654321" {
		return false
	}
	digits := 0
	for i := range len(v) {
		if v[i] >= '0' && v[i] <= '9' {
			digits++
		}
	}
	return digits >= 5
}

func extraPassport(text string, _ int, emit func(int, int) error) error {
	return extraWalk(text, []*regexp.Regexp{extraPassportRE}, func(loc []int) error {
		a, b := extraCapture(loc)
		if !extraTokenBoundary(text, a, b, "_-") || !extraPassportOK(text[a:b]) {
			return nil
		}
		return emit(a, b)
	})
}

var extraIBANRE = regexp.MustCompile(`(?i:[A-Z]{2}[0-9]{2})`)

var extraIBANLengths = map[string]int{
	"AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22, "BH": 22, "BI": 27, "BR": 29, "BY": 28,
	"CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22, "DJ": 27, "DK": 18, "DO": 28, "EE": 20, "EG": 29, "ES": 24, "FI": 18,
	"FK": 18, "FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27, "GT": 28, "HN": 28, "HR": 21, "HU": 28,
	"IE": 22, "IL": 23, "IQ": 23, "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LC": 32, "LI": 21, "LT": 20,
	"LU": 20, "LV": 21, "LY": 25, "MC": 27, "MD": 24, "ME": 22, "MK": 19, "MN": 20, "MR": 27, "MT": 31, "MU": 30, "NI": 28,
	"NL": 18, "NO": 15, "OM": 23, "PK": 24, "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22, "RU": 33, "SA": 24,
	"SC": 31, "SD": 18, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "SO": 23, "ST": 25, "SV": 28, "TL": 23, "TN": 24, "TR": 26,
	"UA": 29, "VA": 22, "VG": 24, "XK": 20, "YE": 30,
}

func extraIBAN(text string, _ int, emit func(int, int) error) error {
	return extraWalk(text, []*regexp.Regexp{extraIBANRE}, func(loc []int) error {
		a, b := loc[0], loc[1]
		if a > 0 && (extraASCIIAlnum(text[a-1]) || text[a-1] == '_') {
			return nil
		}
		n := extraIBANLengths[strings.ToUpper(text[a:a+2])]
		check := int(text[a+2]-'0')*10 + int(text[a+3]-'0')
		if n == 0 || check < 2 || check > 98 {
			return nil
		}
		mod := 0
		for count := 4; count < n; count++ {
			if b < len(text) && (text[b] == ' ' || text[b] == '\t') && count%4 == 0 {
				b++
			}
			if b == len(text) || !extraASCIIAlnum(text[b]) {
				return nil
			}
			mod = extraIBANMod(mod, text[b])
			b++
		}
		if !extraTokenBoundary(text, a, b, "_-") {
			return nil
		}
		for i := a; i < a+4; i++ {
			mod = extraIBANMod(mod, text[i])
		}
		if mod != 1 {
			return nil
		}
		return emit(a, b)
	})
}

func extraIBANMod(mod int, c byte) int {
	if c >= '0' && c <= '9' {
		return (mod*10 + int(c-'0')) % 97
	}
	if c >= 'a' && c <= 'z' {
		c -= 'a' - 'A'
	}
	return (mod*100 + int(c-'A') + 10) % 97
}

const extraBirthdayValue = `[0-9]{4}[-/.][0-9]{1,2}[-/.][0-9]{1,2}|[0-9]{4}[ \t]*年[ \t]*[0-9]{1,2}[ \t]*月[ \t]*[0-9]{1,2}[ \t]*日?|[0-9]{1,2}[-/.][0-9]{1,2}[-/.][0-9]{4}|` +
	extraMonths + `[ \t]+[0-9]{1,2}(?i:st|nd|rd|th)?,?[ \t]+[0-9]{4}|[0-9]{1,2}(?i:st|nd|rd|th)?[ \t]+` + extraMonths + `,?[ \t]+[0-9]{4}`

var extraBirthdayRE = regexp.MustCompile(`(?:(?i:\bdate[ \t_-]*of[ \t_-]*birth\b|\bbirth[ \t_-]?date\b|\bbirthday\b|\bdob\b|\bd\.o\.b\.?|\bborn(?:[ \t]+on)?\b|\bgeburtsdatum\b|\bgeboren(?:[ \t]+am)?\b)|生日|出生日期|出生年月日|出生于|出生於|出生|誕生日|生年月日)` +
	extraSeparator + `(?:(?i:is|was)[ \t]+|是[ \t]*|为[ \t]*|為[ \t]*|は[ \t]*)?["']?(` + extraBirthdayValue + `)`)

var extraDateNumbersRE = regexp.MustCompile(`[0-9]+`)
var extraMonthNameRE = regexp.MustCompile(`[A-Za-z]+`)

func extraBirthday(text string, year int, emit func(int, int) error) error {
	return extraWalk(text, []*regexp.Regexp{extraBirthdayRE}, func(loc []int) error {
		a, b := extraCapture(loc)
		if !extraTokenBoundary(text, a, b, "_/-") || !extraBirthdayOK(text[a:b], year) {
			return nil
		}
		return emit(a, b)
	})
}

func extraBirthdayOK(v string, year int) bool {
	nums := extraDateNumbersRE.FindAllString(v, 4)
	valid := func(y, m, d int) bool {
		// Birthday validation intentionally uses year granularity. Dates later
		// within the current year remain valid birthday candidates.
		if y < 1900 || y > year || m < 1 || m > 12 || d < 1 || d > 31 {
			return false
		}
		date := time.Date(y, time.Month(m), d, 0, 0, 0, 0, time.UTC)
		return date.Year() == y && int(date.Month()) == m && date.Day() == d
	}
	if len(nums) == 3 {
		p, _ := strconv.Atoi(nums[0])
		q, _ := strconv.Atoi(nums[1])
		r, _ := strconv.Atoi(nums[2])
		// Numeric separators must agree. Chinese dates use their own units.
		if !strings.Contains(v, "年") {
			first := len(nums[0])
			second := first + 1 + len(nums[1])
			if second >= len(v) || v[first] != v[second] {
				return false
			}
		}
		if len(nums[0]) == 4 {
			return valid(p, q, r)
		}
		return valid(r, p, q) || valid(r, q, p)
	}
	if len(nums) != 2 || len(nums[1]) != 4 {
		return false
	}
	d, _ := strconv.Atoi(nums[0])
	y, _ := strconv.Atoi(nums[1])
	month := 0
	for _, word := range extraMonthNameRE.FindAllString(v, 3) {
		lower := strings.ToLower(word)
		if len(lower) == 2 {
			want := "th"
			if d%100 < 11 || d%100 > 13 {
				switch d % 10 {
				case 1:
					want = "st"
				case 2:
					want = "nd"
				case 3:
					want = "rd"
				}
			}
			if lower != want {
				return false
			}
			continue
		}
		for i, name := range []string{"jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"} {
			if strings.HasPrefix(lower, name) {
				month = i + 1
				break
			}
		}
	}
	return valid(y, month, d)
}

const extraUSCCAlphabet = "0123456789ABCDEFGHJKLMNPQRTUWXY"

var extraUSCCRE = regexp.MustCompile(`(?:统一社会信用代码|統一社會信用代碼|(?i:\b(?:unified[ _-]?social[ _-]?credit[ _-]?code|uscc)\b))` +
	`["']?[ \t\x{3000}]*(?:[:：=][ \t\x{3000}]*|[ \t\x{3000}]+)["']?((?i:[` + extraUSCCAlphabet + `]{18}))`)

func extraUSCC(text string, _ int, emit func(int, int) error) error {
	return extraWalk(text, []*regexp.Regexp{extraUSCCRE}, func(loc []int) error {
		a, b := extraCapture(loc)
		if !extraTokenBoundary(text, a, b, "_-") || !extraUSCCOK(text[a:b]) {
			return nil
		}
		return emit(a, b)
	})
}

func extraUSCCOK(value string) bool {
	if len(value) != 18 {
		return false
	}
	code := strings.ToUpper(value)
	if len(code) != len(value) {
		return false
	}
	sum, weight := 0, 1
	for i := range 17 {
		v := strings.IndexByte(extraUSCCAlphabet, code[i])
		if v < 0 || i >= 2 && i < 8 && v >= 10 {
			return false
		}
		sum += v * weight
		weight = weight * 3 % 31
	}
	return code[17] == extraUSCCAlphabet[(31-sum%31)%31] && strings.Trim(code, code[:1]) != ""
}

var extraSerialRE = regexp.MustCompile(`(?:(?i:\bserial[ \t_-]?(?:number|num|no\.?|#)?|\bs/n\b|\bsn\b)(?:[ \t]*\([^)\r\n]{1,20}\))?["']?[ \t]*[:#=：][ \t]*|(?:序列号|序列號|シリアル番号|(?i:seriennummer))[ \t]*[:：=]?[ \t]*)["']?([A-Za-z0-9][A-Za-z0-9-]{5,39})`)

func extraSerialOK(v string) bool {
	if len(v) < 6 || len(v) > 40 || !strings.ContainsAny(v, "0123456789") || strings.Trim(v, v[:1]) == "" {
		return false
	}
	switch strings.ToLower(v) {
	case "abc123", "123456", "12345678", "123456789", "0123456789":
		return false
	}
	return true
}

func extraSerial(text string, _ int, emit func(int, int) error) error {
	return extraWalk(text, []*regexp.Regexp{extraSerialRE}, func(loc []int) error {
		a, b := extraCapture(loc)
		if !extraTokenBoundary(text, a, b, "_-") || !extraSerialOK(text[a:b]) {
			return nil
		}
		return emit(a, b)
	})
}

// Unquoted values split into code identifier words are commonly references
// such as current_user, UserInfo and loginName rather than literal logins.
func extraIdentityReference(text string, a, b int) bool {
	if a > 0 && (text[a-1] == '"' || text[a-1] == '\'') {
		return false
	}
	v := text[a:b]
	start := 0
	parts := 0
	found := false
	check := func(end int) {
		if end > start {
			parts++
			found = found || extraIdentityWords[strings.ToLower(v[start:end])]
		}
	}
	for i := 0; i < len(v); i++ {
		if v[i] == '_' || v[i] == '-' || v[i] == '.' {
			check(i)
			start = i + 1
		} else if i > start && v[i] >= 'A' && v[i] <= 'Z' &&
			(v[i-1] >= 'a' && v[i-1] <= 'z' || i+1 < len(v) && v[i+1] >= 'a' && v[i+1] <= 'z') {
			check(i)
			start = i
		}
	}
	check(len(v))
	return found && (parts > 1 || extraIdentityWords[strings.ToLower(v)])
}

var extraIdentityWords = map[string]bool{
	"usr": true, "current": true, "default": true, "target": true,
	"obj": true, "object": true, "info": true, "model": true, "data": true,
	"record": true, "entity": true, "input": true, "value": true, "type": true, "session": true, "self": true,
}
