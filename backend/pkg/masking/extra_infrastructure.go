package masking

import (
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

const (
	extraPathName = "[^\\s/\\\\:*?\"'<>|,;()\\[\\]{}`$%]{1,64}"
	extraHostName = `[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?){0,10}`
	extraLogin    = `[A-Za-z_][A-Za-z0-9_.-]{0,31}`
	extraLineUser = `[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}`
)

var extraHomePatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?:^|[^A-Za-z0-9_.~/\\-])(?:file://)?(?:/mnt/[a-z])?/(?:Users|home)/(` + extraPathName + `)`),
	regexp.MustCompile(`(?:^|[^A-Za-z0-9])[A-Za-z]:(?:\\{1,4}|/)(?i:users|documents and settings)(?:\\{1,4}|/)(?:([A-Za-z0-9._-]+(?: [A-Za-z0-9._-]+)+)(?:\\|/)|(` + extraPathName + `))`),
}

var extraNotNames = map[string]bool{
	"shared": true, "public": true, "guest": true, "default": true, "default user": true, "all users": true,
	"user": true, "username": true, "user_name": true, "yourname": true, "your-name": true, "your_name": true, "yourusername": true,
	"you": true, "me": true, "name": true, "example": true, "foo": true, "bar": true, "someone": true, "john": true, "jdoe": true,
	"runner": true, "node": true, "vscode": true, "codespace": true, "linuxbrew": true, "...": true,
}

func extraHomeUser(text string, _ int, emit func(int, int) error) error {
	return extraWalk(text, extraHomePatterns, func(loc []int) error {
		a, b := extraCapture(loc)
		for b > a && text[b-1] == '.' {
			b--
		}
		if a == b || text[a] == '.' || extraNotNames[strings.ToLower(text[a:b])] {
			return nil
		}
		// Do not turn a too-long path component into a shorter username.
		if b == loc[1] && b < len(text) && !strings.ContainsRune("/\\ \t\r\n\"'<>|,;()[]{}", rune(text[b])) {
			return nil
		}
		return emit(a, b)
	})
}

var extraUserHostPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?m)(?:^|[^A-Za-z0-9._%+@-])(` + extraLogin + `)@(` + extraHostName + `|\[[0-9A-Fa-f:.%_-]{2,80}\])(?::[~/]|[ \t]+[~/]|[ \t]*[$%#>](?:[ \t]|$))`),
	regexp.MustCompile(`(?i:\b(?:ssh|scp|sftp|rsync|mosh|ssh-copy-id))\b[^\r\n@]{0,80}?[ \t"'](` + extraLogin + `)@(` + extraHostName + `|\[[0-9A-Fa-f:.%_-]{2,80}\])`),
}

var extraUsernamePatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?m)(?:^[ \t]*|[,{][ \t]*)["']?(?:(?i:user[ \t_-]?name|login[ \t_-]?name|user|login|logname)|用户名|用戶名|ユーザー名)["']?[ \t]*[:=：][ \t]*(?:["'](` + extraLineUser + `)["']|(` + extraLineUser + `)[ \t]*[,;\r]?$)`),
	regexp.MustCompile(`(?m)^[ \t]+User[ \t]+(` + extraLineUser + `)[ \t]*\r?$`),
}

var extraHostnamePatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?m)(?:^[ \t]*|[,{][ \t]*)["']?(?:(?i:host[ \t_-]?name|computer[ \t_-]?name|machine[ \t_-]?name|device[ \t_-]?name)|主机名|主機名|計算機名|コンピュータ名|コンピューター名)["']?[ \t]*[:=：][ \t]*(?:["'](` + extraHostName + `)["']|(` + extraHostName + `)[ \t]*[,;\r]?$)`),
	regexp.MustCompile(`(?m)^[ \t]+HostName[ \t]+(` + extraHostName + `)[ \t]*\r?$`),
}

var extraNotUsers = map[string]bool{
	"git": true, "root": true, "ec2-user": true, "ubuntu": true, "admin": true, "postgres": true, "www-data": true, "nobody": true,
	"centos": true, "debian": true, "fedora": true, "azureuser": true, "opc": true, "core": true, "vagrant": true, "docker": true,
	"str": true, "string": true, "int": true, "bool": true, "any": true, "none": true, "null": true, "nil": true, "true": true, "false": true,
	"undefined": true, "hi": true, "hello": true, "hey": true, "yes": true, "no": true, "ok": true, "okay": true, "thanks": true,
	"continue": true, "go": true, "stop": true, "help": true, "test": true, "y": true, "n": true,
	"done": true, "why": true, "what": true, "how": true, "sure": true, "please": true, "retry": true, "next": true, "again": true,
	"great": true, "good": true, "nice": true, "cool": true, "fix": true, "go-ahead": true, "proceed": true, "lgtm": true,
	"required": true, "optional": true, "unknown": true, "anonymous": true, "current": true,
}

var extraCodeObjects = map[string]bool{
	"self": true, "this": true, "os": true, "process": true, "request": true, "req": true, "ctx": true, "context": true,
	"config": true, "cfg": true, "conf": true, "settings": true, "env": true, "args": true, "opts": true, "options": true,
	"props": true, "params": true, "session": true, "socket": true, "platform": true, "window": true, "location": true,
	"u": true, "r": true, "c": true, "s": true, "m": true, "p": true, "x": true, "data": true, "info": true,
}

var extraPublicHosts = map[string]bool{
	"github.com": true, "gitlab.com": true, "bitbucket.org": true, "ssh.dev.azure.com": true, "vs-ssh.visualstudio.com": true,
	"localhost": true, "host": true, "hostname": true, "server": true, "remote": true, "example": true, "your-server": true,
	"str": true, "string": true, "none": true, "null": true, "true": true, "false": true, "undefined": true,
}

var extraVersionHostRE = regexp.MustCompile(`(?i)^v?[0-9]+(?:\.[0-9]+)+(?:-[0-9a-z.-]+)?$`)

func extraInCode(v string) bool {
	first, rest, dotted := strings.Cut(strings.ToLower(v), ".")
	if !dotted {
		return false
	}
	last := rest[strings.LastIndexByte(rest, '.')+1:]
	return extraCodeObjects[first] || extraNotUsers[last] || extraNotNames[last] || last == "login" || last == "username"
}

func extraUserOK(v string) bool {
	lower := strings.ToLower(v)
	return len(v) >= 2 && !extraNotUsers[lower] && !extraNotNames[lower] && !extraInCode(v)
}

func extraHostOK(v string) bool {
	lower := strings.ToLower(v)
	if len(lower) < 2 || len(lower) > 253 || extraPublicHosts[lower] || extraInCode(v) || extraVersionHostRE.MatchString(v) {
		return false
	}
	if _, err := netip.ParseAddr(strings.Trim(v, "[]")); err == nil {
		return false
	}
	for _, suffix := range []string{"example.com", "example.org", "example.net", ".example", ".test", ".invalid", ".localhost"} {
		if lower == strings.TrimPrefix(suffix, ".") || strings.HasSuffix(lower, "."+strings.TrimPrefix(suffix, ".")) {
			return false
		}
	}
	return true
}

func extraUserHost(text string, username bool, emit func(int, int) error) error {
	seen := make(map[[2]int]bool)
	return extraWalk(text, extraUserHostPatterns, func(loc []int) error {
		ua, ub, ha, hb := loc[2], loc[3], loc[4], loc[5]
		if !extraTokenBoundary(text, ha, hb, "_.-%") {
			return nil
		}
		host := text[ha:hb]
		if extraVersionHostRE.MatchString(host) {
			if _, err := netip.ParseAddr(host); err != nil {
				return nil
			}
		}
		start, end := ha, hb
		if username {
			start, end = ua, ub
			if !extraUserOK(text[start:end]) {
				return nil
			}
		} else if !extraHostOK(host) {
			return nil
		}
		key := [2]int{start, end}
		if seen[key] {
			return nil
		}
		seen[key] = true
		return emit(start, end)
	})
}

func extraUsername(text string, _ int, emit func(int, int) error) error {
	if err := extraUserHost(text, true, emit); err != nil {
		return err
	}
	return extraWalk(text, extraUsernamePatterns, func(loc []int) error {
		a, b := extraCapture(loc)
		if !extraUserOK(text[a:b]) || extraIdentityReference(text, a, b) {
			return nil
		}
		return emit(a, b)
	})
}

func extraHostname(text string, _ int, emit func(int, int) error) error {
	if err := extraUserHost(text, false, emit); err != nil {
		return err
	}
	return extraWalk(text, extraHostnamePatterns, func(loc []int) error {
		a, b := extraCapture(loc)
		if !extraHostOK(text[a:b]) {
			return nil
		}
		return emit(a, b)
	})
}

var extraIPv4RE = regexp.MustCompile(`[0-9]{1,3}(?:\.[0-9]{1,3}){3}`)
var extraIPv6RE = regexp.MustCompile(`(?:[0-9A-Fa-f]{1,4}:|::)[0-9A-Fa-f:.]{0,62}(?:%[A-Za-z0-9_.-]{1,32})?`)

var extraExcludedIPs = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2001:2::/48"), netip.MustParsePrefix("2001:10::/28"), netip.MustParsePrefix("2001:20::/28"),
	netip.MustParsePrefix("2001::/32"), netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("100::/64"),
}

var extraSharedIPs = netip.MustParsePrefix("100.64.0.0/10")

var extraResolvers = map[netip.Addr]bool{
	netip.MustParseAddr("8.8.8.8"): true, netip.MustParseAddr("8.8.4.4"): true,
	netip.MustParseAddr("1.1.1.1"): true, netip.MustParseAddr("1.0.0.1"): true,
	netip.MustParseAddr("9.9.9.9"): true, netip.MustParseAddr("149.112.112.112"): true,
	netip.MustParseAddr("208.67.222.222"): true, netip.MustParseAddr("208.67.220.220"): true,
	netip.MustParseAddr("114.114.114.114"): true, netip.MustParseAddr("223.5.5.5"): true,
	netip.MustParseAddr("223.6.6.6"): true, netip.MustParseAddr("119.29.29.29"): true,
	netip.MustParseAddr("180.76.76.76"): true, netip.MustParseAddr("2001:4860:4860::8888"): true,
	netip.MustParseAddr("2001:4860:4860::8844"): true, netip.MustParseAddr("2606:4700:4700::1111"): true,
	netip.MustParseAddr("2606:4700:4700::1001"): true,
}

func extraIPBoundary(text string, a, b int, ipv6 bool) bool {
	if !extraTokenBoundary(text, a, b, "_-%") {
		return false
	}
	if a > 0 {
		prev := text[a-1]
		if prev == '.' || prev == '~' || prev == '^' || prev == '=' && a > 1 && text[a-2] == '=' {
			return false
		}
		if prev == '/' && a > 1 && (extraASCIIAlnum(text[a-2]) || strings.ContainsRune("._-", rune(text[a-2]))) {
			return false
		}
		if prev == ':' {
			start := a - 1
			for start > 0 && a-start < 64 && strings.ContainsRune("0123456789abcdefABCDEF:.", rune(text[start-1])) {
				start--
			}
			if ipv6 || strings.Count(text[start:a], ":") > 1 {
				return false
			}
		}
	}
	if b < len(text) && (text[b] == ':' && ipv6 || text[b] == '.' && b+1 < len(text) && extraASCIIAlnum(text[b+1])) {
		return false
	}
	before := strings.ToLower(strings.TrimRight(text[max(0, a-32):a], " \t:=\"'"))
	for _, word := range []string{"version", "ver", "release", "build", "rev", "版本"} {
		if strings.HasSuffix(before, word) && (len(before) == len(word) || !extraASCIIAlnum(before[len(before)-len(word)-1]) && before[len(before)-len(word)-1] != '_') {
			return false
		}
	}
	return true
}

func extraIP(text string, private bool, emit func(int, int) error) error {
	return extraWalk(text, []*regexp.Regexp{extraIPv6RE, extraIPv4RE}, func(loc []int) error {
		a, b := loc[0], loc[1]
		ipv6 := strings.Count(text[a:b], ":") >= 2
		if strings.Contains(text[a:b], ":") && !ipv6 {
			return nil
		}
		if ipv6 {
			for b > a && text[b-1] == '.' {
				b--
			}
		}
		if !extraIPBoundary(text, a, b, ipv6) {
			return nil
		}
		addr, err := netip.ParseAddr(text[a:b])
		if err != nil {
			return nil
		}
		addr = addr.WithZone("").Unmap()
		if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() {
			return nil
		}
		for _, prefix := range extraExcludedIPs {
			if prefix.Contains(addr) {
				return nil
			}
		}
		local := addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || extraSharedIPs.Contains(addr)
		if local != private || !private && (extraResolvers[addr] || addr.Is6() && addr.As16()[0]&0xe0 != 0x20) {
			return nil
		}
		return emit(a, b)
	})
}

func extraPublicIP(text string, _ int, emit func(int, int) error) error {
	return extraIP(text, false, emit)
}

func extraPrivateIP(text string, _ int, emit func(int, int) error) error {
	return extraIP(text, true, emit)
}

var extraMACRE = regexp.MustCompile(`[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}|[0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5}`)

func extraMAC(text string, _ int, emit func(int, int) error) error {
	return extraWalk(text, []*regexp.Regexp{extraMACRE}, func(loc []int) error {
		a, b := loc[0], loc[1]
		if !extraTokenBoundary(text, a, b, "_:-") {
			return nil
		}
		value := strings.ToLower(strings.ReplaceAll(text[a:b], "-", ":"))
		switch value {
		case "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "00:11:22:33:44:55", "aa:bb:cc:dd:ee:ff", "01:23:45:67:89:ab", "12:34:56:78:9a:bc":
			return nil
		}
		if !strings.ContainsAny(value, "abcdef") {
			return nil
		}
		return emit(a, b)
	})
}

const extraBucketName = `[a-z0-9](?:[a-z0-9.-]{1,61}[a-z0-9])`
const extraBucketService = `(?:s3(?:[.-](?:dualstack\.)?[a-z0-9-]+)?\.amazonaws\.com(?:\.cn)?|s3-accelerate\.amazonaws\.com|storage\.googleapis\.com|oss-[a-z0-9-]+\.aliyuncs\.com|cos\.[a-z0-9-]+\.myqcloud\.com|obs\.[a-z0-9-]+\.myhuaweicloud\.com|[a-z0-9-]+\.digitaloceanspaces\.com|tos-[a-z0-9-]+\.volces\.com)`

var extraBucketPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i:\b(?:s3a?|s3n|gs|oss|cosn?|obs|r2|ks3|bos|tos|az|azure|wasbs?|abfss?)://)(` + extraBucketName + `)`),
	regexp.MustCompile(`(?:^|[^A-Za-z0-9.-])(` + extraBucketName + `)\.` + extraBucketService + `(?:[/:?#]|\b)`),
	regexp.MustCompile(`(?:^|[^A-Za-z0-9.-])(` + extraBucketName + `)\.[a-f0-9]{32}\.r2\.cloudflarestorage\.com(?:[/:?#]|\b)`),
	regexp.MustCompile(`(?:^|[^A-Za-z0-9.-])(?:` + extraBucketService + `|storage\.cloud\.google\.com|[a-z0-9]{3,24}\.(?:blob|dfs)\.core\.windows\.net|[a-f0-9]{32}\.r2\.cloudflarestorage\.com)/(` + extraBucketName + `)`),
}

var extraNotBuckets = map[string]bool{
	"bucket": true, "my-bucket": true, "mybucket": true, "bucket-name": true, "bucketname": true, "my-bucket-name": true,
	"your-bucket": true, "your-bucket-name": true, "yourbucket": true, "example-bucket": true, "examplebucket": true,
	"amzn-s3-demo-bucket": true, "doc-example-bucket": true, "s3": true, "www": true, "storage": true, "container": true,
	"mycontainer": true, "my-container": true, "mystorageaccount": true, "account": true,
	"upload": true, "download": true, "batch": true, "v1": true, "v2": true, "api": true,
}

func extraBucket(text string, _ int, emit func(int, int) error) error {
	return extraWalk(text, extraBucketPatterns, func(loc []int) error {
		a, b := extraCapture(loc)
		value := text[a:b]
		if a > 0 && (extraASCIIAlnum(text[a-1]) || strings.ContainsRune("_.-", rune(text[a-1]))) ||
			b < len(text) && (extraASCIIAlnum(text[b]) || strings.ContainsRune("_-", rune(text[b]))) ||
			extraNotBuckets[value] || strings.HasPrefix(value, "amzn-s3-demo-") || strings.Contains(value, "..") || strings.Contains(value, ".-") || strings.Contains(value, "-.") || strings.Trim(value, "0123456789.") == "" {
			return nil
		}
		return emit(a, b)
	})
}

var extraWebURLRE = regexp.MustCompile("(?i)\\bhttps?://[^\\x00-\\x20\\x7f<>\"'`\\\\]+")

func extraWebURL(text string, _ int, emit func(int, int) error) error {
	return extraWalk(text, []*regexp.Regexp{extraWebURLRE}, func(loc []int) error {
		a, b := loc[0], loc[1]
		if b-a > 8192 || a > 0 && (extraASCIIAlnum(text[a-1]) || strings.ContainsRune("_+.-", rune(text[a-1]))) {
			return nil
		}
		balance := [3]int{}
		for i := a; i < b; i++ {
			switch text[i] {
			case '(':
				balance[0]++
			case ')':
				balance[0]--
			case '[':
				balance[1]++
			case ']':
				balance[1]--
			case '{':
				balance[2]++
			case '}':
				balance[2]--
			}
		}
	trim:
		for b > a {
			switch text[b-1] {
			case '.', ',', ';', ':', '!', '?':
				b--
			case ')', ']', '}':
				index := strings.IndexByte(")]}", text[b-1])
				if balance[index] >= 0 {
					break trim
				}
				balance[index]++
				b--
			default:
				break trim
			}
		}
		parsed, err := url.Parse(text[a:b])
		if err != nil || parsed.Host == "" || !extraURLHostOK(parsed.Hostname()) || strings.HasSuffix(parsed.Host, ":") {
			return nil
		}
		if port := parsed.Port(); port != "" {
			n, err := strconv.Atoi(port)
			if err != nil || n < 1 || n > 65535 {
				return nil
			}
		}
		return emit(a, b)
	})
}

func extraURLHostOK(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	if strings.ContainsAny(host, ":%") {
		return false
	}
	lower := strings.ToLower(strings.TrimSuffix(host, "."))
	for _, domain := range []string{"example.com", "example.org", "example.net", "example", "test", "invalid"} {
		if lower == domain || strings.HasSuffix(lower, "."+domain) {
			return false
		}
	}
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if r != '-' && !unicode.IsLetter(r) && !unicode.IsNumber(r) {
				return false
			}
		}
	}
	return true
}
