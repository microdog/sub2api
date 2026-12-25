package masking

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestExtraScanners(t *testing.T) {
	validUSCC := extraTestUSCC("91350211M000100Y4")
	tests := []struct {
		kind string
		text string
		want string
	}{
		{"passport", "Passport No.: A1234567", "A1234567"},
		{"iban", "Account IBAN GB82 WEST 1234 5698 7654 32.", "GB82 WEST 1234 5698 7654 32"},
		{"birthday", "DOB: 1990-02-28", "1990-02-28"},
		{"birthday", "DOB: 2026-01-01", "2026-01-01"},
		{"uscc", "USCC: " + validUSCC, validUSCC},
		{"home_user", "Workspace: /home/alice/.config/tool", "alice"},
		{"home_user", `Config: C:\\Users\\Alice Smith\\AppData\\Local`, "Alice Smith"},
		{"username", "ssh alice@buildnode.corp:~/repo", "alice"},
		{"username", "Username: deploy_user", "deploy_user"},
		{"hostname", "HostName: devbox.local", "devbox.local"},
		{"hostname", "ssh alice@buildnode.corp:~/repo", "buildnode.corp"},
		{"public_ip", "Endpoint 93.184.216.34:443", "93.184.216.34"},
		{"public_ip", "IPv6 2606:4700:20::681a:45d", "2606:4700:20::681a:45d"},
		{"private_ip", "Listen on 192.168.1.44:8080", "192.168.1.44"},
		{"private_ip", "Loopback ::1", "::1"},
		{"mac", "Ethernet 02:42:ac:11:00:02", "02:42:ac:11:00:02"},
		{"serial", "Serial Number: SN12345678", "SN12345678"},
		{"bucket", "s3://customer-archive-prod/reports", "customer-archive-prod"},
		{"bucket", "customer-archive-prod.s3.us-west-2.amazonaws.com", "customer-archive-prod"},
		{"web_url", "See https://customer.internal/path?q=private!", "https://customer.internal/path?q=private"},
	}
	for _, test := range tests {
		t.Run(test.kind+"/"+test.want, func(t *testing.T) {
			var got []string
			err := extraScanners[test.kind](test.text, 2026, func(start, end int) error {
				if start < 0 || start >= end || end > len(test.text) || !utf8.ValidString(test.text[:start]) || !utf8.ValidString(test.text[:end]) {
					t.Fatalf("invalid byte span [%d:%d] for %q", start, end, test.text)
				}
				got = append(got, test.text[start:end])
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || got[0] != test.want {
				t.Fatalf("got %q, want [%q]", got, test.want)
			}
		})
	}
}

func TestExtraScannerRejectsIncidentalValues(t *testing.T) {
	tests := []struct {
		kind string
		text string
	}{
		{"passport", "Passport: ABC123"},
		{"passport", "Passport: A1234567suffix"},
		{"iban", "IBAN: GB82 WEST 1234 5698 7654 31"},
		{"iban", "IBAN: GB82WEST123456987654320"},
		{"birthday", "Birthday: 2027-02-28"},
		{"birthday", "Birthday: 2026-02-29"},
		{"birthday", "Birthday: 2023-02-29"},
		{"birthday", "Birthday: 1899-12-31"},
		{"birthday", "Release date 1990-02-28"},
		{"uscc", "USCC: 91350211M000100Y400"},
		{"home_user", "Path: /home/user/.config"},
		{"home_user", "Path: /home/alice1234567890123456789012345678901234567890123456789012345678901234567890/x"},
		{"username", "Email alice@example.com"},
		{"username", "User: current_user"},
		{"username", "User: ubuntu"},
		{"hostname", "Hostname: localhost"},
		{"hostname", "Hostname: 18.2.0"},
		{"public_ip", "Version 2.31.0.1"},
		{"public_ip", "Address 192.168.1.2"},
		{"public_ip", "Docs 203.0.113.8"},
		{"private_ip", "Address 93.184.216.34"},
		{"mac", "MAC 00:11:22:33:44:55"},
		{"mac", "Fingerprint aa:bb:cc:dd:ee:ff"},
		{"serial", "Serial port ttyUSB0"},
		{"serial", "Serial Number: 123456"},
		{"bucket", "s3://my-bucket"},
		{"bucket", "s3://bucket-name"},
		{"web_url", "URL https://example.com/guide."},
		{"web_url", "Malformed https://bad.internal:99999/path"},
	}
	for _, test := range tests {
		t.Run(test.kind+"/"+test.text, func(t *testing.T) {
			count := 0
			err := extraScanners[test.kind](test.text, 2026, func(int, int) error { count++; return nil })
			if err != nil {
				t.Fatal(err)
			}
			if count != 0 {
				t.Fatalf("unexpected %d matches in %q", count, test.text)
			}
		})
	}
}

func TestExtraLabelledScanners(t *testing.T) {
	validUSCC := extraTestUSCC("91350211M000100Y4")
	tests := []struct {
		label string
		value string
		want  string
	}{
		{"passport_number", "A1234567", "A1234567"},
		{"dateOfBirth", "1990-02-28", "1990-02-28"},
		{"dateOfBirth", "2026-01-01", "2026-01-01"},
		{"uscc", validUSCC, validUSCC},
		{"login_name", "deploy_user", "deploy_user"},
		{"host_name", "devbox.local", "devbox.local"},
		{"serial_number", "SN12345678", "SN12345678"},
	}
	for _, test := range tests {
		t.Run(test.label, func(t *testing.T) {
			kind := extraLabelKind(test.label)
			var got []string
			err := extraScanLabelled(kind, test.label, test.value, 2026, func(start, end int) error {
				if start < 0 || start >= end || end > len(test.value) {
					t.Fatalf("invalid translated span [%d:%d]", start, end)
				}
				got = append(got, test.value[start:end])
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || got[0] != test.want {
				t.Fatalf("got %q, want [%q]", got, test.want)
			}
		})
	}
	leapCount := 0
	if err := extraScanLabelled("birthday", "dateOfBirth", "2024-02-29", 2024, func(start, end int) error {
		if start != 0 || end != len("2024-02-29") {
			t.Fatalf("invalid leap-day labelled span [%d:%d]", start, end)
		}
		leapCount++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if leapCount != 1 {
		t.Fatalf("expected labelled leap-day match, got %d", leapCount)
	}
	for _, test := range []struct{ kind, label, value string }{
		{"passport", "api_key", "A1234567"},
		{"username", "username", "current_user"},
		{"birthday", "birthday", "2027-02-28"},
		{"birthday", "birthday", "2026-02-29"},
		{"serial", "serial_number", "123456"},
	} {
		count := 0
		if err := extraScanLabelled(test.kind, test.label, test.value, 2026, func(int, int) error { count++; return nil }); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatalf("unexpected labelled match for %s=%q", test.label, test.value)
		}
	}
}

func TestExtraBirthdayValidation(t *testing.T) {
	tests := []struct {
		name  string
		value string
		year  int
		want  bool
	}{
		{"current year", "2026-12-31", 2026, true},
		{"leap day", "2024-02-29", 2024, true},
		{"invalid current-year leap day", "2026-02-29", 2026, false},
		{"future year", "2027-01-01", 2026, false},
		{"pre-1900", "1899-12-31", 2026, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := extraBirthdayOK(test.value, test.year); got != test.want {
				t.Fatalf("extraBirthdayOK(%q, %d) = %t, want %t", test.value, test.year, got, test.want)
			}
		})
	}
}

func TestExtraScannerPropagatesEmitError(t *testing.T) {
	wantErr := errors.New("stop scanning")
	err := extraScanners["passport"]("Passport: A1234567", 2026, func(int, int) error { return wantErr })
	if !errors.Is(err, wantErr) {
		t.Fatalf("got error %v, want %v", err, wantErr)
	}
}

func TestExtraScannerRejectsCandidateFlood(t *testing.T) {
	text := strings.Repeat("999.999.999.999 ", maxMatches) + "127.0.0.1"
	err := extraScanners["private_ip"](text, 2026, func(start, end int) error {
		t.Fatalf("unexpected match %q", text[start:end])
		return nil
	})
	if !errors.Is(err, errBodyTooLarge) {
		t.Fatalf("got error %v, want %v", err, errBodyTooLarge)
	}
}

func extraTestUSCC(prefix string) string {
	prefix = strings.ToUpper(prefix)
	const alphabet = extraUSCCAlphabet
	sum, weight := 0, 1
	for i := range 17 {
		sum += strings.IndexByte(alphabet, prefix[i]) * weight
		weight = weight * 3 % 31
	}
	return prefix + string(alphabet[(31-sum%31)%31])
}
