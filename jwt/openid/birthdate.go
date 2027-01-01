package openid

import (
	"bytes"
	"fmt"
	"io"

	"github.com/lestrrat-go/jwx/v4/internal/json"
)

// https://openid.net/specs/openid-connect-core-1_0.html
//
// End-User's birthday, represented as an ISO 8601:2004 [ISO8601‑2004] YYYY-MM-DD format.
// The year MAY be 0000, indicating that it is omitted. To represent only the year, YYYY
// format is allowed. Note that depending on the underlying platform's date related function,
// providing just year can result in varying month and day, so the implementers need to
// take this factor into account to correctly process the dates.

// BirthdateClaim holds a birthdate claim. Month and Day return 0 for a
// year-only ("YYYY") value.
//
// Check both for 0 before passing them to time.Date. time.Date does not reject
// a zero month or day: time.Date(1990, 0, 0, 0, 0, 0, 0, time.UTC) is
// 1989-11-30.
type BirthdateClaim struct {
	year  *int
	month *int
	day   *int
}

func (b BirthdateClaim) Year() int {
	if b.year == nil {
		return 0
	}
	return *(b.year)
}

func (b BirthdateClaim) Month() int {
	if b.month == nil {
		return 0
	}
	return *(b.month)
}

func (b BirthdateClaim) Day() int {
	if b.day == nil {
		return 0
	}
	return *(b.day)
}

func (b *BirthdateClaim) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return fmt.Errorf(`failed to unmarshal JSON string for birthdate claim: %w`, err)
	}

	if err := b.Accept(s); err != nil {
		return fmt.Errorf(`failed to accept JSON value for birthdate claim: %w`, err)
	}
	return nil
}

// parseBirthdate splits a "YYYY" or "YYYY-MM-DD" string into its numbers. month
// and day are 0 for the year-only form. Only ASCII digits are accepted. It does
// not check that the date exists.
func parseBirthdate(s string) (int, int, int, bool) {
	switch len(s) {
	case 4:
		year, ok := parseDigits(s)
		return year, 0, 0, ok
	case 10:
		if s[4] != '-' || s[7] != '-' {
			return 0, 0, 0, false
		}
		year, yearOK := parseDigits(s[:4])
		month, monthOK := parseDigits(s[5:7])
		day, dayOK := parseDigits(s[8:])
		return year, month, day, yearOK && monthOK && dayOK
	default:
		return 0, 0, 0, false
	}
}

// parseDigits parses a short run of ASCII digits. The caller limits the length,
// so the result cannot overflow.
func parseDigits(s string) (int, bool) {
	var n int
	for i := range len(s) {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}

// Accept accepts a value read from JSON, and converts it to a BirthdateClaim.
// This method DOES NOT verify the correctness of a date.
// Consumers should check for validity of dates such as Apr 31 et al
//
// A nil *BirthdateClaim is an error.
func (b *BirthdateClaim) Accept(v any) error {
	// v may be b itself, so read its fields before b is cleared.
	var src BirthdateClaim
	if claim, ok := v.(*BirthdateClaim); ok && claim != nil {
		src = *claim
	}

	b.year = nil
	b.month = nil
	b.day = nil
	switch v := v.(type) {
	case *BirthdateClaim:
		if v == nil {
			return fmt.Errorf(`invalid nil *BirthdateClaim for birthdate`)
		}
		if ptr := src.year; ptr != nil {
			year := *ptr
			b.year = &year
		}
		if ptr := src.month; ptr != nil {
			month := *ptr
			b.month = &month
		}
		if ptr := src.day; ptr != nil {
			day := *ptr
			b.day = &day
		}
		return nil
	case string:
		year, month, day, ok := parseBirthdate(v)
		if !ok {
			return fmt.Errorf(`invalid pattern for birthdate`)
		}
		var tmp BirthdateClaim

		// The OIDC spec also allows a year-only ("YYYY") value, which has no
		// month or day.
		yearOnly := len(v) == 4
		if year > 0 || yearOnly {
			tmp.year = &year
		}
		// year == 0 (i.e. "0000") means omitted per OIDC spec; leave tmp.year as nil
		// unless the value is year-only, where the pointer records that a
		// year was present so it round-trips as "0000".

		if yearOnly {
			*b = tmp
			return nil
		}

		if month <= 0 {
			return fmt.Errorf(`failed to parse birthdate month`)
		}
		tmp.month = &month

		if day <= 0 {
			return fmt.Errorf(`failed to parse birthdate day`)
		}
		tmp.day = &day

		*b = tmp
		return nil
	default:
		return fmt.Errorf(`invalid type for birthdate: %T`, v)
	}
}

func (b BirthdateClaim) encode(dst io.Writer) {
	if b.year != nil && b.month == nil && b.day == nil {
		// Year-only form ("YYYY") allowed by the OIDC spec.
		fmt.Fprintf(dst, "%04d", b.Year())
		return
	}
	fmt.Fprintf(dst, "%04d-%02d-%02d", b.Year(), b.Month(), b.Day())
}

func (b BirthdateClaim) String() string {
	var buf bytes.Buffer
	b.encode(&buf)
	return buf.String()
}

func (b BirthdateClaim) MarshalText() ([]byte, error) {
	var buf bytes.Buffer
	b.encode(&buf)
	return buf.Bytes(), nil
}
