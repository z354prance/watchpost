package investigate

import (
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

// URLInspection is a local reading of URL text. Nothing is fetched and it is
// not a safety verdict.
type URLInspection struct {
	Original string     `json:"original"`
	Display  string     `json:"display"`
	Defanged string     `json:"defanged"`
	Scheme   string     `json:"scheme"`
	Host     string     `json:"host"`
	Unicode  string     `json:"unicode_host,omitempty"`
	Port     string     `json:"port,omitempty"`
	UserInfo string     `json:"userinfo,omitempty"`
	Path     string     `json:"path,omitempty"`
	Params   []URLParam `json:"params,omitempty"`
	Fragment string     `json:"fragment,omitempty"`
	Warnings []string   `json:"warnings,omitempty"`
}

type URLParam struct {
	Name        string `json:"name"`
	Value       string `json:"value"`
	Destination string `json:"destination,omitempty"`
}

// Visible escapes control and invisible formatting characters.
func Visible(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			b.WriteString(strconv.QuoteRuneToASCII(r))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Defang makes a URL or hostname safe to paste into reports and chat.
func Defang(s string) string {
	s = Visible(s)
	s = strings.Replace(s, "http", "hxxp", 1)
	return strings.NewReplacer("://", "[://]", ".", "[.]", "@", "[@]").Replace(s)
}

func InspectURL(raw string) (URLInspection, error) {
	raw = Refang(raw)
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return URLInspection{}, errors.New("Paste a URL to inspect")
	}
	if len(raw) > 8192 {
		return URLInspection{}, errors.New("URL is longer than 8 KiB")
	}
	out := URLInspection{Original: raw, Display: Visible(raw), Defanged: Defang(raw)}
	if out.Display != raw {
		out.Warnings = append(out.Warnings, "Contains invisible or control characters (shown escaped). These can hide the real destination.")
	}
	text := raw
	if !strings.Contains(text, "://") {
		text = "http://" + text
		out.Warnings = append(out.Warnings, "No scheme given; read as http://.")
	}
	u, err := url.Parse(text)
	if err != nil {
		return out, errors.New("Could not be read as a URL: " + err.Error())
	}
	out.Scheme = strings.ToLower(u.Scheme)
	out.Host = strings.ToLower(u.Hostname())
	out.Port = u.Port()
	out.Path = u.EscapedPath()
	out.Fragment = u.Fragment
	if out.Host == "" {
		out.Warnings = append(out.Warnings, "No hostname found.")
	}
	if u.User != nil {
		out.UserInfo = u.User.String()
		out.Warnings = append(out.Warnings, "Has text before '@' ("+Visible(u.User.Username())+"). Browsers ignore it; the real host is "+out.Host+".")
	}
	if out.Scheme != "http" && out.Scheme != "https" {
		out.Warnings = append(out.Warnings, "Unusual scheme "+out.Scheme+":.")
	}
	if out.Port != "" && out.Port != "80" && out.Port != "443" {
		out.Warnings = append(out.Warnings, "Non-standard port "+out.Port+".")
	}
	if addr, err := netip.ParseAddr(out.Host); err == nil {
		out.Warnings = append(out.Warnings, "Host is a raw IP address.")
		if !IsPublic(addr) {
			out.Warnings = append(out.Warnings, "IP address is private or reserved.")
		}
	} else if out.Host != "" {
		if uni, changed := decodeIDN(out.Host); changed {
			out.Unicode = uni
			out.Warnings = append(out.Warnings, "Internationalized hostname: displays as "+uni+". Check for look-alike characters.")
		}
		for _, r := range out.Host {
			if r > unicode.MaxASCII {
				out.Warnings = append(out.Warnings, "Hostname contains non-ASCII characters.")
				break
			}
		}
		if strings.Count(out.Host, ".") >= 4 {
			out.Warnings = append(out.Warnings, "Many subdomain levels; the registered name is at the end: "+registrableGuess(out.Host)+".")
		}
	}
	if strings.Contains(u.RawPath+u.RawQuery, "%25") {
		out.Warnings = append(out.Warnings, "Double percent-encoding present.")
	}
	q, _ := url.ParseQuery(u.RawQuery)
	for name, values := range q {
		for _, v := range values {
			p := URLParam{Name: Visible(name), Value: Visible(v)}
			if pu, err := url.Parse(v); err == nil && (pu.Scheme == "http" || pu.Scheme == "https") && pu.Host != "" {
				p.Destination = strings.ToLower(pu.Hostname())
				out.Warnings = append(out.Warnings, "Parameter "+p.Name+" carries another URL (to "+p.Destination+"); possible redirect.")
			}
			out.Params = append(out.Params, p)
			if len(out.Params) >= 50 {
				break
			}
		}
	}
	return out, nil
}

// decodeIDN converts xn-- labels to Unicode (RFC 3492 punycode).
func decodeIDN(host string) (string, bool) {
	labels := strings.Split(host, ".")
	changed := false
	for i, l := range labels {
		if strings.HasPrefix(l, "xn--") {
			if dec, err := punyDecode(l[4:]); err == nil {
				labels[i] = dec
				changed = true
			}
		}
	}
	return strings.Join(labels, "."), changed
}

func punyDecode(input string) (string, error) {
	const (
		base, tmin, tmax, skew, damp = 36, 1, 26, 38, 700
		initialBias, initialN        = 72, 128
	)
	var output []rune
	if i := strings.LastIndex(input, "-"); i >= 0 {
		output = []rune(input[:i])
		input = input[i+1:]
	}
	n, bias, i := initialN, initialBias, 0
	adapt := func(delta, numPoints int, first bool) int {
		if first {
			delta /= damp
		} else {
			delta /= 2
		}
		delta += delta / numPoints
		k := 0
		for delta > ((base-tmin)*tmax)/2 {
			delta /= base - tmin
			k += base
		}
		return k + (base-tmin+1)*delta/(delta+skew)
	}
	for pos := 0; pos < len(input); {
		oldi, w := i, 1
		for k := base; ; k += base {
			if pos >= len(input) {
				return "", errors.New("bad punycode")
			}
			c := input[pos]
			pos++
			var digit int
			switch {
			case c >= 'a' && c <= 'z':
				digit = int(c - 'a')
			case c >= 'A' && c <= 'Z':
				digit = int(c - 'A')
			case c >= '0' && c <= '9':
				digit = int(c-'0') + 26
			default:
				return "", errors.New("bad punycode")
			}
			i += digit * w
			if i > 1<<30 {
				return "", errors.New("punycode overflow")
			}
			t := k - bias
			if t < tmin {
				t = tmin
			} else if t > tmax {
				t = tmax
			}
			if digit < t {
				break
			}
			w *= base - t
		}
		bias = adapt(i-oldi, len(output)+1, oldi == 0)
		n += i / (len(output) + 1)
		i %= len(output) + 1
		if n > unicode.MaxRune {
			return "", errors.New("punycode overflow")
		}
		output = append(output[:i], append([]rune{rune(n)}, output[i:]...)...)
		i++
	}
	return string(output), nil
}
