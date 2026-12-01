// Package bronkra reads mail through the Bronkra mail API (the company's
// Zimbra-based mail) with an investigator's own key. Watchpost only reads:
// it checks who a key belongs to, searches, and reads messages. It never
// sends, marks read, moves, deletes or changes anything in a mailbox.
//
// Ported from AbuseDesk's client, which was built from Bronkra's API document
// (version 2026.11.29). Bronkra documents its tools but not the exact shape of
// each result, so results are read tolerantly.
package bronkra

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/z354prance/watchpost/internal/investigate"
)

// DefaultBaseURL is the company's Bronkra API address.
const DefaultBaseURL = "https://bronkra.corporatetools.com/api/v1"

// Limits from Bronkra's API document.
const (
	maxRequestBytes = 1 << 20
	maxResultBytes  = 12 << 20 // results up to 500 kB, plus up to 4 base64 pictures
	callTimeout     = 60 * time.Second
	SourceLimit     = 30000
)

var keyPattern = regexp.MustCompile(`^ctm_pat_[A-Za-z0-9_-]{8,500}$`)

// ValidKey reports whether a key looks like a Bronkra personal access key.
func ValidKey(key string) bool { return keyPattern.MatchString(key) }

// Config is where the API lives. AllowPrivate permits an intranet address
// (including plain HTTP) for a server the administrator trusts.
type Config struct {
	BaseURL      string
	AllowPrivate bool
}

// Normalize checks the API address.
func Normalize(c Config) (Config, error) {
	c.BaseURL = strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
	if c.BaseURL == "" {
		c.BaseURL = DefaultBaseURL
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || len(c.BaseURL) > 300 {
		return c, errors.New("Enter the Bronkra API address, for example " + DefaultBaseURL + ".")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && c.AllowPrivate) {
		return c, errors.New("The Bronkra API address must use HTTPS, unless it is a trusted private address.")
	}
	if ip, e := netip.ParseAddr(u.Hostname()); e == nil && !c.AllowPrivate && !investigate.IsPublic(ip.Unmap()) {
		return c, errors.New("That Bronkra address is private. Tick “trusted private address” if it is your internal Bronkra server.")
	}
	return c, nil
}

// Error is a refusal or failure reported by Bronkra or on the way to it.
type Error struct {
	Status     int
	Code       string
	Message    string
	RetryAfter int
}

func (e *Error) Error() string {
	switch e.Code {
	case "invalid_token", "unauthorized":
		return "Bronkra did not accept the key. Create a new key in Bronkra (Settings → Apps & API) and save it on your Account page."
	case "insufficient_scope":
		return "The Bronkra key does not allow this. It needs mail read access."
	case "signin_required":
		return "Bronkra needs you to sign in to Bronkra again before the key can be used. Sign in to Bronkra, then try again."
	case "rate_limited":
		wait := e.RetryAfter
		if wait <= 0 {
			wait = 60
		}
		return fmt.Sprintf("Bronkra's request limit was reached. Try again in about %d seconds.", wait)
	case "origin_not_allowed":
		return "Bronkra refused the connection from this server. The key may only work on the company network."
	case "timeout", "network":
		return "Bronkra could not be reached or did not answer in time. The key may only work on the company network."
	}
	message := strings.TrimSpace(e.Message)
	if len(message) > 300 {
		message = message[:300]
	}
	if message == "" {
		message = "status " + strconv.Itoa(e.Status)
	}
	return "Bronkra reported a problem: " + message
}

// Client calls the API with one investigator's key.
type Client struct {
	base string
	key  string
	http *http.Client
}

// New prepares a client. Unless the administrator marked the address as a
// trusted private one, it can only reach public addresses; redirects are
// never followed, so the key only ever goes to the configured address.
func New(c Config, key string) (*Client, error) {
	c, err := Normalize(c)
	if err != nil {
		return nil, err
	}
	if !ValidKey(key) {
		return nil, errors.New("Enter a Bronkra API key. Keys start with ctm_pat_.")
	}
	var transport *http.Transport
	if c.AllowPrivate {
		transport = http.DefaultTransport.(*http.Transport).Clone()
	} else {
		transport = investigate.PublicOnlyTransport()
	}
	transport.ResponseHeaderTimeout = callTimeout
	return &Client{base: c.BaseURL, key: key, http: &http.Client{Transport: transport, Timeout: callTimeout + 5*time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (c *Client) do(ctx context.Context, method, path string, body any) (json.RawMessage, error) {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		if len(b) > maxRequestBytes {
			return nil, errors.New("the request is larger than Bronkra accepts (1 MiB)")
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.key)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, &Error{Code: "network"}
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResultBytes+1))
	if err != nil {
		return nil, &Error{Code: "network"}
	}
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error struct{ Code, Message string } `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		out := &Error{Status: resp.StatusCode, Code: e.Error.Code, Message: e.Error.Message}
		if out.Code == "" {
			switch resp.StatusCode {
			case 401:
				out.Code = "invalid_token"
			case 403:
				out.Code = "insufficient_scope"
			case 409:
				out.Code = "signin_required"
			case 429:
				out.Code = "rate_limited"
			case 504:
				out.Code = "timeout"
			}
		}
		out.RetryAfter, _ = strconv.Atoi(resp.Header.Get("Retry-After"))
		return nil, out
	}
	if len(raw) > maxResultBytes {
		return nil, &Error{Code: "result_too_large", Message: "the result was too large"}
	}
	return raw, nil
}

// readOnlyTools are the only tools Watchpost calls. Anything else is refused
// here, so no code path can change a mailbox.
var readOnlyTools = map[string]bool{"mail_search": true, "mail_original": true, "mail_get_message": true,
	"mail_list_folders": true, "folders_list": true, "mail_get_attachment_text": true, "pictures_view": true}

// Image is a picture returned next to a tool result.
type Image struct {
	MimeType string `json:"mimeType"`
	Data     []byte `json:"data"` // base64 in JSON
	Caption  string `json:"caption"`
}

// Call runs one read-only tool and returns its "result" value.
func (c *Client) Call(ctx context.Context, tool string, args any) (any, error) {
	result, _, err := c.call(ctx, tool, args)
	return result, err
}

func (c *Client) call(ctx context.Context, tool string, args any) (any, []Image, error) {
	if !readOnlyTools[tool] {
		return nil, nil, fmt.Errorf("watchpost does not use the Bronkra tool %q", tool)
	}
	raw, err := c.do(ctx, http.MethodPost, "/tools/"+url.PathEscape(tool), args)
	if err != nil {
		return nil, nil, err
	}
	var envelope struct {
		Result any     `json:"result"`
		Images []Image `json:"images"`
	}
	if err = json.Unmarshal(raw, &envelope); err != nil {
		return nil, nil, &Error{Code: "invalid_result", Message: "Bronkra returned an unreadable result"}
	}
	return envelope.Result, envelope.Images, nil
}

// Me is who a key belongs to.
type Me struct {
	Account string   `json:"account"`
	Scopes  []string `json:"scopes"`
}

func (c *Client) Me(ctx context.Context) (Me, error) {
	var me Me
	raw, err := c.do(ctx, http.MethodGet, "/me", nil)
	if err == nil {
		err = json.Unmarshal(raw, &me)
	}
	return me, err
}

// CheckScopes says whether a key can read mail and cannot change it.
// Watchpost never needs write access, so keys that could change or delete
// mail are refused. Send access is allowed (the same key may be used
// elsewhere) but Watchpost never sends.
func CheckScopes(scopes []string) error {
	has := map[string]bool{}
	for _, s := range scopes {
		has[s] = true
		if s == "write" || strings.HasSuffix(s, ":write") || s == "admin" || strings.HasSuffix(s, ":admin") {
			return errors.New("This key can change or delete mail (" + s + "). Create a key with only mail read access; Watchpost never changes your mailbox.")
		}
	}
	if !(has["read"] || has["mail:read"]) {
		return errors.New("This key needs mail read access. Create a key with mail read in Bronkra (Settings → Apps & API).")
	}
	return nil
}

var addressPattern = regexp.MustCompile(`^[^\s@<>"]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}$`)

// ValidAddress checks one plain email address the way Bronkra accepts it.
func ValidAddress(a string) bool { return len(a) <= 254 && addressPattern.MatchString(a) }

// Found is a message found by a search.
type Found struct {
	ID, Subject, From, Mailbox string
}

var idPattern = regexp.MustCompile(`^(?:[a-f0-9-]{36}:)?-?\d+$`)

// Search finds messages with Zimbra search syntax across the key's own and
// shared mailboxes. It is read-only and never marks anything read.
func (c *Client) Search(ctx context.Context, query string, limit int) ([]Found, error) {
	if limit < 1 || limit > 50 {
		limit = 20
	}
	result, err := c.Call(ctx, "mail_search", map[string]any{"query": query, "limit": limit, "mode": "message", "mailboxes": "all"})
	if err != nil {
		return nil, err
	}
	var out []Found
	for _, o := range objects(result, "messages", "results", "items", "hits") {
		id := firstString(o, "id", "messageId", "message_id", "msgId")
		if idPattern.MatchString(id) {
			out = append(out, Found{ID: id, Subject: firstString(o, "subject"), From: firstString(o, "from", "sender", "fromAddress"), Mailbox: firstString(o, "mailbox")})
		}
	}
	return out, nil
}

// Original reads a message's raw source, at most 30,000 characters, without
// marking it read.
func (c *Client) Original(ctx context.Context, id string) (source string, truncated bool, err error) {
	if !idPattern.MatchString(id) {
		return "", false, errors.New("invalid message id")
	}
	result, err := c.Call(ctx, "mail_original", map[string]any{"id": id, "limit": SourceLimit})
	if err != nil {
		return "", false, err
	}
	if s, ok := result.(string); ok {
		return s, len(s) >= SourceLimit, nil
	}
	o, _ := result.(map[string]any)
	source = firstString(o, "source", "original", "raw", "content", "text", "message")
	if t, ok := o["truncated"].(bool); ok {
		truncated = t
	}
	if source == "" {
		return "", false, errors.New("Bronkra returned no message source")
	}
	return source, truncated, nil
}

// Text reads a message's plain text (at most 12,000 characters) without
// marking it read. Used when the original source was cut short.
func (c *Client) Text(ctx context.Context, id string) (string, error) {
	if !idPattern.MatchString(id) {
		return "", errors.New("invalid message id")
	}
	result, err := c.Call(ctx, "mail_get_message", map[string]any{"id": id})
	if err != nil {
		return "", err
	}
	o, _ := result.(map[string]any)
	if m, ok := o["message"].(map[string]any); ok {
		o = m
	}
	return firstString(o, "bodyText", "body", "text", "content"), nil
}

// Folder is a mail folder, including shared mounts.
type Folder struct {
	ID, Path, Name string
	ParentID       string
	Owner          string // the shared mailbox's address, for shared mounts
	Total          int
	Shared         bool
}

func parseFolder(o map[string]any) (Folder, bool) {
	id := firstString(o, "id", "folderId")
	if !idPattern.MatchString(id) {
		return Folder{}, false
	}
	f := Folder{ID: id, Name: firstString(o, "name"), Path: firstString(o, "path", "absFolderPath", "folderPath"), ParentID: firstString(o, "parentId", "parent", "l")}
	if f.Path == "" {
		f.Path = f.Name
	}
	if n, ok := o["total"].(float64); ok {
		f.Total = int(n)
	} else if n, ok := o["count"].(float64); ok {
		f.Total = int(n)
	}
	if b, ok := o["shared"].(bool); ok {
		f.Shared = b
	} else if firstString(o, "ownerEmail", "owner", "mountOwner") != "" || strings.Contains(id, ":") {
		f.Shared = true
	}
	if owner := firstString(o, "ownerEmail", "owner", "mountOwner", "mailbox"); ValidAddress(owner) {
		f.Owner = owner
	}
	return f, true
}

// Folders lists mail folders (up to 500 of each kind, in pages of 50):
// mail_list_folders for the account's own tree and shared mounts, then
// folders_list for the folders inside shared mailboxes, which the first
// doesn't show. If folders_list isn't available the first list is used alone.
func (c *Client) Folders(ctx context.Context) ([]Folder, error) {
	var out []Folder
	index := map[string]int{}
	for offset := 0; offset < 500; {
		result, err := c.Call(ctx, "mail_list_folders", map[string]any{"offset": offset})
		if err != nil {
			return nil, err
		}
		page := objects(result, "folders", "items")
		for _, o := range page {
			if f, ok := parseFolder(o); ok {
				index[f.ID] = len(out)
				out = append(out, f)
			}
		}
		next := nextOffset(result)
		if len(page) == 0 || next <= offset {
			break
		}
		offset = next
	}
	for offset := 0; offset < 1000; {
		result, err := c.Call(ctx, "folders_list", map[string]any{"view": "message", "includeRemote": true, "limit": 50, "offset": offset})
		if err != nil {
			break
		}
		page := objects(result, "folders", "items")
		for _, o := range page {
			f, ok := parseFolder(o)
			if !ok {
				continue
			}
			if i, seen := index[f.ID]; seen {
				if out[i].ParentID == "" {
					out[i].ParentID = f.ParentID
				}
				continue
			}
			index[f.ID] = len(out)
			out = append(out, f)
		}
		next := nextOffset(result)
		if len(page) == 0 || next <= offset {
			break
		}
		offset = next
	}
	// Folders inside a shared mailbox belong to that mailbox's owner.
	owners := map[string]string{}
	for _, f := range out {
		if f.Owner != "" {
			if p, _, ok := strings.Cut(f.ID, ":"); ok {
				owners[p] = f.Owner
			}
		}
	}
	for i := range out {
		if p, _, ok := strings.Cut(out[i].ID, ":"); ok && out[i].Owner == "" {
			out[i].Owner = owners[p]
			out[i].Shared = true
		}
	}
	return out, nil
}

// InFolder lists messages in one folder, newest first, a page at a time.
// With subfolders, it covers the folder and every folder under it.
func (c *Client) InFolder(ctx context.Context, folderID, query string, subfolders bool, offset, limit int) ([]Found, int, error) {
	if !idPattern.MatchString(folderID) {
		return nil, 0, errors.New("invalid folder id")
	}
	args := map[string]any{"limit": limit, "offset": offset, "mode": "message"}
	if subfolders {
		q := `underid:"` + folderID + `"`
		if query != "" {
			q += " " + query
		}
		args["query"] = q
	} else {
		args["folderId"] = folderID
		if query != "" {
			args["query"] = query
		}
	}
	result, err := c.Call(ctx, "mail_search", args)
	if err != nil {
		return nil, 0, err
	}
	var out []Found
	for _, o := range objects(result, "messages", "results", "items", "hits") {
		id := firstString(o, "id", "messageId", "message_id", "msgId")
		if idPattern.MatchString(id) {
			out = append(out, Found{ID: id, Subject: firstString(o, "subject"), From: firstString(o, "from", "sender", "fromAddress"), Mailbox: firstString(o, "mailbox")})
		}
	}
	return out, nextOffset(result), nil
}

func nextOffset(v any) int {
	if o, ok := v.(map[string]any); ok {
		if n, ok := o["nextOffset"].(float64); ok {
			return int(n)
		}
	}
	return -1
}

// Part is one attachment as mail_get_message describes it.
type Part struct {
	Part, Name, Type, PictureID string
	Size                        int
}

// Message is mail_get_message's view of a message: its text and attachments.
type Message struct {
	Text          string
	TextTruncated bool
	AttachmentsID string // the id to pass to mail_get_attachment_text
	Attachments   []Part
}

// GetMessage reads a message's text and attachment list without marking it read.
func (c *Client) GetMessage(ctx context.Context, id string) (Message, error) {
	if !idPattern.MatchString(id) {
		return Message{}, errors.New("invalid message id")
	}
	result, err := c.Call(ctx, "mail_get_message", map[string]any{"id": id})
	if err != nil {
		return Message{}, err
	}
	o, _ := result.(map[string]any)
	if m, ok := o["message"].(map[string]any); ok {
		o = m
	}
	m := Message{Text: firstString(o, "bodyText", "body", "text", "content"), AttachmentsID: firstString(o, "attachmentsMessageId", "id")}
	if b, ok := o["truncated"].(bool); ok {
		m.TextTruncated = b
	} else if b, ok := o["bodyTruncated"].(bool); ok {
		m.TextTruncated = b
	}
	if m.AttachmentsID == "" {
		m.AttachmentsID = id
	}
	for _, a := range objects(o, "attachments", "parts") {
		p := Part{Part: firstString(a, "part", "partId", "partName"), Name: firstString(a, "filename", "name", "fileName"),
			Type: strings.ToLower(firstString(a, "contentType", "mimeType", "type", "ct")), PictureID: firstString(a, "pictureId")}
		if n, ok := a["size"].(float64); ok {
			p.Size = int(n)
		}
		m.Attachments = append(m.Attachments, p)
	}
	return m, nil
}

// AttachmentText reads a small text attachment (text, CSV, HTML, JSON up to
// 64 KB). ok is false when Bronkra only returned metadata.
func (c *Client) AttachmentText(ctx context.Context, messageID, part string) (text string, ok bool, err error) {
	result, err := c.Call(ctx, "mail_get_attachment_text", map[string]any{"id": messageID, "part": part})
	if err != nil {
		return "", false, err
	}
	o, _ := result.(map[string]any)
	if t, isText := result.(string); isText {
		return t, true, nil
	}
	text = firstString(o, "text", "content", "body")
	if b, isTrunc := o["truncated"].(bool); isTrunc && b {
		return text, false, nil
	}
	return text, text != "", nil
}

// Picture returns Bronkra's viewing copy of an image attachment. It may be
// resized or re-encoded, so it is not the original file.
func (c *Client) Picture(ctx context.Context, pictureID string) (Image, error) {
	_, images, err := c.call(ctx, "pictures_view", map[string]any{"pictureIds": []string{pictureID}})
	if err != nil {
		return Image{}, err
	}
	if len(images) == 0 || len(images[0].Data) == 0 {
		return Image{}, errors.New("Bronkra returned no picture")
	}
	return images[0], nil
}

// objects finds the list of result objects under one of the given keys, or
// the result itself when it is a list.
func objects(v any, keys ...string) []map[string]any {
	var list []any
	switch t := v.(type) {
	case []any:
		list = t
	case map[string]any:
		for _, k := range keys {
			if l, ok := t[k].([]any); ok {
				list = l
				break
			}
		}
		if list == nil {
			for _, inner := range t {
				if m, ok := inner.(map[string]any); ok {
					if found := objects(m, keys...); len(found) > 0 {
						return found
					}
				}
			}
		}
	}
	var out []map[string]any
	for _, item := range list {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func firstString(o map[string]any, keys ...string) string {
	for _, k := range keys {
		switch v := o[k].(type) {
		case string:
			if v != "" {
				return v
			}
		case float64:
			return strconv.FormatInt(int64(v), 10)
		case map[string]any:
			// Addresses are sometimes objects: {"address": "...", "name": "..."}.
			if s := firstString(v, "address", "email"); s != "" {
				return s
			}
		case []any:
			if len(v) > 0 {
				if s, ok := v[0].(string); ok {
					return s
				}
				if m, ok := v[0].(map[string]any); ok {
					if s := firstString(m, "address", "email"); s != "" {
						return s
					}
				}
			}
		}
	}
	return ""
}

func firstID(v any, keys ...string) string {
	switch t := v.(type) {
	case string:
		if idPattern.MatchString(t) {
			return t
		}
	case float64:
		return strconv.FormatInt(int64(t), 10)
	case map[string]any:
		if s := firstString(t, keys...); idPattern.MatchString(s) {
			return s
		}
		for _, k := range []string{"message", "sent", "result"} {
			if s := firstID(t[k], keys...); s != "" {
				return s
			}
		}
	}
	return ""
}
