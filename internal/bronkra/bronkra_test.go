package bronkra

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func fake(t *testing.T, h func(tool string, args map[string]any) any) *Client {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ctm_pat_testkey123" {
			w.WriteHeader(401)
			w.Write([]byte(`{"error":{"code":"invalid_token","message":"no"}}`))
			return
		}
		var args map[string]any
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &args)
		tool := strings.TrimPrefix(r.URL.Path, "/api/v1/tools/")
		json.NewEncoder(w).Encode(h(tool, args))
	}))
	t.Cleanup(srv.Close)
	c, err := New(Config{BaseURL: srv.URL + "/api/v1", AllowPrivate: true}, "ctm_pat_testkey123")
	if err != nil {
		t.Fatal(err)
	}
	c.http = srv.Client()
	return c
}

func TestReadOnlyGuard(t *testing.T) {
	c := fake(t, func(string, map[string]any) any { t.Fatal("a changing tool reached Bronkra"); return nil })
	for _, tool := range []string{"mail_send", "mail_action", "mail_delete", "mail_mark_folder_read", "folders_empty"} {
		if _, err := c.Call(context.Background(), tool, map[string]any{}); err == nil {
			t.Errorf("%s was allowed", tool)
		}
	}
}

func TestCheckScopes(t *testing.T) {
	if CheckScopes([]string{"read"}) != nil || CheckScopes([]string{"mail:read", "mail:send"}) != nil {
		t.Fatal("read keys refused")
	}
	for _, s := range [][]string{{"read", "write"}, {"mail:read", "mail:write"}, {"send"}, {}} {
		if CheckScopes(s) == nil {
			t.Errorf("%v accepted", s)
		}
	}
}

func TestFoldersMessagesPictures(t *testing.T) {
	img := []byte("\x89PNG fake image bytes")
	c := fake(t, func(tool string, args map[string]any) any {
		switch tool {
		case "mail_list_folders":
			if args["offset"].(float64) > 0 {
				return map[string]any{"result": map[string]any{"folders": []any{}}}
			}
			return map[string]any{"result": map[string]any{"folders": []any{
				map[string]any{"id": "2", "name": "Inbox", "path": "/Inbox", "total": 4},
				map[string]any{"id": "11111111-2222-3333-4444-555555555555:7", "name": "Abuse", "path": "/abuse (shared)", "ownerEmail": "abuse@corp.example"},
			}, "nextOffset": 2}}
		case "folders_list":
			if args["includeRemote"] != true || args["view"] != "message" {
				t.Errorf("folders_list args = %v", args)
			}
			if args["offset"].(float64) > 0 {
				return map[string]any{"result": map[string]any{"folders": []any{}}}
			}
			return map[string]any{"result": map[string]any{"folders": []any{
				map[string]any{"id": "2", "name": "Inbox", "path": "/Inbox", "parentId": "1"},
				map[string]any{"id": "11111111-2222-3333-4444-555555555555:9", "name": "Phishing", "path": "/abuse (shared)/Phishing", "parentId": "11111111-2222-3333-4444-555555555555:7"},
			}, "nextOffset": 2}}
		case "mail_search":
			if q, _ := args["query"].(string); strings.HasPrefix(q, "underid:") {
				if q != `underid:"11111111-2222-3333-4444-555555555555:7" after:11/30/2026` || args["folderId"] != nil {
					t.Errorf("subfolder search = %v", args)
				}
			} else if args["folderId"] != "2" {
				t.Errorf("folderId = %v", args["folderId"])
			}
			return map[string]any{"result": map[string]any{"messages": []any{map[string]any{"id": "101", "subject": "Hi", "from": map[string]any{"address": "a@b.example"}}}, "nextOffset": 50}}
		case "mail_get_message":
			return map[string]any{"result": map[string]any{"message": map[string]any{"bodyText": "Body", "attachmentsMessageId": "101",
				"attachments": []any{map[string]any{"part": "2", "filename": "shot.png", "contentType": "image/png", "size": 2000.0, "pictureId": "mail:101:2"}}}}}
		case "pictures_view":
			return map[string]any{"result": map[string]any{}, "images": []any{map[string]any{"mimeType": "image/png", "data": base64.StdEncoding.EncodeToString(img)}}}
		}
		return map[string]any{"result": nil}
	})
	ctx := context.Background()
	folders, err := c.Folders(ctx)
	if err != nil || len(folders) != 3 || folders[0].Path != "/Inbox" || folders[0].Total != 4 || folders[0].ParentID != "1" || !folders[1].Shared {
		t.Fatalf("folders = %+v, %v", folders, err)
	}
	// The folder inside the shared mailbox is listed, owned by that mailbox.
	if f := folders[2]; f.Name != "Phishing" || !f.Shared || f.Owner != "abuse@corp.example" {
		t.Fatalf("shared subfolder = %+v", f)
	}
	if _, _, err := c.InFolder(ctx, "11111111-2222-3333-4444-555555555555:7", "after:11/30/2026", true, 0, 50); err != nil {
		t.Fatal(err)
	}
	found, next, err := c.InFolder(ctx, "2", "after:11/30/2026", false, 0, 50)
	if err != nil || len(found) != 1 || found[0].From != "a@b.example" || next != 50 {
		t.Fatalf("found = %+v next=%d err=%v", found, next, err)
	}
	m, err := c.GetMessage(ctx, "101")
	if err != nil || m.Text != "Body" || len(m.Attachments) != 1 || m.Attachments[0].PictureID != "mail:101:2" || m.Attachments[0].Type != "image/png" {
		t.Fatalf("message = %+v, %v", m, err)
	}
	pic, err := c.Picture(ctx, "mail:101:2")
	if err != nil || string(pic.Data) != string(img) {
		t.Fatalf("picture = %q, %v", pic.Data, err)
	}
}

func TestNormalizeRefusesPrivateUnlessTrusted(t *testing.T) {
	if _, err := Normalize(Config{BaseURL: "https://10.1.2.3/api/v1"}); err == nil {
		t.Fatal("private address accepted without the trusted flag")
	}
	if _, err := Normalize(Config{BaseURL: "http://bronkra.corporatetools.com/api/v1"}); err == nil {
		t.Fatal("plain http accepted")
	}
	if c, err := Normalize(Config{}); err != nil || c.BaseURL != DefaultBaseURL {
		t.Fatalf("default = %v %v", c, err)
	}
}
