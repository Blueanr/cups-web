package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cups-web/internal/ipp"
	"cups-web/internal/store"
)

func TestAdminSettingsCUPSAuth(t *testing.T) {
	t.Setenv("CUPS_SOCKET_PATH", "")
	t.Setenv("CUPS_USER", "")
	t.Setenv("CUPS_PASSWORD", "")
	t.Cleanup(func() { ipp.SetBasicAuth("", "") })

	s, _ := scheduledTestStore(t)
	prevStore := appStore
	appStore = s
	t.Cleanup(func() { appStore = prevStore })

	// 1. Save username and password via PUT /api/admin/settings
	putReq := httptest.NewRequest(http.MethodPut, "/api/admin/settings", strings.NewReader(`{
		"cupsUsername": "  lpadmin  ",
		"cupsPassword": "my-secret-password"
	}`))
	putRec := httptest.NewRecorder()
	adminUpdateSettingsHandler(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT settings status=%d body=%s", putRec.Code, putRec.Body.String())
	}

	// 2. GET must return cupsUsername and cupsPasswordSet=true, and NEVER plaintext password
	getReq := httptest.NewRequest(http.MethodGet, "/api/admin/settings", nil)
	getRec := httptest.NewRecorder()
	adminGetSettingsHandler(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET settings status=%d body=%s", getRec.Code, getRec.Body.String())
	}
	if strings.Contains(getRec.Body.String(), "my-secret-password") {
		t.Fatalf("GET /api/admin/settings leaked plaintext password: %s", getRec.Body.String())
	}
	var got map[string]any
	if err := json.Unmarshal(getRec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["cupsUsername"] != "lpadmin" {
		t.Fatalf("cupsUsername = %v, want lpadmin", got["cupsUsername"])
	}
	if got["cupsPasswordSet"] != true {
		t.Fatalf("cupsPasswordSet = %v, want true", got["cupsPasswordSet"])
	}
	if _, hasPlain := got["cupsPassword"]; hasPlain {
		t.Fatalf("GET response must not contain cupsPassword field: %v", got)
	}

	// 3. Omitting or sending blank password preserves existing password
	putKeepReq := httptest.NewRequest(http.MethodPut, "/api/admin/settings", strings.NewReader(`{
		"cupsUsername": "lpadmin",
		"cupsPassword": ""
	}`))
	putKeepRec := httptest.NewRecorder()
	adminUpdateSettingsHandler(putKeepRec, putKeepReq)
	if putKeepRec.Code != http.StatusOK {
		t.Fatalf("PUT keep status=%d body=%s", putKeepRec.Code, putKeepRec.Body.String())
	}
	var storedPass string
	_ = s.WithTx(context.Background(), true, func(tx *sql.Tx) error {
		storedPass, _ = store.GetSettingString(context.Background(), tx, store.SettingCUPSPassword, "")
		return nil
	})
	if storedPass != "my-secret-password" {
		t.Fatalf("stored password changed unexpectedly to %q", storedPass)
	}

	// 4. clearCupsPassword=true clears password while preserving username
	putClearPassReq := httptest.NewRequest(http.MethodPut, "/api/admin/settings", strings.NewReader(`{
		"cupsUsername": "lpadmin",
		"clearCupsPassword": true
	}`))
	putClearPassRec := httptest.NewRecorder()
	adminUpdateSettingsHandler(putClearPassRec, putClearPassReq)
	if putClearPassRec.Code != http.StatusOK {
		t.Fatalf("PUT clear password status=%d body=%s", putClearPassRec.Code, putClearPassRec.Body.String())
	}
	getRec2 := httptest.NewRecorder()
	adminGetSettingsHandler(getRec2, httptest.NewRequest(http.MethodGet, "/api/admin/settings", nil))
	var got2 map[string]any
	if err := json.Unmarshal(getRec2.Body.Bytes(), &got2); err != nil {
		t.Fatal(err)
	}
	if got2["cupsUsername"] != "lpadmin" || got2["cupsPasswordSet"] != false {
		t.Fatalf("after clearCupsPassword got %v", got2)
	}

	// 5. Clearing username also clears password
	putReSetReq := httptest.NewRequest(http.MethodPut, "/api/admin/settings", strings.NewReader(`{
		"cupsUsername": "lpadmin",
		"cupsPassword": "temp-password"
	}`))
	adminUpdateSettingsHandler(httptest.NewRecorder(), putReSetReq)

	putClearUserReq := httptest.NewRequest(http.MethodPut, "/api/admin/settings", strings.NewReader(`{
		"cupsUsername": ""
	}`))
	putClearUserRec := httptest.NewRecorder()
	adminUpdateSettingsHandler(putClearUserRec, putClearUserReq)
	if putClearUserRec.Code != http.StatusOK {
		t.Fatalf("PUT clear user status=%d body=%s", putClearUserRec.Code, putClearUserRec.Body.String())
	}
	_ = s.WithTx(context.Background(), true, func(tx *sql.Tx) error {
		storedPass, _ = store.GetSettingString(context.Background(), tx, store.SettingCUPSPassword, "")
		return nil
	})
	if storedPass != "" {
		t.Fatalf("expected password to be cleared when username cleared, got %q", storedPass)
	}
}
