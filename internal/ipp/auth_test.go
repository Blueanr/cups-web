package ipp

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	goipp "github.com/OpenPrinting/goipp"
)

func encodeBasicAuthHeader(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func TestBasicAuthAllOperations(t *testing.T) {
	t.Setenv("CUPS_SOCKET_PATH", "")
	t.Setenv("CUPS_USER", "")
	t.Setenv("CUPS_PASSWORD", "")
	t.Cleanup(func() { SetBasicAuth("", "") })

	const wantUser = "printer_user"
	const wantPass = "s3cr3t!pass"

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != wantUser || pass != wantPass {
			w.Header().Set("WWW-Authenticate", `Basic realm="CUPS"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}

		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, ".ppd") {
			w.Header().Set("Content-Type", "application/vnd.cups-ppd")
			_, _ = w.Write([]byte("*PPD-Adobe: \"4.3\"\n*PageSize A4/A4: \"\"\n*PaperDimension A4: \"595.28 841.89\"\n"))
			return
		}

		var req goipp.Message
		if err := req.Decode(r.Body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		rsp := goipp.NewResponse(goipp.DefaultVersion, goipp.StatusOk, req.RequestID)
		switch req.Code {
		case goipp.Code(goipp.OpCupsGetPrinters):
			rsp.Groups = goipp.Groups{
				{
					Tag: goipp.TagPrinterGroup,
					Attrs: goipp.Attributes{
						goipp.MakeAttribute("printer-name", goipp.TagName, goipp.String("P1108")),
						goipp.MakeAttribute("printer-info", goipp.TagText, goipp.String("HP LaserJet P1108")),
					},
				},
			}
		case goipp.Code(goipp.OpGetPrinterAttributes):
			rsp.Printer.Add(goipp.MakeAttribute("printer-name", goipp.TagName, goipp.String("P1108")))
			rsp.Printer.Add(goipp.MakeAttribute("printer-state", goipp.TagEnum, goipp.Integer(3)))
		case goipp.Code(goipp.OpPrintJob):
			rsp.Job.Add(goipp.MakeAttribute("job-id", goipp.TagInteger, goipp.Integer(42)))
		case goipp.Code(goipp.OpCancelJob):
			// StatusOk is enough
		default:
			http.Error(w, "unexpected op", http.StatusBadRequest)
			return
		}

		w.Header().Set("Content-Type", goipp.ContentType)
		payload, err := rsp.EncodeBytes()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	hostOnly := strings.TrimPrefix(srv.URL, "http://")
	t.Setenv("CUPS_HOST", hostOnly)
	printerURI := srv.URL + "/printers/P1108"

	// Without credentials, requests should fail with 401.
	SetBasicAuth("", "")
	if _, err := GetPrinterAttributes(printerURI); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401 without auth, got %v", err)
	}

	// With runtime credentials, all CUPS operations succeed.
	SetBasicAuth(wantUser, wantPass)

	printers, err := ListPrinters(hostOnly)
	if err != nil {
		t.Fatalf("ListPrinters: %v", err)
	}
	if len(printers) != 1 || printers[0].Name != "P1108" {
		t.Fatalf("unexpected printers: %+v", printers)
	}

	info, err := GetPrinterAttributes(printerURI)
	if err != nil {
		t.Fatalf("GetPrinterAttributes: %v", err)
	}
	if info.Name != "P1108" {
		t.Fatalf("unexpected info: %+v", info)
	}

	jobID, err := SendPrintJob(printerURI, bytes.NewBufferString("%PDF-1.4\n"), "application/pdf", "alice", "test.pdf", PrintJobOptions{})
	if err != nil {
		t.Fatalf("SendPrintJob: %v", err)
	}
	if jobID != "42" {
		t.Fatalf("jobID = %q, want 42", jobID)
	}

	if err := CancelJob(printerURI, 42, "alice"); err != nil {
		t.Fatalf("CancelJob: %v", err)
	}

	opts, err := GetPrinterOptions(context.Background(), printerURI, true)
	if err != nil {
		t.Fatalf("GetPrinterOptions: %v", err)
	}
	if opts.Source != "ppd" || len(opts.PaperSizes) != 1 || opts.PaperSizes[0].Value != "A4" {
		t.Fatalf("unexpected options: %+v", opts)
	}
}

func TestBasicAuthEnvFallbackAndRuntimeOverride(t *testing.T) {
	t.Setenv("CUPS_SOCKET_PATH", "")
	t.Setenv("CUPS_USER", "envuser")
	t.Setenv("CUPS_PASSWORD", "envpass")
	t.Cleanup(func() { SetBasicAuth("", "") })

	SetBasicAuth("", "")
	u, p, ok := cupsBasicAuth()
	if !ok || u != "envuser" || p != "envpass" {
		t.Fatalf("env fallback got (%q, %q, %v)", u, p, ok)
	}

	SetBasicAuth("  uiuser  ", "uipass")
	u, p, ok = cupsBasicAuth()
	if !ok || u != "uiuser" || p != "uipass" {
		t.Fatalf("runtime override got (%q, %q, %v)", u, p, ok)
	}

	SetBasicAuth("   ", "")
	u, p, ok = cupsBasicAuth()
	if !ok || u != "envuser" || p != "envpass" {
		t.Fatalf("after clear should fall back to env, got (%q, %q, %v)", u, p, ok)
	}
}

func TestBasicAuthHostGuard(t *testing.T) {
	t.Setenv("CUPS_SOCKET_PATH", "")
	t.Setenv("CUPS_USER", "")
	t.Setenv("CUPS_PASSWORD", "")
	t.Cleanup(func() { SetBasicAuth("", "") })

	var sawAuth []string
	otherSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = append(sawAuth, r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
	}))
	defer otherSrv.Close()

	// Point CUPS_HOST at a different host than otherSrv.
	t.Setenv("CUPS_HOST", "cups.internal.example:631")
	SetBasicAuth("lpadmin", "secret")

	client, err := newSafeClient(dialTimeout)
	if err != nil {
		t.Fatalf("newSafeClient: %v", err)
	}
	resp, err := client.Get(otherSrv.URL + "/printers/P2055dn")
	if err != nil {
		t.Fatalf("client.Get: %v", err)
	}
	resp.Body.Close()

	if len(sawAuth) != 1 || sawAuth[0] != "" {
		t.Fatalf("expected no Authorization header on unrelated host, got %q", sawAuth)
	}

	// Matching host receives Basic Auth header.
	t.Setenv("CUPS_HOST", strings.TrimPrefix(otherSrv.URL, "http://"))
	client2, err := newSafeClient(dialTimeout)
	if err != nil {
		t.Fatalf("newSafeClient: %v", err)
	}
	resp2, err := client2.Get(otherSrv.URL + "/printers/P2055dn")
	if err != nil {
		t.Fatalf("client2.Get: %v", err)
	}
	resp2.Body.Close()

	if len(sawAuth) != 2 || sawAuth[1] != encodeBasicAuthHeader("lpadmin", "secret") {
		t.Fatalf("expected Basic Auth on matching host, got %q", sawAuth)
	}
}
