package googlechatclient

import (
	"bytes"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
)

func TestSetRedactMessageLogsParsing(t *testing.T) {
	var nilClient *Client
	nilClient.SetRedactMessageLogs("all")

	var buf bytes.Buffer

	c := New(Credentials{})
	c.rootLogger.SetOutput(&buf)
	c.rootLogger.SetLevel(logrus.WarnLevel)

	cases := []struct {
		in      string
		want    int32
		wantWrn bool
	}{
		{"", redactLevelOff, false},
		{"off", redactLevelOff, false},
		{"false", redactLevelOff, false},
		{"content", redactLevelContent, false},
		{"true", redactLevelContent, false},
		{"users", redactLevelUsers, false},
		{"all", redactLevelAll, false},
		{"unknown", redactLevelAll, true},
	}

	for _, tc := range cases {
		buf.Reset()
		c.SetRedactMessageLogs(tc.in)

		if got := c.redactLevel(); got != tc.want {
			t.Fatalf("SetRedactMessageLogs(%q) = %d, want %d", tc.in, got, tc.want)
		}

		hasWarn := strings.Contains(buf.String(), "Failed to parse specified redact-message-logs level")
		if hasWarn != tc.wantWrn {
			t.Fatalf("SetRedactMessageLogs(%q): warn=%v, want %v", tc.in, hasWarn, tc.wantWrn)
		}
	}
}

func TestLogAccountIdentityAndUploadMetadataRedaction(t *testing.T) {
	const (
		email    = "alice.private@example.com"
		orgName  = "Acme Secret Org"
		fileName = "confidential-q4-plan.pdf"
	)

	var buf bytes.Buffer

	c := New(Credentials{})
	c.rootLogger.SetOutput(&buf)
	c.rootLogger.SetLevel(logrus.TraceLevel)

	// Email PII redacted starting at "content".
	c.User = &User{ID: "12345", Email: email}

	c.SetRedactMessageLogs("off")
	c.logAccountIdentity()
	c.traceUploadMetadata(fileName, []byte{0x08, 0x01})

	if !strings.Contains(buf.String(), email) || !strings.Contains(buf.String(), fileName) {
		t.Fatalf("off level should retain email and filename:\n%s", buf.String())
	}

	buf.Reset()
	c.SetRedactMessageLogs("content")
	c.logAccountIdentity()
	c.traceUploadMetadata(fileName, []byte{0x08, 0x01})

	out := buf.String()
	if strings.Contains(out, email) || strings.Contains(out, fileName) {
		t.Fatalf("content level leaked email or filename:\n%s", out)
	}

	if !strings.Contains(out, "id: 12345") || !strings.Contains(out, "[redacted,") {
		t.Fatalf("content level should retain opaque ID and redaction marker:\n%s", out)
	}

	// OrganizationName retained at "users", redacted at "all".
	c.User = &User{ID: "12345", OrganizationName: orgName, OrganizationID: "org-9"}

	buf.Reset()
	c.SetRedactMessageLogs("users")
	c.logAccountIdentity()

	if !strings.Contains(buf.String(), orgName) {
		t.Fatalf("users level should preserve organization name:\n%s", buf.String())
	}

	buf.Reset()
	c.SetRedactMessageLogs("all")
	c.logAccountIdentity()

	if strings.Contains(buf.String(), orgName) || !strings.Contains(buf.String(), "id: org-9") {
		t.Fatalf("all level should redact organization name while keeping org ID:\n%s", buf.String())
	}
}

func TestAPILogTransportRedactsErrors(t *testing.T) {
	var apiBuf bytes.Buffer

	c := New(Credentials{})
	c.rootAPILogger.SetOutput(&apiBuf)
	c.SetLogAPICalls("warn")
	c.SetRedactMessageLogs("content")

	tr := newAPILogTransport(gchatRoundTripFunc(func(_ *http.Request) (*http.Response, error) {
		return nil, errors.New("upstream-proxy-detail-secret")
	}), c.apiLogger, &c.apiStats)
	tr.redactLogs = &c.redactLogs

	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://chat.google.com/api/create_topic", nil)

	resp, _ := tr.RoundTrip(req)
	if resp != nil && resp.Body != nil {
		resp.Body.Close()
	}

	if strings.Contains(apiBuf.String(), "upstream-proxy-detail-secret") || !strings.Contains(apiBuf.String(), "[redacted,") {
		t.Fatalf("apiLogTransport did not redact error:\n%s", apiBuf.String())
	}
}

type gchatRoundTripFunc func(*http.Request) (*http.Response, error)

func (f gchatRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}
