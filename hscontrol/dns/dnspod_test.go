package dns

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/libdns/libdns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/profile"
	dnspod "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/dnspod/v20210323"
)

func dnsPodWithAPI(t *testing.T, handler http.HandlerFunc) *dnsPod {
	t.Helper()

	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	p := newDNSPod()
	p.SecretID = "test-id"
	p.SecretKey = "test-key"
	client, err := p.client()
	require.NoError(t, err)

	cfg := profile.NewClientProfile()
	cfg.HttpProfile.Scheme = "HTTP"
	cfg.HttpProfile.Endpoint = srv.Listener.Addr().String()
	client.WithProfile(cfg)

	return p
}

func TestDNSPodRecords(t *testing.T) {
	t.Parallel()

	const (
		zone     = "hydewww.cn."
		relative = "_acme-challenge.rex-mbp.tailnet"
	)

	var (
		mu     sync.Mutex
		nextID uint64 = 20
	)

	records := map[uint64]string{8: "operator-owned"}
	p := dnsPodWithAPI(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		assert.Equal(t, http.MethodPost, r.Method)
		assert.True(t, strings.HasPrefix(
			r.Header.Get("Authorization"),
			"TC3-HMAC-SHA256 Credential=test-id/",
		))
		assert.Equal(t, "2021-03-23", r.Header.Get("X-TC-Version"))

		switch r.Header.Get("X-TC-Action") {
		case "CreateRecord":
			var req dnspod.CreateRecordRequest
			if !assert.NoError(t, json.NewDecoder(r.Body).Decode(&req)) {
				return
			}

			assert.Equal(t, "hydewww.cn", *req.Domain)
			assert.Equal(t, relative, *req.SubDomain)
			assert.Equal(t, "TXT", *req.RecordType)
			assert.Equal(t, dnsPodDefaultLine, *req.RecordLine)
			assert.GreaterOrEqual(t, *req.TTL, uint64(600))

			nextID++
			records[nextID] = *req.Value
			fmt.Fprintf(w, `{"Response":{"RecordId":%d,"RequestId":"create"}}`, nextID)
		case "DeleteRecord":
			var req dnspod.DeleteRecordRequest
			if !assert.NoError(t, json.NewDecoder(r.Body).Decode(&req)) {
				return
			}

			assert.Equal(t, "hydewww.cn", *req.Domain)
			assert.Equal(t, uint64(21), *req.RecordId)
			delete(records, *req.RecordId)
			fmt.Fprint(w, `{"Response":{"RequestId":"delete"}}`)
		default:
			t.Errorf("unexpected action %q", r.Header.Get("X-TC-Action"))
			http.Error(w, "unexpected action", http.StatusBadRequest)
		}
	})

	// Headscale passes the provider a name relative to the configured zone.
	name := libdns.RelativeName(relative+"."+zone, zone)
	appended, err := p.AppendRecords(t.Context(), zone, []libdns.Record{
		libdns.TXT{Name: name, TTL: ChallengeTTL, Text: "first"},
		libdns.TXT{Name: name, TTL: 2 * dnsPodMinTTL, Text: "second"},
	})
	require.NoError(t, err)
	require.Len(t, appended, 2)
	assert.Equal(t, dnsPodMinTTL, appended[0].RR().TTL)
	assert.Equal(t, 2*dnsPodMinTTL, appended[1].RR().TTL)

	_, err = p.DeleteRecords(t.Context(), zone, []libdns.Record{
		libdns.TXT{Name: name, TTL: dnsPodMinTTL, Text: "first"},
	})
	require.ErrorIs(t, err, errDNSPodRecordID)

	deleted, err := p.DeleteRecords(t.Context(), zone, appended[:1])
	require.NoError(t, err)
	assert.Equal(t, appended[:1], deleted)

	mu.Lock()
	defer mu.Unlock()

	assert.Equal(t, map[uint64]string{8: "operator-owned", 22: "second"}, records)
}

func TestDNSPodAPIErrors(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name, action, body, code, message, requestID string
	}{
		{
			name:      "create refused",
			action:    "CreateRecord",
			body:      `{"Response":{"Error":{"Code":"UnauthorizedOperation","Message":"permission denied"},"RequestId":"create-denied"}}`,
			code:      "UnauthorizedOperation",
			message:   "permission denied",
			requestID: "create-denied",
		},
		{
			name:      "delete business error in HTTP 200",
			action:    "DeleteRecord",
			body:      `{"Response":{"Error":{"Code":"FailedOperation","Message":"record is locked"},"RequestId":"delete-failed"}}`,
			code:      "FailedOperation",
			message:   "record is locked",
			requestID: "delete-failed",
		},
		{
			name:      "missing record ID",
			action:    "CreateRecord",
			body:      `{"Response":{"RequestId":"create-no-id"}}`,
			code:      errDNSPodRecordID.Error(),
			requestID: "create-no-id",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			p := dnsPodWithAPI(t, func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, test.action, r.Header.Get("X-TC-Action"))
				fmt.Fprint(w, test.body)
			})
			records := []libdns.Record{
				libdns.TXT{
					Name:         "_acme-challenge",
					Text:         "value",
					ProviderData: uint64(5),
				},
			}

			call := p.AppendRecords
			if test.action == "DeleteRecord" {
				call = p.DeleteRecords
			}

			got, err := call(t.Context(), "example.com.", records)
			require.ErrorContains(t, err, test.code)
			require.ErrorContains(t, err, test.message)
			require.ErrorContains(t, err, test.requestID)
			assert.Empty(t, got)
		})
	}
}

func TestDNSPodRequestContext(t *testing.T) {
	t.Parallel()

	started := make(chan struct{})
	p := dnsPodWithAPI(t, func(w http.ResponseWriter, r *http.Request) {
		var req dnspod.CreateRecordRequest
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&req))

		if req.Value != nil && *req.Value == "cancel" {
			close(started)
		}

		select {
		case <-r.Context().Done():
		case <-t.Context().Done():
		}
	})

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	done := make(chan error, 1)

	go func() {
		_, err := p.AppendRecords(ctx, "example.com.", []libdns.Record{
			libdns.TXT{Name: "_acme-challenge", Text: "cancel"},
		})
		done <- err
	}()

	select {
	case <-started:
		cancel()
	case err := <-done:
		t.Fatalf("DNSPod request failed before reaching the mock: %v", err)
	}

	require.ErrorIs(t, <-done, context.Canceled)

	deadline, stop := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer stop()

	_, err := p.AppendRecords(deadline, "example.com.", []libdns.Record{
		libdns.TXT{Name: "_acme-challenge", Text: "timeout"},
	})
	require.ErrorIs(t, err, context.DeadlineExceeded)
}
