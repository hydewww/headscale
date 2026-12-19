package integration

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/headscale/integration/dockertestutil"
	"github.com/juanfont/headscale/integration/hsic"
	"github.com/juanfont/headscale/integration/integrationutil"
	"github.com/juanfont/headscale/integration/tsic"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	dnsPodHost     = "dnspod.tencentcloudapi.com"
	dnsPodTestZone = "example.com"
	dnsPodTestTTL  = 600
	//nolint:gosmopolitan // DNSPod's default line in the mock API.
	dnsPodTestLine = "默认"
	// An ID different from the number of records or calls in the fixture.
	dnsPodRecordID = 173
)

func TestTailscaleCertDNSPod(t *testing.T) {
	IntegrationSkip(t)

	scenario, err := NewScenario(ScenarioSpec{
		NodesPerUser: 1,
		Users:        []string{"user1"},
		Versions:     []string{"head"},
	})
	require.NoError(t, err)

	defer scenario.ShutdownAssertNoPanics(t)

	suiteIP, err := suiteAddrIn(scenario.Networks()[0])
	require.NoError(t, err)

	zone := startUpdateDNS(t, nil, dnsPodTestTTL)
	directoryURL, pebbleCA, issuerRoot := startPebble(t, zone, suiteIP)
	api := &dnsPodAPI{zone: zone}
	proxyURL, dnsPodCA := startDNSPodProxy(t, suiteIP, api)

	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{
			tsic.WithCACert(pebbleCA),
			tsic.WithExtraCommands("export TS_DEBUG_ACME_DIRECTORY_URL=" + directoryURL),
		},
		hsic.WithTestName("certdnspod"),
		hsic.WithCACert(dnsPodCA),
		hsic.WithConfigEnv(map[string]string{
			"HTTPS_PROXY":                                 proxyURL,
			"HEADSCALE_DNS_BASE_DOMAIN":                   "tailnet." + dnsPodTestZone,
			"HEADSCALE_DNS_CERTIFICATES_ENABLED":          "true",
			"HEADSCALE_DNS_CERTIFICATES_ZONE":             dnsPodTestZone,
			"HEADSCALE_DNS_CHALLENGE_PROVIDER_NAME":       "dnspod",
			"HEADSCALE_DNS_CHALLENGE_PROVIDER_SECRET_ID":  "integration-id",
			"HEADSCALE_DNS_CHALLENGE_PROVIDER_SECRET_KEY": "integration-key",
			"HEADSCALE_DNS_CHALLENGE_PROPAGATION_TIMEOUT": "0s",
		}),
	)
	requireNoErrHeadscaleEnv(t, err)

	clients, err := scenario.ListTailscaleClients()
	requireNoErrListClients(t, err)
	require.Len(t, clients, 1)
	client := clients[0]

	fqdn, err := client.FQDN()
	require.NoError(t, err)

	fqdn = strings.TrimSuffix(fqdn, ".")

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		status, err := client.Status()
		if assert.NoError(c, err) {
			assert.Contains(c, status.CertDomains, fqdn)
		}
	}, 30*time.Second, 500*time.Millisecond, "node should be offered its certificate name")

	_, stderr, err := client.Execute(
		[]string{
			"tailscale", "cert", "--cert-file", "/tmp/cert.pem", "--key-file",
			"/tmp/key.pem", fqdn,
		},
		dockertestutil.ExecuteCommandTimeout(2*time.Minute),
	)
	require.NoError(t, err, "tailscale cert: %s", stderr)

	certPEM, err := client.ReadFile("/tmp/cert.pem")
	require.NoError(t, err)

	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(issuerRoot))
	leaf, intermediates := parseChain(t, certPEM)
	_, err = leaf.Verify(x509.VerifyOptions{
		DNSName:       fqdn,
		Roots:         roots,
		Intermediates: intermediates,
	})
	require.NoError(t, err)

	name := "_acme-challenge." + fqdn + "."

	zone.mu.Lock()
	assert.Positive(t, zone.answered[name], "Pebble received a TXT answer for the node")
	assert.Len(t, zone.txt[name], 1, "challenge survives until shutdown")
	assert.Empty(t, api.deleted)
	zone.mu.Unlock()

	headscale, err := scenario.Headscale()
	require.NoError(t, err)

	hs, ok := headscale.(*hsic.HeadscaleInContainer)
	require.True(t, ok)
	require.NoError(t, hs.SendInterrupt())
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		_, err := hs.PID()
		assert.ErrorIs(c, err, os.ErrNotExist)
	}, integrationutil.ScaledTimeout(10*time.Second), integrationutil.FastPoll, "Headscale should exit after cleanup")

	zone.mu.Lock()
	defer zone.mu.Unlock()

	assert.Equal(t, []uint64{dnsPodRecordID}, api.deleted)
	assert.Empty(t, zone.txt[name])
}

// dnsPodAPI adds an API entry point to the same zone Pebble queries.
type dnsPodAPI struct {
	zone *updateDNS
	// Guarded by zone.mu.
	created string
	deleted []uint64
}

func (a *dnsPodAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain, SubDomain, RecordType, RecordLine, Value string
		TTL                                              uint32
		RecordID                                         uint64 `json:"RecordId"`
	}
	if r.Method != http.MethodPost ||
		!strings.HasPrefix(
			r.Header.Get("Authorization"),
			"TC3-HMAC-SHA256 Credential=integration-id/",
		) ||
		json.NewDecoder(r.Body).Decode(&req) != nil || req.Domain != dnsPodTestZone {
		http.Error(w, "unexpected DNSPod request", http.StatusBadRequest)

		return
	}

	a.zone.mu.Lock()
	defer a.zone.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")

	switch r.Header.Get("X-TC-Action") {
	case "CreateRecord":
		if a.created != "" || req.RecordType != "TXT" ||
			req.RecordLine != dnsPodTestLine ||
			req.TTL != dnsPodTestTTL ||
			req.Value == "" {
			http.Error(w, "unexpected TXT record", http.StatusBadRequest)

			return
		}

		a.created = req.SubDomain + "." + req.Domain + "."
		a.zone.txt[a.created] = []string{req.Value}

		fmt.Fprintf(
			w,
			`{"Response":{"RecordId":%d,"RequestId":"create"}}`,
			dnsPodRecordID,
		)
	case "DeleteRecord":
		if req.RecordID != dnsPodRecordID || a.created == "" || len(a.deleted) != 0 {
			http.Error(w, "unexpected record ID", http.StatusBadRequest)

			return
		}

		a.deleted = append(a.deleted, req.RecordID)
		delete(a.zone.txt, a.created)
		fmt.Fprint(w, `{"Response":{"RequestId":"delete"}}`)
	default:
		http.Error(w, "unexpected DNSPod action", http.StatusBadRequest)
	}
}

// startDNSPodProxy tunnels only the DNSPod endpoint to a local HTTPS mock.
// Headscale still signs requests for DNSPod and verifies its hostname in TLS.
func startDNSPodProxy(
	t *testing.T,
	suiteIP string,
	handler http.Handler,
) (string, []byte) {
	t.Helper()

	cert, caPEM := selfSignedCert(t, dnsPodHost)
	api := httptest.NewUnstartedServer(handler)
	api.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}
	api.StartTLS()
	t.Cleanup(api.Close)

	listener, err := new(
		net.ListenConfig,
	).Listen(t.Context(), "tcp", net.JoinHostPort(suiteIP, "0"))
	require.NoError(t, err)

	proxy := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect || r.Host != dnsPodHost+":443" {
				http.Error(w, "unexpected proxy destination", http.StatusForbidden)

				return
			}

			upstream, err := new(
				net.Dialer,
			).DialContext(r.Context(), "tcp", api.Listener.Addr().String())
			if err != nil {
				http.Error(w, "DNSPod mock unavailable", http.StatusBadGateway)

				return
			}
			defer upstream.Close()

			client, buffer, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			defer client.Close()

			_, _ = buffer.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")

			err = buffer.Flush()
			if err != nil {
				return
			}

			go func() {
				defer upstream.Close()

				_, _ = io.Copy(upstream, buffer)
			}()

			_, _ = io.Copy(client, upstream)
		}),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() { _ = proxy.Serve(listener) }()

	t.Cleanup(func() { _ = proxy.Close() })

	return "http://" + listener.Addr().String(), caPEM
}
