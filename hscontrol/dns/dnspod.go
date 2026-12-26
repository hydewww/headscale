package dns

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/libdns/libdns"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/profile"
	dnspod "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/dnspod/v20210323"
)

const (
	// The DNSPod free plan requires a TTL of at least 600 seconds.
	dnsPodMinTTL = 10 * time.Minute
	//nolint:gosmopolitan // DNSPod calls its default line 默认.
	dnsPodDefaultLine = "默认"
)

var (
	errDNSPodRecordType = errors.New("DNSPod challenge records must be TXT")
	errDNSPodRecordID   = errors.New("DNSPod record ID is missing")
	errDNSPodResponse   = errors.New("DNSPod response is missing")
)

type dnsPod struct {
	SecretID  string `json:"secret_id"`
	SecretKey string `json:"secret_key"`

	client func() (*dnspod.Client, error)
}

func newDNSPod() *dnsPod {
	p := new(dnsPod)
	p.client = sync.OnceValues(func() (*dnspod.Client, error) {
		return dnspod.NewClient(
			common.NewCredential(p.SecretID, p.SecretKey),
			"", // DNSPod is a global API.
			profile.NewClientProfile(),
		)
	})

	return p
}

func (p *dnsPod) AppendRecords(
	ctx context.Context,
	zone string,
	records []libdns.Record,
) ([]libdns.Record, error) {
	client, err := p.client()
	if err != nil {
		return nil, fmt.Errorf("initializing DNSPod: %w", err)
	}

	appended := make([]libdns.Record, 0, len(records))
	for _, record := range records {
		rr := record.RR()
		if rr.Type != "TXT" {
			return appended, errDNSPodRecordType
		}

		ttl := max(rr.TTL, dnsPodMinTTL).Truncate(time.Second)
		req := dnspod.NewCreateRecordRequest()
		req.Domain = new(strings.TrimSuffix(zone, "."))
		req.SubDomain = new(rr.Name)
		req.RecordType = new(rr.Type)
		req.RecordLine = new(dnsPodDefaultLine)
		req.Value = new(rr.Data)
		//nolint:gosec // The minimum TTL above keeps this conversion positive.
		req.TTL = new(uint64(ttl / time.Second))

		resp, err := client.CreateRecordWithContext(ctx, req)
		if err != nil {
			return appended, fmt.Errorf("DNSPod CreateRecord: %w", err)
		}

		if resp.Response == nil {
			return appended, fmt.Errorf("DNSPod CreateRecord: %w", errDNSPodResponse)
		}

		if resp.Response.RecordId == nil || *resp.Response.RecordId == 0 {
			var requestID string
			if resp.Response.RequestId != nil {
				requestID = *resp.Response.RequestId
			}

			return appended, fmt.Errorf(
				"DNSPod CreateRecord: %w (request ID %q)",
				errDNSPodRecordID,
				requestID,
			)
		}

		appended = append(appended, libdns.TXT{
			Name:         rr.Name,
			TTL:          ttl,
			Text:         rr.Data,
			ProviderData: *resp.Response.RecordId,
		})
	}

	return appended, nil
}

func (p *dnsPod) DeleteRecords(
	ctx context.Context,
	zone string,
	records []libdns.Record,
) ([]libdns.Record, error) {
	client, err := p.client()
	if err != nil {
		return nil, fmt.Errorf("initializing DNSPod: %w", err)
	}

	deleted := make([]libdns.Record, 0, len(records))
	for _, record := range records {
		txt, ok := record.(libdns.TXT)
		if !ok {
			return deleted, errDNSPodRecordType
		}

		id, ok := txt.ProviderData.(uint64)
		if !ok || id == 0 {
			return deleted, errDNSPodRecordID
		}

		req := dnspod.NewDeleteRecordRequest()
		req.Domain = new(strings.TrimSuffix(zone, "."))
		req.RecordId = new(id)

		resp, err := client.DeleteRecordWithContext(ctx, req)
		if err != nil {
			return deleted, fmt.Errorf("DNSPod DeleteRecord: %w", err)
		}

		if resp.Response == nil {
			return deleted, fmt.Errorf("DNSPod DeleteRecord: %w", errDNSPodResponse)
		}

		deleted = append(deleted, record)
	}

	return deleted, nil
}
