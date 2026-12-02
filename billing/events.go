package billing

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	usagereporting "github.com/tinfoilsh/usage-reporting-go"
	usageclient "github.com/tinfoilsh/usage-reporting-go/client"
)

// Event represents a billing event with token usage. CachedPromptTokens is the
// subset of PromptTokens that the model served from its prompt cache; the
// uncached portion is derived downstream.
type Event struct {
	Timestamp          time.Time `json:"timestamp"`
	UserID             string    `json:"user_id"`
	Model              string    `json:"model"`
	PromptTokens       int       `json:"prompt_tokens"`
	CachedPromptTokens int       `json:"cached_prompt_tokens"`
	CompletionTokens   int       `json:"completion_tokens"`
	TotalTokens        int       `json:"total_tokens"`
	RequestID          string    `json:"request_id"`
	Enclave            string    `json:"enclave"`
	RequestPath        string    `json:"request_path"`
	Streaming          bool      `json:"streaming"`
	// APIKey goes only to the usage reporter. It is never JSON-encoded: the
	// billing log line is the JSON form, and no part of a key may reach a log.
	APIKey           string `json:"-"`
	CustomerRequests int64  `json:"customer_requests"`
}

// Collector ships billing events to the control plane via the usage reporter.
type Collector struct {
	reporter *usageclient.ReporterClient
	stopOnce sync.Once
}

// NewCollector creates a new billing event collector.
//
// Events are delivered to the signed usage-reports ingestion endpoint
// using the shared usage-reporting client.
func NewCollector(controlPlaneURL, reporterID, reporterSecret string) *Collector {
	endpoint := ""
	if controlPlaneURL != "" {
		endpoint = strings.TrimRight(controlPlaneURL, "/") + usagereporting.IngestionPath
	}

	c := &Collector{
		reporter: usageclient.New(usageclient.Config{
			Endpoint:   endpoint,
			ReporterID: reporterID,
			Secret:     reporterSecret,
		}),
	}
	return c
}

// Meters returns the token meters that AddEvent reports for e. The input
// meter falls back to the total when e has neither prompt nor completion
// tokens. The cached meter is at most the input meter, and 0 when AddEvent
// reports no cached meter. Signed receipts repeat these values.
func (e Event) Meters() (input, cachedInput, output int64) {
	input = int64(e.PromptTokens)
	output = int64(e.CompletionTokens)
	if input == 0 && output == 0 && e.TotalTokens > 0 {
		input = int64(e.TotalTokens)
	}
	cachedInput = int64(e.CachedPromptTokens)
	if cachedInput > input {
		cachedInput = input
	}
	if cachedInput < 0 {
		cachedInput = 0
	}
	return input, cachedInput, output
}

// AddEvent forwards a billing event to the usage reporter and writes a log
// line, without the API key, for local observability.
func (c *Collector) AddEvent(event Event) {
	eventJSON, err := json.Marshal(event)
	if err != nil {
		log.WithError(err).Error("Failed to marshal billing event")
		return
	}

	if c.reporter != nil {
		inputTokens, cachedInputTokens, outputTokens := event.Meters()
		meters := []usagereporting.Meter{
			{Name: usagereporting.MeterInputTokens, Quantity: inputTokens},
			{Name: usagereporting.MeterOutputTokens, Quantity: outputTokens},
		}
		if cachedInputTokens > 0 {
			meters = append(meters, usagereporting.Meter{
				Name:     usagereporting.MeterCachedInputTokens,
				Quantity: cachedInputTokens,
			})
		}

		c.reporter.AddEvent(usagereporting.Event{
			RequestID:  event.RequestID,
			OccurredAt: event.Timestamp,
			APIKey:     event.APIKey,
			Operation: usagereporting.Operation{
				Service: usagereporting.ServiceRouter,
				Name:    usagereporting.OperationRouterModelRequest,
			},
			CustomerRequests: event.CustomerRequests,
			Meters:           meters,
			Attributes: map[string]string{
				"model":     event.Model,
				"route":     event.RequestPath,
				"streaming": fmt.Sprintf("%t", event.Streaming),
				"enclave":   event.Enclave,
			},
		})
	}

	log.WithFields(log.Fields{
		"type": "billing_event",
		"data": string(eventJSON),
	}).Info("Billing event collected")
}

// Stop gracefully shuts down the collector
func (c *Collector) Stop() {
	c.stopOnce.Do(func() {
		if c.reporter != nil {
			c.reporter.Stop(context.Background())
		}
	})
}
