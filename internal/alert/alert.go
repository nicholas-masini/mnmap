package alert

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/nicholas-masini/mnmap/internal/diff"
)

// Payload is the JSON body sent to the webhook.
type Payload struct {
	ScanID    string       `json:"scan_id"`
	Timestamp string       `json:"timestamp"`
	Summary   diff.Summary `json:"summary"`
	Changes   []diff.Change `json:"changes"`
}

// SendWebhook POSTs the diff changes to the given URL.
// Returns nil if URL is empty or there are no changes.
func SendWebhook(url string, scanID string, d *diff.Result) error {
	if url == "" || !d.HasChanges() {
		return nil
	}

	payload := Payload{
		ScanID:    scanID,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Summary:   d.Summary,
		Changes:   d.Changes,
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshaling webhook payload: %w", err)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("sending webhook: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}

	return nil
}
