package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/moby/moby/api/types/events"
	"github.com/moby/moby/client"
)

const (
	appName                 = "docker-watch"
	appVersion              = "1.0.0"
	defaultRestartWindow    = 5 * time.Minute
	defaultRestartThreshold = 3
	defaultAlertCooldown    = 10 * time.Minute
	webhookTimeout          = 10 * time.Second
	initialBackoff          = 1 * time.Second
	maxBackoff              = 30 * time.Second
)

// Config contains the settings loaded once at startup.
type Config struct {
	WebhookURL       string
	AlertFormat      string
	RestartWindow    time.Duration
	RestartThreshold int
	AlertCooldown    time.Duration
	ExcludeNames     map[string]struct{}
}

func loadConfig() (Config, error) {
	cfg := Config{
		WebhookURL:       strings.TrimSpace(os.Getenv("WEBHOOK_URL")),
		AlertFormat:      strings.ToLower(strings.TrimSpace(os.Getenv("ALERT_FORMAT"))),
		RestartWindow:    defaultRestartWindow,
		RestartThreshold: defaultRestartThreshold,
		AlertCooldown:    defaultAlertCooldown,
		ExcludeNames:     make(map[string]struct{}),
	}

	if cfg.WebhookURL == "" {
		return Config{}, errors.New("WEBHOOK_URL is required")
	}
	webhookURL, err := url.Parse(cfg.WebhookURL)
	if err != nil || webhookURL.Host == "" || (webhookURL.Scheme != "https" && webhookURL.Scheme != "http") {
		return Config{}, errors.New("WEBHOOK_URL must be a valid http:// or https:// URL")
	}

	if cfg.AlertFormat == "" {
		cfg.AlertFormat = "json"
	}
	if cfg.AlertFormat != "json" && cfg.AlertFormat != "slack" {
		return Config{}, fmt.Errorf("ALERT_FORMAT must be 'json' or 'slack', got %q", cfg.AlertFormat)
	}

	if value := strings.TrimSpace(os.Getenv("RESTART_WINDOW")); value != "" {
		duration, parseErr := time.ParseDuration(value)
		if parseErr != nil || duration <= 0 {
			return Config{}, fmt.Errorf("RESTART_WINDOW must be a positive duration, got %q", value)
		}
		cfg.RestartWindow = duration
	}

	if value := strings.TrimSpace(os.Getenv("RESTART_THRESHOLD")); value != "" {
		threshold, parseErr := strconv.Atoi(value)
		if parseErr != nil || threshold < 1 {
			return Config{}, fmt.Errorf("RESTART_THRESHOLD must be a positive integer, got %q", value)
		}
		cfg.RestartThreshold = threshold
	}

	if value := strings.TrimSpace(os.Getenv("ALERT_COOLDOWN")); value != "" {
		duration, parseErr := time.ParseDuration(value)
		if parseErr != nil || duration < 0 {
			return Config{}, fmt.Errorf("ALERT_COOLDOWN must be zero or a positive duration, got %q", value)
		}
		cfg.AlertCooldown = duration
	}

	for _, name := range strings.Split(os.Getenv("EXCLUDE_NAMES"), ",") {
		name = strings.TrimSpace(name)
		if name != "" {
			cfg.ExcludeNames[name] = struct{}{}
		}
	}

	return cfg, nil
}

// Alert is the JSON payload sent to the configured webhook.
type Alert struct {
	Type        string    `json:"type"`
	Container   string    `json:"container"`
	ContainerID string    `json:"container_id"`
	Host        string    `json:"host"`
	Message     string    `json:"message"`
	ExitCode    string    `json:"exit_code,omitempty"`
	Timestamp   time.Time `json:"timestamp"`
}

type webhookSender struct {
	url    string
	format string
	client *http.Client
}

func newWebhookSender(cfg Config) *webhookSender {
	return &webhookSender{
		url:    cfg.WebhookURL,
		format: cfg.AlertFormat,
		client: &http.Client{Timeout: webhookTimeout},
	}
}

func (s *webhookSender) send(ctx context.Context, alert Alert) error {
	var (
		body []byte
		err  error
	)

	if s.format == "slack" {
		body, err = json.Marshal(map[string]string{
			"text": fmt.Sprintf(":rotating_light: *%s* on `%s`\n%s", alert.Type, alert.Container, alert.Message),
		})
	} else {
		body, err = json.Marshal(alert)
	}
	if err != nil {
		return fmt.Errorf("encode webhook payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create webhook request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("send webhook request: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// watcher contains the state required for restart-loop detection and alert
// cooldowns. Docker events are processed serially by the stream loop.
type watcher struct {
	cli     *client.Client
	cfg     Config
	host    string
	webhook *webhookSender

	mu        sync.Mutex
	dies      map[string][]time.Time
	lastAlert map[string]time.Time
}

func newWatcher(cli *client.Client, cfg Config, host string) *watcher {
	return &watcher{
		cli:       cli,
		cfg:       cfg,
		host:      host,
		webhook:   newWebhookSender(cfg),
		dies:      make(map[string][]time.Time),
		lastAlert: make(map[string]time.Time),
	}
}

// stream subscribes to Docker Engine events. Cancelling ctx closes the
// subscription; any stream error is returned so run can reconnect.
func (w *watcher) stream(ctx context.Context) error {
	stream := w.cli.Events(ctx, client.EventsListOptions{})
	if stream.Messages == nil && stream.Err == nil {
		return errors.New("Docker returned an empty event stream")
	}

	log.Printf("watching Docker container events on host %q", w.host)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err, ok := <-stream.Err:
			if !ok {
				return errors.New("Docker event error channel closed")
			}
			if err != nil {
				return err
			}
		case event, ok := <-stream.Messages:
			if !ok {
				return errors.New("Docker event message channel closed")
			}
			w.handle(ctx, event)
		}
	}
}

func (w *watcher) handle(ctx context.Context, event events.Message) {
	// This watcher is specifically interested in container lifecycle events.
	if event.Type != events.ContainerEventType {
		return
	}

	name := event.Actor.Attributes["name"]
	if name == "" {
		name = shortID(event.Actor.ID)
	}
	if _, excluded := w.cfg.ExcludeNames[name]; excluded {
		return
	}

	action := string(event.Action)
	switch {
	case action == string(events.ActionDie):
		w.handleDie(ctx, event, name)
	case action == string(events.ActionOOM):
		w.raiseAlert(ctx, Alert{
			Type:        "oom_kill",
			Container:   name,
			ContainerID: event.Actor.ID,
			Host:        w.host,
			Message:     fmt.Sprintf("container %s emitted an out-of-memory event", name),
			Timestamp:   eventTime(event),
		})
	case strings.HasPrefix(action, string(events.ActionHealthStatus)):
		w.handleHealth(ctx, event, name)
	case action == "destroy":
		w.clearContainerState(event.Actor.ID)
	}
}

func (w *watcher) handleDie(ctx context.Context, event events.Message, name string) {
	id := event.Actor.ID
	attributes := event.Actor.Attributes
	exitCode := attributes["exitCode"]
	oomKilled := strings.EqualFold(attributes["oomKilled"], "true")

	count := w.recordDie(id, time.Now())

	// Docker may emit both an oom event and a die event for the same failure.
	// Both use the same alert type and therefore share one cooldown key.
	if oomKilled {
		w.raiseAlert(ctx, Alert{
			Type:        "oom_kill",
			Container:   name,
			ContainerID: id,
			Host:        w.host,
			ExitCode:    exitCode,
			Message:     fmt.Sprintf("container %s was OOM-killed (exit %s)", name, displayExitCode(exitCode)),
			Timestamp:   eventTime(event),
		})
	} else if isUnexpectedExit(exitCode) {
		w.raiseAlert(ctx, Alert{
			Type:        "unexpected_exit",
			Container:   name,
			ContainerID: id,
			Host:        w.host,
			ExitCode:    exitCode,
			Message:     fmt.Sprintf("container %s exited unexpectedly with code %s", name, displayExitCode(exitCode)),
			Timestamp:   eventTime(event),
		})
	}

	if count >= w.cfg.RestartThreshold {
		w.raiseAlert(ctx, Alert{
			Type:        "restart_loop",
			Container:   name,
			ContainerID: id,
			Host:        w.host,
			Message:     fmt.Sprintf("container %s stopped %d times within %s", name, count, w.cfg.RestartWindow),
			Timestamp:   eventTime(event),
		})
	}
}

func (w *watcher) handleHealth(ctx context.Context, event events.Message, name string) {
	status := strings.TrimSpace(event.Actor.Attributes["health_status"])
	if status == "" {
		// Docker health events use the action form "health_status: unhealthy".
		if _, after, found := strings.Cut(string(event.Action), ":"); found {
			status = strings.TrimSpace(after)
		}
	}
	if status != "unhealthy" {
		return
	}

	w.raiseAlert(ctx, Alert{
		Type:        "health_unhealthy",
		Container:   name,
		ContainerID: event.Actor.ID,
		Host:        w.host,
		Message:     fmt.Sprintf("container %s health check is failing", name),
		Timestamp:   eventTime(event),
	})
}

func (w *watcher) recordDie(containerID string, now time.Time) int {
	w.mu.Lock()
	defer w.mu.Unlock()

	cutoff := now.Add(-w.cfg.RestartWindow)
	recent := w.dies[containerID][:0]
	for _, timestamp := range w.dies[containerID] {
		if !timestamp.Before(cutoff) {
			recent = append(recent, timestamp)
		}
	}
	recent = append(recent, now)
	w.dies[containerID] = recent
	return len(recent)
}

func (w *watcher) clearContainerState(containerID string) {
	if containerID == "" {
		return
	}
	w.mu.Lock()
	delete(w.dies, containerID)
	prefix := containerID + ":"
	for key := range w.lastAlert {
		if strings.HasPrefix(key, prefix) {
			delete(w.lastAlert, key)
		}
	}
	w.mu.Unlock()
}

func (w *watcher) raiseAlert(ctx context.Context, alert Alert) {
	key := alert.ContainerID + ":" + alert.Type

	w.mu.Lock()
	lastSent, hasSent := w.lastAlert[key]
	if hasSent && w.cfg.AlertCooldown > 0 && time.Since(lastSent) < w.cfg.AlertCooldown {
		w.mu.Unlock()
		return
	}
	w.mu.Unlock()

	log.Printf("[%s] %s: %s", alert.Type, alert.Container, alert.Message)

	requestCtx, cancel := context.WithTimeout(ctx, webhookTimeout)
	defer cancel()
	if err := w.webhook.send(requestCtx, alert); err != nil {
		// Failed deliveries do not consume the cooldown; a later matching event
		// can retry the notification.
		log.Printf("webhook delivery failed for %s (%s): %v", alert.Container, alert.Type, err)
		return
	}

	w.mu.Lock()
	w.lastAlert[key] = time.Now()
	w.mu.Unlock()
}

func (w *watcher) run(ctx context.Context) {
	backoff := initialBackoff
	for ctx.Err() == nil {
		started := time.Now()
		err := w.stream(ctx)
		if ctx.Err() != nil {
			return
		}

		// A stream that ran for a while has recovered successfully; restart
		// reconnect delays from the initial value rather than carrying old backoff.
		if time.Since(started) >= time.Minute {
			backoff = initialBackoff
		}
		log.Printf("Docker event stream ended: %v; reconnecting in %s", err, backoff)

		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}

		if backoff < maxBackoff {
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
	}
}

func isUnexpectedExit(code string) bool {
	switch strings.TrimSpace(code) {
	case "", "0", "130", "143":
		return false
	default:
		return true
	}
}

func eventTime(event events.Message) time.Time {
	if event.TimeNano > 0 {
		return time.Unix(0, event.TimeNano).UTC()
	}
	if event.Time > 0 {
		return time.Unix(event.Time, 0).UTC()
	}
	return time.Now().UTC()
}

func displayExitCode(code string) string {
	if strings.TrimSpace(code) == "" {
		return "unknown"
	}
	return code
}

func shortID(id string) string {
	if id == "" {
		return "unknown-container"
	}
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)

	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("configuration error: %v", err)
	}

	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "unknown"
	}

	// FromEnv reads DOCKER_HOST and DOCKER_API_VERSION. API-version
	// negotiation is enabled by default in the current Moby client.
	cli, err := client.New(client.FromEnv)
	if err != nil {
		log.Fatalf("create Docker client: %v", err)
	}
	defer cli.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	log.Printf("starting %s %s on host %q", appName, appVersion, host)
	log.Printf("alert format=%s restart-window=%s restart-threshold=%d cooldown=%s", cfg.AlertFormat, cfg.RestartWindow, cfg.RestartThreshold, cfg.AlertCooldown)

	w := newWatcher(cli, cfg, host)
	w.run(ctx)
	log.Println("shutdown complete")
}
