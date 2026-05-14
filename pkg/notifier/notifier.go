// Copyright © 2026 cert-watcher Authors
// SPDX-License-Identifier: MIT

// Package notifier implements multi-channel alert delivery (Email, Webhook, Slack, etc.).
package notifier

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/smtp"
	"strings"
	"time"

	"cert-watcher/pkg/config"
	"cert-watcher/pkg/models"
)

// Notifier is the interface implemented by all notification backends.
type Notifier interface {
	// Name returns the notifier's type name (e.g. "email", "slack").
	Name() string
	// Send delivers a check result to the configured channel.
	// It returns an error if delivery failed.
	Send(result models.CheckResult) error
}

// LoadAll creates Notifier instances for every enabled notification channel in cfg.
func LoadAll(cfg *config.Config) []Notifier {
	var notifiers []Notifier

	for _, n := range cfg.Notifiers {
		if !n.Enabled {
			continue
		}
		switch n.Type {
		case "email":
			if n.SMTP != nil {
				notifiers = append(notifiers, &EmailNotifier{
					SMTP:       n.SMTP,
					Recipients: n.Recipients,
				})
			}
		case "webhook":
			if n.WebhookURL != "" {
				notifiers = append(notifiers, &WebhookNotifier{
					URL:     n.WebhookURL,
					Method:  n.Method,
					Headers: n.Headers,
				})
			}
		case "slack":
			if n.Slack != nil && n.Slack.WebhookURL != "" {
				notifiers = append(notifiers, &SlackNotifier{
					WebhookURL: n.Slack.WebhookURL,
					Channel:    n.Slack.Channel,
					BotName:    n.Slack.BotName,
				})
			}
		case "telegram":
			if n.Telegram != nil && n.Telegram.BotToken != "" {
				notifiers = append(notifiers, &TelegramNotifier{
					BotToken:   n.Telegram.BotToken,
					ChatID:     n.Telegram.ChatID,
					ParseMode:  n.Telegram.ParseMode,
				})
			}
		case "wecom":
			if n.Wecom != nil && n.Wecom.WebhookURL != "" {
				notifiers = append(notifiers, &WecomNotifier{
					WebhookURL: n.Wecom.WebhookURL,
					AgentID:    n.Wecom.AgentID,
				})
			}
		}
	}

	return notifiers
}

// ─────────────────────────────────────────────────────────────────────────────
// Email notifier
// ─────────────────────────────────────────────────────────────────────────────

// EmailNotifier sends alerts via SMTP email.
type EmailNotifier struct {
	SMTP       *config.SMTPConfig
	Recipients []string
}

// Name implements Notifier.
func (e *EmailNotifier) Name() string { return "email" }

// Send formats the check result as an email and sends it via SMTP.
func (e *EmailNotifier) Send(result models.CheckResult) error {
	subject := fmt.Sprintf("[cert-watcher] Certificate alert for %s:%d", result.Host, result.Port)
	body := e.formatBody(result)

	msg := fmt.Sprintf(
		"From: %s\r\n"+
			"To: %s\r\n"+
			"Subject: %s\r\n"+
			"Content-Type: text/plain; charset=utf-8\r\n"+
			"\r\n"+
			"%s",
		e.SMTP.From,
		strings.Join(e.Recipients, ","),
		subject,
		body,
	)

	addr := fmt.Sprintf("%s:%d", e.SMTP.Host, e.SMTP.Port)
	auth := smtp.PlainAuth("", e.SMTP.Username, e.SMTP.Password, e.SMTP.Host)

	if err := smtp.SendMail(addr, auth, e.SMTP.From, e.Recipients, []byte(msg)); err != nil {
		return fmt.Errorf("smtp send: %w", err)
	}
	return nil
}

func (e *EmailNotifier) formatBody(result models.CheckResult) string {
	status := result.Status()
	if result.Error != nil {
		return fmt.Sprintf(
			"Certificate check failed for %s:%d\n\nError: %v\n\nChecked at: %s",
			result.Host, result.Port, result.Error, result.CheckedAt.Format(time.RFC3339),
		)
	}
	return fmt.Sprintf(
		"Certificate Status Report\n\n"+
			"Host: %s:%d\n"+
			"Subject: %s\n"+
			"Issuer: %s\n"+
			"Valid From: %s\n"+
			"Expires: %s (%d days)\n"+
			"Health Score: %d/100\n"+
			"Status: %s\n"+
			"Checked at: %s",
		result.Host, result.Port,
		result.Subject,
		result.Issuer,
		result.NotBefore.Format("2006-01-02"),
		result.NotAfter.Format("2006-01-02"),
		result.DaysUntilExpiry,
		result.HealthScore(),
		status,
		result.CheckedAt.Format(time.RFC3339),
	)
}

// ─────────────────────────────────────────────────────────────────────────────
// Webhook notifier
// ─────────────────────────────────────────────────────────────────────────────

// WebhookNotifier sends alerts as JSON POST to an arbitrary HTTP endpoint.
type WebhookNotifier struct {
	URL     string
	Method  string
	Headers map[string]string
}

// Name implements Notifier.
func (w *WebhookNotifier) Name() string { return "webhook" }

// Send POSTs the check result as JSON to the configured webhook URL.
func (w *WebhookNotifier) Send(result models.CheckResult) error {
	body, _ := json.Marshal(map[string]interface{}{
		"host":              result.Host,
		"port":              result.Port,
		"subject":           result.Subject,
		"issuer":            result.Issuer,
		"not_after":         result.NotAfter.Format(time.RFC3339),
		"days_until_expiry": result.DaysUntilExpiry,
		"health_score":      result.HealthScore(),
		"status":            result.Status(),
		"error":             nil,
		"checked_at":         result.CheckedAt.Format(time.RFC3339),
	})

	method := w.Method
	if method == "" {
		method = "POST"
	}

	req, err := http.NewRequest(method, w.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range w.Headers {
		req.Header.Set(k, v)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("webhook request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// ─────────────────────────────────────────────────────────────────────────────
// Slack notifier
// ─────────────────────────────────────────────────────────────────────────────

// SlackNotifier sends formatted Slack messages via Incoming Webhooks.
type SlackNotifier struct {
	WebhookURL string
	Channel    string
	BotName    string
}

// Name implements Notifier.
func (s *SlackNotifier) Name() string { return "slack" }

// Send posts a formatted Slack message to the configured webhook.
func (s *SlackNotifier) Send(result models.CheckResult) error {
	color := "#36a64f" // green = healthy
	if result.DaysUntilExpiry <= 7 {
		color = "#ff0000" // red = critical
	} else if result.DaysUntilExpiry <= 30 {
		color = "#ff9900" // orange = warning
	}

	alertText := "✅ Certificate OK"
	if result.Error != nil {
		alertText = "❌ Check Failed"
	} else if result.DaysUntilExpiry <= 30 {
		alertText = fmt.Sprintf("⚠️ Expires in %d days", result.DaysUntilExpiry)
	}

	payload := map[string]interface{}{
		"channel": s.Channel,
		"username": s.BotName,
		"attachments": []map[string]interface{}{
			{
				"color": color,
				"title": fmt.Sprintf("%s — %s:%d", alertText, result.Host, result.Port),
				"fields": []map[string]interface{}{
					{"title": "Subject", "value": result.Subject, "short": true},
					{"title": "Issuer", "value": result.Issuer, "short": true},
					{"title": "Expires", "value": result.NotAfter.Format("2006-01-02"), "short": true},
					{"title": "Days Left", "value": fmt.Sprintf("%d", result.DaysUntilExpiry), "short": true},
					{"title": "Health Score", "value": fmt.Sprintf("%d/100", result.HealthScore()), "short": true},
				},
				"footer": "cert-watcher",
				"ts":     result.CheckedAt.Unix(),
			},
		},
	}

	body, _ := json.Marshal(payload)
	req, _ := http.NewRequest("POST", s.WebhookURL, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("slack webhook: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return fmt.Errorf("slack returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// ─────────────────────────────────────────────────────────────────────────────
// Telegram notifier
// ─────────────────────────────────────────────────────────────────────────────

// TelegramNotifier sends messages via the Telegram Bot API.
type TelegramNotifier struct {
	BotToken   string
	ChatID     string
	ParseMode  string
}

// Name implements Notifier.
func (t *TelegramNotifier) Name() string { return "telegram" }

// Send posts a message via the Telegram Bot API.
func (t *TelegramNotifier) Send(result models.CheckResult) error {
	text := t.formatMessage(result)

	payload := map[string]string{
		"chat_id":    t.ChatID,
		"text":       text,
		"parse_mode": t.ParseMode,
	}
	body, _ := json.Marshal(payload)

	url := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", t.BotToken)
	req, _ := http.NewRequest("POST", url, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("telegram request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return fmt.Errorf("telegram returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (t *TelegramNotifier) formatMessage(result models.CheckResult) string {
	status := result.Status()
	return fmt.Sprintf(
		"🔔 *cert-watcher Alert*\n\n"+
			"*Host:* `%s:%d`\n"+
			"*Subject:* %s\n"+
			"*Issuer:* %s\n"+
			"*Expires:* %s\n"+
			"*Days Left:* %d\n"+
			"*Health:* %d/100\n"+
			"*Status:* %s",
		result.Host, result.Port,
		result.Subject,
		result.Issuer,
		result.NotAfter.Format("2006-01-02"),
		result.DaysUntilExpiry,
		result.HealthScore(),
		status,
	)
}

// ─────────────────────────────────────────────────────────────────────────────
// WeCom (企业微信) notifier
// ─────────────────────────────────────────────────────────────────────────────

// WecomNotifier sends messages via the WeChat Work (企业微信) webhook.
type WecomNotifier struct {
	WebhookURL string
	AgentID    string
}

// Name implements Notifier.
func (w *WecomNotifier) Name() string { return "wecom" }

// Send posts a message to the WeCom webhook.
func (w *WecomNotifier) Send(result models.CheckResult) error {
	msg := map[string]interface{}{
		"msgtype": "markdown",
		"markdown": map[string]string{
			"content": fmt.Sprintf(
				"## 🔔 cert-watcher 证书告警\n"+
					"**主机:** %s:%d\n"+
					"**证书主体:** %s\n"+
					"**颁发者:** %s\n"+
					"**到期时间:** %s\n"+
					"**剩余天数:** %d\n"+
					"**健康度:** %d/100\n"+
					"**状态:** %s",
				result.Host, result.Port,
				result.Subject,
				result.Issuer,
				result.NotAfter.Format("2006-01-02"),
				result.DaysUntilExpiry,
				result.HealthScore(),
				result.Status(),
			),
		},
	}

	body, _ := json.Marshal(msg)
	req, _ := http.NewRequest("POST", w.WebhookURL, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("wecom webhook: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return fmt.Errorf("wecom returned HTTP %d", resp.StatusCode)
	}
	return nil
}