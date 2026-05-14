// Copyright © 2026 cert-watcher Authors
// SPDX-License-Identifier: MIT

// Package config handles loading, parsing, and validating YAML configuration files.
package config

import (
	"fmt"
	"os"
	"regexp"

	"gopkg.in/yaml.v3"
)

// Config is the root configuration structure.
type Config struct {
	App      AppConfig      `yaml:"app"`
	Monitor  MonitorConfig  `yaml:"monitor"`
	Notifiers []NotifierCfg  `yaml:"notifiers"`
	Targets  []TargetCfg    `yaml:"targets"`
}

// AppConfig controls general application behavior (logging, DB path, etc.).
type AppConfig struct {
	LogLevel string `yaml:"log_level"` // debug, info, warn, error
	LogFile  string `yaml:"log_file"`
	DBPath   string `yaml:"db_path"`
}

// MonitorConfig controls monitoring behavior.
type MonitorConfig struct {
	Timeout  string `yaml:"timeout"`  // duration string e.g. "10s"
	Interval string `yaml:"interval"` // duration string e.g. "24h"
	Workers  int    `yaml:"workers"`
}

// NotifierCfg describes a single notification channel.
type NotifierCfg struct {
	Type    string          `yaml:"type"` // email, webhook, slack, telegram, wecom
	Enabled bool            `yaml:"enabled"`
	Recipients []string     `yaml:"recipients,omitempty"`
	WebhookURL string       `yaml:"webhook_url,omitempty"`
	Method   string         `yaml:"method,omitempty"`
	Headers  map[string]string `yaml:"headers,omitempty"`
	SMTP     *SMTPConfig    `yaml:"smtp,omitempty"`
	Slack    *SlackConfig   `yaml:"slack,omitempty"`
	Telegram *TelegramConfig `yaml:"telegram,omitempty"`
	Wecom    *WecomConfig   `yaml:"wecom,omitempty"`
}

// SMTPConfig holds SMTP server settings.
type SMTPConfig struct {
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	From     string `yaml:"from"`
	UseTLS   bool   `yaml:"use_tls"`
}

// SlackConfig holds Slack webhook settings.
type SlackConfig struct {
	WebhookURL string `yaml:"webhook_url"`
	Channel    string `yaml:"channel"`
	BotName     string `yaml:"bot_name"`
}

// TelegramConfig holds Telegram bot settings.
type TelegramConfig struct {
	BotToken  string `yaml:"bot_token"`
	ChatID    string `yaml:"chat_id"`
	ParseMode string `yaml:"parse_mode"`
}

// WecomConfig holds WeChat Work (企业微信) webhook settings.
type WecomConfig struct {
	WebhookURL string `yaml:"webhook_url"`
	AgentID    string `yaml:"agent_id"`
}

// TargetCfg describes a single host:port to monitor.
type TargetCfg struct {
	Host        string   `yaml:"host"`
	Port        int      `yaml:"port"`
	AlertBefore int      `yaml:"alert_before"` // days before expiry to alert
	Tags        []string `yaml:"tags,omitempty"`
	Timeout     string   `yaml:"timeout,omitempty"`
}

// Load reads and parses the YAML configuration file at the given path.
// If the file does not exist, it returns a default Config with no error.
// For missing required fields, it returns an error.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &Config{}, nil
		}
		return nil, fmt.Errorf("read config file: %w", err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config YAML: %w", err)
	}

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}

	return &cfg, nil
}

// Validate checks the configuration for consistency and required fields.
// Currently it checks that notifier types are known and that target addresses
// look syntactically valid.
func (c *Config) Validate() error {
	validNotifierTypes := map[string]bool{
		"email": true, "webhook": true, "slack": true,
		"telegram": true, "wecom": true,
	}

	for i, n := range c.Notifiers {
		if !validNotifierTypes[n.Type] {
			return fmt.Errorf("notifier[%d]: unknown type %q", i, n.Type)
		}
	}

	hostRegex := regexp.MustCompile(`^[a-zA-Z0-9.\-]+$`)
	for i, t := range c.Targets {
		if t.Host == "" {
			return fmt.Errorf("target[%d]: host cannot be empty", i)
		}
		if t.Port <= 0 || t.Port > 65535 {
			return fmt.Errorf("target[%d]: port %d out of range", i, t.Port)
		}
		if !hostRegex.MatchString(t.Host) {
			return fmt.Errorf("target[%d]: host %q contains invalid characters", i, t.Host)
		}
	}

	return nil
}

// Getenv returns the environment variable value or a default.
func Getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// LoadEnv overrides config values with environment variables when set.
// This lets users override config file values without editing the file.
func (c *Config) LoadEnv() {
	if v := os.Getenv("CERT_WATCHER_LOG_LEVEL"); v != "" {
		c.App.LogLevel = v
	}
	if v := os.Getenv("CERT_WATCHER_DB_PATH"); v != "" {
		c.App.DBPath = v
	}
	if v := os.Getenv("CERT_WATCHER_CONFIG"); v != "" {
		// Can't reload config here; just a marker that the env var is consulted
	}
	if v := os.Getenv("CERT_WATCHER_NOTIFY_EMAIL"); v != "" {
		// Propagate to first email notifier's recipients
		for i := range c.Notifiers {
			if c.Notifiers[i].Type == "email" {
				c.Notifiers[i].Recipients = append(c.Notifiers[i].Recipients, v)
			}
		}
	}
	if v := os.Getenv("CERT_WATCHER_SMTP_HOST"); v != "" {
		for i := range c.Notifiers {
			if c.Notifiers[i].SMTP != nil {
				c.Notifiers[i].SMTP.Host = v
			}
		}
	}
	if v := os.Getenv("CERT_WATCHER_WEBHOOK_URL"); v != "" {
		for i := range c.Notifiers {
			if c.Notifiers[i].Type == "webhook" {
				c.Notifiers[i].WebhookURL = v
			}
		}
	}
}