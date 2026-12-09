package main

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/certimate-go/certimate/pkg/core"
	"github.com/go-acme/lego/v5/platform/env"
	upstream "github.com/go-acme/lego/v5/providers/dns/cloudru"
)

const (
	providerType = "cloudru-dns"
	accessType   = "cloudru-dns"
)

type accessConfig struct {
	ServiceInstanceId setting `json:"serviceInstanceId"`
	KeyId             setting `json:"keyId"`
	Secret            setting `json:"secret"`
}

func (c accessConfig) validate() error {
	if c.ServiceInstanceId == "" {
		return fmt.Errorf("DNS access config requires %s", "serviceInstanceId")
	}
	if c.KeyId == "" {
		return fmt.Errorf("DNS access config requires %s", "keyId")
	}
	if c.Secret == "" {
		return fmt.Errorf("DNS access config requires %s", "secret")
	}
	return nil
}

type providerConfig struct {
	dnsSettings
	HttpTimeout setting `json:"httpTimeout"`
}

func newChallenger(access accessConfig, opts providerConfig) (core.ACMEChallenger, error) {
	if err := access.validate(); err != nil {
		return nil, err
	}
	config := upstream.NewDefaultConfig()
	config.ServiceInstanceID = string(access.ServiceInstanceId)
	config.KeyID = string(access.KeyId)
	config.Secret = string(access.Secret)
	config.HTTPClient.Timeout = 30 * time.Second
	if timeout, err := env.ParseSecond(string(opts.HttpTimeout)); err == nil {
		config.HTTPClient.Timeout = timeout
	}
	if opts.TTL > 0 {
		config.TTL = opts.TTL
	}
	return upstream.NewDNSProviderConfig(config)
}

func (*server) RuntimeConfig(context.Context) (json.RawMessage, error) {
	defaults := upstream.NewDefaultConfig()
	return json.Marshal(map[string]any{
		"propagation_timeout_seconds":          defaults.PropagationTimeout / time.Second,
		"propagation_polling_interval_seconds": defaults.PollingInterval / time.Second,
		"sequential":                           true,
		"sequence_interval_seconds":            defaults.SequenceInterval / time.Second,
	})
}
