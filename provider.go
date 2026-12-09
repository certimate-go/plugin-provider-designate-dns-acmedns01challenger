package main

import (
	"context"
	"encoding/json"
	"strconv"
	"time"

	"github.com/certimate-go/certimate/pkg/core"
	upstream "github.com/go-acme/lego/v5/providers/dns/designate"
)

const (
	providerType = "designate-dns"
	accessType   = "designate-dns"
)

type accessConfig struct {
	OsAuthUrl                     setting `json:"osAuthUrl"`
	OsUsername                    setting `json:"osUsername"`
	OsPassword                    setting `json:"osPassword"`
	OsUserId                      setting `json:"osUserId"`
	OsApplicationCredentialId     setting `json:"osApplicationCredentialId"`
	OsApplicationCredentialName   setting `json:"osApplicationCredentialName"`
	OsApplicationCredentialSecret setting `json:"osApplicationCredentialSecret"`
	OsProjectName                 setting `json:"osProjectName"`
	OsRegionName                  setting `json:"osRegionName"`
}

func (c accessConfig) validate() error {
	return nil
}

type providerConfig struct {
	dnsSettings
	OsProjectId  setting `json:"osProjectId"`
	OsTenantName setting `json:"osTenantName"`
	ZoneName     setting `json:"zoneName"`
}

func newChallenger(access accessConfig, opts providerConfig) (core.ACMEChallenger, error) {
	if err := access.validate(); err != nil {
		return nil, err
	}
	values := map[string]string{
		"OS_AUTH_URL":                      string(access.OsAuthUrl),
		"OS_USERNAME":                      string(access.OsUsername),
		"OS_PASSWORD":                      string(access.OsPassword),
		"OS_USER_ID":                       string(access.OsUserId),
		"OS_APPLICATION_CREDENTIAL_ID":     string(access.OsApplicationCredentialId),
		"OS_APPLICATION_CREDENTIAL_NAME":   string(access.OsApplicationCredentialName),
		"OS_APPLICATION_CREDENTIAL_SECRET": string(access.OsApplicationCredentialSecret),
		"OS_PROJECT_NAME":                  string(access.OsProjectName),
		"OS_REGION_NAME":                   string(access.OsRegionName),
		"OS_PROJECT_ID":                    string(opts.OsProjectId),
		"OS_TENANT_NAME":                   string(opts.OsTenantName),
		"DESIGNATE_ZONE_NAME":              string(opts.ZoneName),
	}
	if opts.TTL > 0 {
		values["DESIGNATE_TTL"] = strconv.Itoa(opts.TTL)
	}
	restore, err := withEnvironment(values)
	if err != nil {
		return nil, err
	}
	defer restore()
	return upstream.NewDNSProvider()
}

func (*server) RuntimeConfig(context.Context) (json.RawMessage, error) {
	defaults := upstream.NewDefaultConfig()
	return json.Marshal(map[string]any{
		"propagation_timeout_seconds":          defaults.PropagationTimeout / time.Second,
		"propagation_polling_interval_seconds": defaults.PollingInterval / time.Second,
		"sequential":                           false,
		"sequence_interval_seconds":            0,
	})
}
