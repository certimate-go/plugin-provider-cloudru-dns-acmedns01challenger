package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/certimate-go/certimate/pkg/core"
	"github.com/certimate-go/certimate/pkg/core/accesschecker"
)

func probeAccess(ctx context.Context, access accessConfig) *core.AccessCheckResult {

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://auth.iam.cloud.ru/auth/system/openid/token", strings.NewReader((url.Values{"grant_type": {"access_key"}, "client_id": {string(access.KeyId)}, "client_secret": {string(access.Secret)}}).Encode()))
	if err != nil {
		return accesschecker.Finish(err, 0, "", nil)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	client := accesschecker.HTTPClient()
	response, err := client.Do(req)
	if err != nil {
		return accesschecker.Finish(err, 0, "", nil)
	}
	defer response.Body.Close()
	if response.StatusCode/100 != 2 {
		return accesschecker.CredentialVerdict(response.StatusCode, "", nil)
	}
	var body struct {
		Value string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&body); err != nil || !(body.Value != "") {
		return accesschecker.Inconclusive(core.AccessCheckReasonRemoteError, core.AccessCheckItemStatusPassed, nil)
	}
	query, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://console.cloud.ru/api/clouddns/v1/zones?"+(url.Values{"parentId": {string(access.ServiceInstanceId)}}).Encode(), nil)
	if err != nil {
		return accesschecker.Inconclusive(core.ErrAccessCheckConfigInvalid.Error(), core.AccessCheckItemStatusSkipped, nil)
	}
	query.Header.Set("Authorization", "Bearer "+body.Value)
	query.Header.Set("Accept", "application/json")
	zones, err := client.Do(query)
	if err != nil {
		return accesschecker.Finish(err, 0, "", nil)
	}
	defer zones.Body.Close()
	if zones.StatusCode/100 != 2 {
		return accesschecker.CredentialVerdict(zones.StatusCode, "", nil)
	}
	{
		var body struct {
			Value []json.RawMessage `json:"items"`
		}
		if err := json.NewDecoder(io.LimitReader(zones.Body, 1<<20)).Decode(&body); err != nil || !(body.Value != nil) {
			return accesschecker.Inconclusive(core.AccessCheckReasonRemoteError, core.AccessCheckItemStatusPassed, nil)
		}
	}
	return accesschecker.Passed(nil)
}
