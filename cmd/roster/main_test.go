package main

import (
	"bytes"
	"encoding/json"
	"testing"

	"linkport/internal/contract"
)

func TestRestoreOmitsPublisherIdentityForLegacyPortal(t *testing.T) {
	services := []contract.Service{{
		ID: "0123456789abcdef", Owner: "alice@example.test", Alias: "web", Port: 8080,
		Active: true, Online: true, PublisherDeviceID: "dev", PublisherDeviceName: "workstation",
	}}
	stripServiceRuntime(services)
	var legacy []struct {
		ID, Owner, Alias string
		Port             int
	}
	decoder := json.NewDecoder(bytes.NewReader(jsonBytes(services)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&legacy); err != nil || len(legacy) != 1 || legacy[0].Port != 8080 || legacy[0].Alias != "web" {
		t.Fatalf("legacy restore decoding failed: %v %+v", err, legacy)
	}
}
