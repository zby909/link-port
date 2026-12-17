package main

import (
	"testing"

	"linkport/internal/contract"
)

func TestDefaultPortalURLValid(t *testing.T) {
	got, err := contract.ValidatePortalURL(portalURL, false)
	if err != nil {
		t.Fatalf("default portalURL %q invalid: %v", portalURL, err)
	}
	if got == "" {
		t.Fatal("normalized default portalURL is empty")
	}
}
