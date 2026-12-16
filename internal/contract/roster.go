package contract

// Roster carries service definitions and single-use invitation verifiers only.
type Roster struct {
	Members     []User            `json:"members"`
	Services    []Service         `json:"services"`
	History     []string          `json:"history"`
	Invitations map[string]string `json:"invitations"`
}
