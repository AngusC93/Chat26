package muc

import (
	"context"
	"sync"
	"time"
)

// Config is a room's configuration (muc#roomconfig).
type Config struct {
	Name          string `json:"name"`
	Description   string `json:"description"`
	Public        bool   `json:"public"`
	Persistent    bool   `json:"persistent"`
	MembersOnly   bool   `json:"members_only"`
	Moderated     bool   `json:"moderated"`
	Password      string `json:"password,omitempty"`
	WhoIs         string `json:"whois"` // "moderators" or "anyone": who sees real JIDs
	MaxOccupants  int    `json:"max_occupants"`
	AllowInvites  bool   `json:"allow_invites"`  // occupants, not only admins, may invite
	ChangeSubject bool   `json:"change_subject"` // participants, not only moderators, may set the subject
	AllowPM       string `json:"allow_pm"`       // "anyone", "participants", "moderators" or "none"
	HistoryLength int    `json:"history_length"`
}

// Stored is a persistent room as saved.
type Stored struct {
	JID          string
	Config       Config
	Affiliations map[string]string // bare JID -> owner|admin|member|outcast
	Subject      string
	SubjectFrom  string // nick
	Secret       []byte // salt for occupant ids (XEP-0421)
	Created      time.Time
}

// Store persists rooms.
type Store interface {
	All(ctx context.Context) ([]Stored, error)
	Save(ctx context.Context, r Stored) error
	Delete(ctx context.Context, jid string) error
}

// Memory is an in-memory Store for tests.
type Memory struct {
	mu sync.Mutex
	m  map[string]Stored
}

func NewMemory() *Memory { return &Memory{m: map[string]Stored{}} }

func (m *Memory) All(context.Context) ([]Stored, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Stored, 0, len(m.m))
	for _, r := range m.m {
		out = append(out, r)
	}
	return out, nil
}

func (m *Memory) Save(_ context.Context, r Stored) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.m[r.JID] = r
	return nil
}

func (m *Memory) Delete(_ context.Context, jid string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.m, jid)
	return nil
}
