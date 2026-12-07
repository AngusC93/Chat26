package admin

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"xmppd/internal/muc"
)

// Rooms is the group chat service as the admin API sees it.
type Rooms interface {
	Hosts() []string
	RoomInfos() []muc.Info
	RoomInfo(jid string) (muc.Info, bool)
	DestroyRoom(jid, reason string) bool
	KickOccupant(jid, nick, reason string) bool
}

type roomSummary struct {
	JID         string `json:"jid"`
	Name        string `json:"name"`
	Subject     string `json:"subject"`
	Occupants   int    `json:"occupants"`
	Public      bool   `json:"public"`
	Persistent  bool   `json:"persistent"`
	MembersOnly bool   `json:"members_only"`
	HasPassword bool   `json:"has_password"`
	Created     string `json:"created"`
}

type roomsResponse struct {
	Enabled bool          `json:"enabled"`
	Hosts   []string      `json:"hosts"`
	Rooms   []roomSummary `json:"rooms"`
}

func (s *Server) listRooms(w http.ResponseWriter, r *http.Request, p *Principal) error {
	resp := roomsResponse{Enabled: s.Config.Load().MUC.Enabled, Hosts: []string{}, Rooms: []roomSummary{}}
	if s.Rooms != nil {
		resp.Hosts = s.Rooms.Hosts()
		for _, in := range s.Rooms.RoomInfos() {
			resp.Rooms = append(resp.Rooms, roomSummary{JID: in.JID, Name: in.Config.Name, Subject: in.Subject,
				Occupants: len(in.Occupants), Public: in.Config.Public, Persistent: in.Config.Persistent,
				MembersOnly: in.Config.MembersOnly, HasPassword: in.HasPassword, Created: in.Created})
		}
	}
	writeJSON(w, http.StatusOK, resp)
	return nil
}

var errNoRoom = &apiError{Status: http.StatusNotFound, Title: "No such room", Detail: "it may have closed when its last occupant left"}

func (s *Server) getRoom(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if s.Rooms == nil {
		return errNoRoom
	}
	in, ok := s.Rooms.RoomInfo(r.PathValue("jid"))
	if !ok {
		return errNoRoom
	}
	writeJSON(w, http.StatusOK, in)
	return nil
}

// readReason reads an optional {"reason": "..."} body.
func readReason(r *http.Request) (string, error) {
	var body struct {
		Reason string `json:"reason"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 4<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil && err != io.EOF {
		return "", &apiError{Status: http.StatusBadRequest, Title: "Invalid request body", Detail: err.Error()}
	}
	reason := strings.TrimSpace(body.Reason)
	if len(reason) > 500 {
		return "", errBadRequest("reason is longer than 500 characters")
	}
	return reason, nil
}

// destroyRoom closes a room for good, telling its occupants.
func (s *Server) destroyRoom(w http.ResponseWriter, r *http.Request, p *Principal) error {
	reason, err := readReason(r)
	if err != nil {
		return err
	}
	room := r.PathValue("jid")
	if s.Rooms == nil || !s.Rooms.DestroyRoom(room, reason) {
		return errNoRoom
	}
	_ = s.audit.Record(r.Context(), p.actor(), "muc.destroy", room, map[string]any{"reason": reason})
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// kickOccupant removes one occupant; they may rejoin.
func (s *Server) kickOccupant(w http.ResponseWriter, r *http.Request, p *Principal) error {
	reason, err := readReason(r)
	if err != nil {
		return err
	}
	room, nick := r.PathValue("jid"), r.PathValue("nick")
	if s.Rooms == nil || !s.Rooms.KickOccupant(room, nick, reason) {
		return &apiError{Status: http.StatusNotFound, Title: "No such occupant", Detail: "they may already have left"}
	}
	_ = s.audit.Record(r.Context(), p.actor(), "muc.kick", room, map[string]any{"nick": nick, "reason": reason})
	w.WriteHeader(http.StatusNoContent)
	return nil
}
