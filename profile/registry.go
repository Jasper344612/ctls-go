package profile

import (
	"fmt"
	"regexp"
	"slices"
	"sync"
)

type Profile struct {
	ID       string
	Client   *TLSClientProfile
	Server   *TLSServerProfile
	H2Client *H2ClientProfile
}

func (p Profile) Clone() Profile {
	return Profile{
		ID: p.ID, Client: p.Client.Clone(), Server: p.Server.Clone(),
		H2Client: p.H2Client.Clone(),
	}
}

// Registry is safe for concurrent use. Its zero value is ready to use.
type Registry struct {
	mu       sync.RWMutex
	profiles map[string]Profile
}

var profileID = regexp.MustCompile(`^[a-z][a-z0-9-]*/[a-z0-9]+([._-][a-z0-9]+)*$`)

func (r *Registry) Register(p Profile) error {
	if !profileID.MatchString(p.ID) || (p.Client == nil && p.Server == nil && p.H2Client == nil) {
		return fmt.Errorf("profile: invalid profile %q", p.ID)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.profiles[p.ID]; exists {
		return fmt.Errorf("profile: %q is already registered", p.ID)
	}
	if r.profiles == nil {
		r.profiles = make(map[string]Profile)
	}
	r.profiles[p.ID] = p.Clone()
	return nil
}

func (r *Registry) Get(id string) (Profile, bool) {
	r.mu.RLock()
	p, ok := r.profiles[id]
	r.mu.RUnlock()
	return p.Clone(), ok
}

// List returns profile IDs in lexicographic order.
func (r *Registry) List() []string {
	r.mu.RLock()
	ids := make([]string, 0, len(r.profiles))
	for id := range r.profiles {
		ids = append(ids, id)
	}
	r.mu.RUnlock()
	slices.Sort(ids)
	return ids
}

var registry Registry

// Register adds a profile to the default registry. Import a family package to
// register that family's built-in profiles.
func Register(p Profile) error      { return registry.Register(p) }
func Get(id string) (Profile, bool) { return registry.Get(id) }
func List() []string                { return registry.List() }
