package dataplane

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"sync"
	"time"

	nft "github.com/google/nftables"
	nl "github.com/vishvananda/netlink"
	"github.com/yitso/localhost53/internal/config"
	"github.com/yitso/localhost53/internal/fakeip"
	"golang.org/x/sys/unix"
)

type Journal struct {
	Owner     string
	Installed bool
	Updated   time.Time
	Config    *config.Config
	Bindings  fakeip.State
	Health    map[string]Health
	Error     string
}

func (j Journal) metric() int { v, _ := strconv.ParseUint(j.Owner[:6], 16, 32); return int(v) + 1000 }
func Read(dir string) (Journal, error) {
	var j Journal
	data, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		return j, err
	}
	if err = json.Unmarshal(data, &j); err != nil {
		return j, err
	}
	if _, err := hex.DecodeString(j.Owner); err != nil || len(j.Owner) != 24 || j.Config == nil {
		return j, errors.New("invalid ownership journal")
	}
	return j, nil
}

type Kernel struct {
	mu      sync.Mutex
	dir     string
	lock    *os.File
	j       Journal
	targets map[string]config.Egress
}

func Open(dir string) (*Kernel, error) {
	if !filepath.IsAbs(dir) {
		return nil, errors.New("state-dir must be absolute")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || fi.Mode().Perm()&0077 != 0 {
		return nil, errors.New("require private state directory (0700)")
	}
	f, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("state locked: %w", err)
	}
	j, err := Read(dir)
	if err != nil && !os.IsNotExist(err) {
		f.Close()
		return nil, err
	}
	return &Kernel{dir: dir, lock: f, j: j}, nil
}

func (k *Kernel) Close() { k.lock.Close() }
func (k *Kernel) save(j Journal) error {
	j.Updated = time.Now()
	f, err := os.CreateTemp(k.dir, ".journal-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(j)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), filepath.Join(k.dir, "state.json")); err != nil {
		return err
	}
	d, err := os.Open(k.dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (k *Kernel) Record(err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.j.Error = err.Error()
	_ = k.save(k.j)
}

func sameResources(a, b *config.Config) bool {
	return reflect.DeepEqual(a.Server, b.Server) && reflect.DeepEqual(a.Egress, b.Egress) && a.DNS.VIP == b.DNS.VIP && reflect.DeepEqual(a.Exclude, b.Exclude)
}

func (k *Kernel) Start(c *config.Config) (state fakeip.State, result error) {
	j := k.j
	if j.Config != nil && j.Config.DNS.VIP.Enabled && j.Config.DNS.VIP.Mode == "" {
		j.Config.DNS.VIP.Mode = "lan"
	}
	if j.Config != nil && !sameResources(j.Config, c) {
		if j.Installed || len(j.Bindings.Leases) > 0 {
			return fakeip.State{}, errors.New("incompatible resources: drain leases and clean up before changing LAN, pool or egresses")
		}
		j = Journal{}
	}
	old := ""
	if j.Installed {
		old = j.Owner
	}
	if j.Owner == "" {
		var token [12]byte
		if _, err := rand.Read(token[:]); err != nil {
			return fakeip.State{}, err
		}
		j.Owner = hex.EncodeToString(token[:])
	}
	if _, err := ownedTable(new(nft.Conn), old); err != nil {
		return fakeip.State{}, err
	}
	lan, missing, err := host(c, old)
	if err != nil {
		return fakeip.State{}, err
	}
	for _, e := range c.Egress {
		if _, _, err := inspect(c.Server, e, j.metric(), j.Installed); err != nil {
			return fakeip.State{}, err
		}
	}
	probe := missing
	if j.Installed && c.DNS.VIP.LAN() {
		probe = nil
		for ip := c.DNS.VIP.Start; c.DNS.VIP.Contains(ip); ip = ip.Next() {
			probe = append(probe, ip)
		}
	}
	if err := probeARP(lan, probe); err != nil {
		if j.Installed {
			err = errors.Join(err, k.Cleanup())
		}
		return fakeip.State{}, err
	}
	if !c.Gateway.Enabled || c.DNS.VIP.Enabled || !c.DNS.Enabled {
		j.Bindings.Seen = nil
	}
	j.Config = c
	j.Installed = true
	j.Error = ""
	if err := k.save(j); err != nil {
		return fakeip.State{}, err
	}
	k.j = j
	defer func() {
		if result != nil {
			result = errors.Join(result, k.Cleanup())
		}
	}()
	// Start with a closed classifier, including during crash recovery.
	if err := rules(c, j.Bindings, j.Owner, nil); err != nil {
		return fakeip.State{}, fmt.Errorf("initial nftables transaction: %w", err)
	}
	if err := attach(lan, missing, alias(c.Server, j.Owner)); err != nil {
		return fakeip.State{}, err
	}
	if err := k.Refresh(); err != nil {
		return fakeip.State{}, err
	}
	return j.Bindings, nil
}

func targets(c *config.Config, health map[string]Health) map[string]config.Egress {
	all := map[string]config.Egress{}
	live := map[string]config.Egress{}
	for _, e := range c.Egress {
		all[e.Name] = e
	}
	for _, e := range c.Egress {
		for name := e.Name; name != ""; name = all[name].Fallback {
			if h, ok := health[name]; ok && h.Error == "" {
				live[e.Name] = all[name]
				break
			}
		}
	}
	return live
}

func (k *Kernel) Refresh() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	j := k.j
	c := j.Config
	health := map[string]Health{}
	lan, missing, err := host(c, j.Owner)
	if err == nil && len(missing) > 0 {
		err = probeARP(lan, missing)
		if err == nil {
			err = attach(lan, missing, alias(c.Server, j.Owner))
		}
	}
	for _, e := range c.Egress {
		h, problem := discover(e, c)
		if err != nil {
			problem = err
		}
		if problem != nil {
			h.Error = problem.Error()
		}
		if x := reconcileRoute(c.Server, e, h, j.metric()); x != nil {
			h.Error = x.Error()
		} else if h.Error == "" {
			if x = probe(e, c.Server, h); x != nil {
				h.Error = x.Error()
			}
		}
		health[e.Name] = h
	}
	live := targets(c, health)
	table, checkErr := ownedTable(new(nft.Conn), j.Owner)
	if checkErr != nil {
		return checkErr
	}
	if table == nil || !reflect.DeepEqual(k.targets, live) {
		if err := rules(c, j.Bindings, j.Owner, live); err != nil {
			return fmt.Errorf("health transaction: %w", err)
		}
	}
	if !reflect.DeepEqual(j.Health, health) || k.targets == nil {
		j.Health = health
		if err := k.save(j); err != nil {
			return err
		}
	}
	k.j = j
	k.targets = live
	return err
}

// Snapshot reads a single committed generation. Published configuration,
// bindings and health maps are immutable and replaced as a whole.
func (k *Kernel) Snapshot() (Journal, map[string]config.Egress) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.j, k.targets
}
func (k *Kernel) Available(name string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	_, ok := k.targets[name]
	return ok
}

func (k *Kernel) Publish(c *config.Config, s fakeip.State) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	j := k.j
	j.Config = c
	j.Bindings = s
	j.Error = ""
	if len(s.Leases) > 0 {
		as, err := nl.AddrList(nil, nl.FAMILY_V4)
		if err != nil {
			return err
		}
		local := map[netip.Addr]string{}
		for _, a := range as {
			local[address(a.IP)] = a.Label
		}
		for _, l := range s.Leases {
			if !l.Retired.IsZero() {
				continue
			}
			label, bound := local[l.VIP]
			if _, ok := local[l.Real]; ok || !c.DNS.VIP.Contains(l.VIP) || c.DNS.VIP.LAN() && label != alias(c.Server, j.Owner) || !c.DNS.VIP.LAN() && bound {
				return fmt.Errorf("unsafe or unbound VIP destination")
			}
		}
	}
	if err := k.save(j); err != nil {
		return err
	}
	if err := rules(c, s, j.Owner, k.targets); err != nil {
		return errors.Join(err, k.save(k.j))
	}
	k.j = j
	return nil
}

func (k *Kernel) Active(a netip.Addr) (bool, error) {
	flows, err := nl.ConntrackTableList(nl.ConntrackTable, nl.FAMILY_V4)
	if err != nil {
		return false, err
	}
	for _, f := range flows {
		if address(f.Forward.DstIP) == a {
			return true, nil
		}
	}
	return false, nil
}

func (k *Kernel) Cleanup() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	j := k.j
	if !j.Installed {
		return nil
	}
	c := j.Config
	n := new(nft.Conn)
	t, err := ownedTable(n, j.Owner)
	if err != nil {
		return err
	}
	if t != nil {
		if err := rules(c, j.Bindings, j.Owner, nil); err != nil {
			return err
		}
	}
	if lan, err := nl.LinkByName(c.Server.LAN); err == nil {
		as, err := nl.AddrList(lan, nl.FAMILY_V4)
		if err != nil {
			return err
		}
		for i, a := range as {
			size, _ := a.Mask.Size()
			if c.DNS.VIP.LAN() && size == 32 && a.Label == alias(c.Server, j.Owner) && c.DNS.VIP.Contains(address(a.IP)) {
				if err := nl.AddrDel(lan, &as[i]); err != nil {
					return err
				}
			}
		}
	} else if !errors.As(err, new(nl.LinkNotFoundError)) {
		return err
	}
	rs, err := nl.RuleList(nl.FAMILY_V4)
	if err != nil {
		return err
	}
	for _, e := range c.Egress {
		w := routingRule(c.Server, e)
		for _, r := range rs {
			if sameRule(r, w) {
				if err := nl.RuleDel(w); err != nil {
					return err
				}
			}
		}
		routes, err := privateRoutes(e)
		if err != nil {
			return err
		}
		for i, r := range routes {
			if ownedRoute(r, j.metric()) {
				if err := nl.RouteDel(&routes[i]); err != nil {
					return err
				}
			}
		}
	}
	if t != nil {
		if t, err = ownedTable(n, j.Owner); err != nil {
			return err
		}
		if t != nil {
			n.DelTable(t)
			if err := n.Flush(); err != nil {
				return err
			}
		}
	}
	j.Installed = false
	j.Health = nil
	k.j = j
	return k.save(j)
}
