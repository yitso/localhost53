package dataplane

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"

	nl "github.com/vishvananda/netlink"
	"github.com/yitso/localhost53/internal/config"
	"golang.org/x/sys/unix"
)

const protocol = 241

type Health struct {
	Index           int
	Source, Gateway netip.Addr
	Error           string `json:",omitempty"`
}

func discover(e config.Egress, c *config.Config) (Health, error) {
	var h Health
	l, err := nl.LinkByName(e.Interface)
	if err != nil {
		return h, err
	}
	a := l.Attrs()
	h.Index = a.Index
	if a.Flags&net.FlagUp == 0 || a.OperState == nl.OperDown || a.OperState == nl.OperLowerLayerDown {
		return h, fmt.Errorf("link down")
	}
	if sysctl("conf/all/rp_filter", "2") != nil && sysctl("conf/"+e.Interface+"/rp_filter", "2") != nil {
		if sysctl("conf/all/rp_filter", "0") != nil || sysctl("conf/"+e.Interface+"/rp_filter", "0") != nil {
			return h, fmt.Errorf("strict rp_filter on %s", e.Interface)
		}
	}
	addrs, err := nl.AddrList(l, nl.FAMILY_V4)
	if err != nil {
		return h, err
	}
	h.Gateway = e.Gateway
	if !e.Direct && !h.Gateway.IsValid() {
		routes, err := nl.RouteList(l, nl.FAMILY_V4)
		if err != nil {
			return h, err
		}
		best := int(^uint(0) >> 1)
		for _, r := range routes {
			if r.Dst != nil && r.Dst.String() != "0.0.0.0/0" || r.Type != unix.RTN_UNICAST || r.Priority >= best {
				continue
			}
			best = r.Priority
			h.Gateway = address(r.Gw)
		}
		if best == int(^uint(0)>>1) || !h.Gateway.IsValid() && e.Interface == c.Server.LAN {
			return h, fmt.Errorf("no usable default via %s", e.Interface)
		}
	}
	if c.DNS.VIP.Contains(h.Gateway) {
		return h, fmt.Errorf("gateway overlaps VIP pool")
	}
	gatewayOK := !h.Gateway.IsValid()
	for _, a := range addrs {
		ip := address(a.IP)
		if !config.ValidIP(ip) || c.DNS.VIP.Contains(ip) {
			continue
		}
		if h.Gateway.IsValid() && a.Contains(h.Gateway.AsSlice()) && ip != h.Gateway {
			gatewayOK = true
		}
		if e.Source.IsValid() && ip != e.Source {
			continue
		}
		if !h.Source.IsValid() || ip == c.Server.Address.Addr() {
			h.Source = ip
		}
	}
	if !h.Source.IsValid() || !gatewayOK {
		return h, fmt.Errorf("missing source address or off-link gateway on %s", e.Interface)
	}
	return h, nil
}

func probe(e config.Egress, s config.Server, h Health) error {
	if !e.Probe.IsValid() {
		return nil
	}
	d := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: h.Source.AsSlice()}, Control: func(_, _ string, raw syscall.RawConn) error {
		var err error
		if x := raw.Control(func(fd uintptr) {
			err = unix.BindToDevice(int(fd), e.Interface)
			if err == nil {
				err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(s.Mark(e)))
			}
		}); x != nil {
			return x
		}
		return err
	}}
	conn, err := d.DialContext(context.Background(), "tcp4", e.Probe.String())
	if err != nil {
		return err
	}
	return conn.Close()
}

func routingRule(s config.Server, e config.Egress) *nl.Rule {
	mask := s.Mask()
	r := nl.NewRule()
	r.Family = nl.FAMILY_V4
	r.Protocol = protocol
	r.Table = e.Table
	r.Priority = s.Priority + e.ID
	r.Mask = &mask
	r.Mark = s.Mark(e)
	return r
}

func sameRule(r nl.Rule, w *nl.Rule) bool {
	return r.Priority == w.Priority && r.Protocol == protocol && r.Mark == w.Mark && r.Mask != nil && *r.Mask == *w.Mask && r.Table == w.Table && r.Src == nil && r.Dst == nil && r.IifName == "" && r.OifName == "" && !r.Invert && r.IPProto == 0 && r.Sport == nil && r.Dport == nil && r.UIDRange == nil && r.Tos == 0
}

func privateRoutes(e config.Egress) ([]nl.Route, error) {
	return nl.RouteListFiltered(nl.FAMILY_V4, &nl.Route{Table: e.Table}, nl.RT_FILTER_TABLE)
}

func ownedRoute(r nl.Route, metric int) bool {
	return r.Protocol == protocol && (r.Dst == nil || r.Dst.String() == "0.0.0.0/0") && ((r.Priority == metric && r.Type == unix.RTN_UNICAST) || (r.Priority == metric+1 && r.Type == unix.RTN_UNREACHABLE))
}

func inspect(s config.Server, e config.Egress, metric int, recovering bool) (bool, []nl.Route, error) {
	rules, err := nl.RuleList(nl.FAMILY_V4)
	if err != nil {
		return false, nil, err
	}
	found := false
	w := routingRule(s, e)
	for _, r := range rules {
		if recovering && sameRule(r, w) {
			found = true
			continue
		}
		if r.Table == w.Table || r.Priority == w.Priority || r.Mark&s.Mask() != 0 && r.Protocol != protocol {
			return false, nil, fmt.Errorf("policy rule collision: %s", r.String())
		}
	}
	rs, err := privateRoutes(e)
	if err != nil {
		return false, nil, err
	}
	for _, r := range rs {
		if !recovering || !ownedRoute(r, metric) {
			return false, nil, fmt.Errorf("foreign route in table %d", e.Table)
		}
	}
	return found, rs, nil
}

func reconcileRoute(s config.Server, e config.Egress, h Health, metric int) error {
	hasRule, rs, err := inspect(s, e, metric, true)
	if err != nil {
		return err
	}
	barrier, current := false, false
	for i, r := range rs {
		if r.Type == unix.RTN_UNREACHABLE {
			barrier = true
			continue
		}
		if h.Error == "" && r.LinkIndex == h.Index && address(r.Gw) == h.Gateway && address(r.Src) == h.Source {
			current = true
			continue
		}
		if err := nl.RouteDel(&rs[i]); err != nil {
			return err
		}
	}
	def := &net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	r := nl.Route{Dst: def, Family: nl.FAMILY_V4, Table: e.Table, Protocol: protocol, Priority: metric + 1, Type: unix.RTN_UNREACHABLE}
	if !barrier {
		if err := nl.RouteAdd(&r); err != nil {
			return fmt.Errorf("unreachable route: %w", err)
		}
	}
	if !hasRule {
		if err := nl.RuleAdd(routingRule(s, e)); err != nil {
			return fmt.Errorf("policy rule: %w", err)
		}
	}
	if h.Error != "" || current {
		return nil
	}
	r.Type = unix.RTN_UNICAST
	r.Priority = metric
	r.LinkIndex = h.Index
	r.Src = h.Source.AsSlice()
	if h.Gateway.IsValid() {
		r.Gw = h.Gateway.AsSlice()
		r.Flags = unix.RTNH_F_ONLINK
	} else {
		r.Scope = nl.SCOPE_LINK
	}
	return nl.RouteAdd(&r)
}
