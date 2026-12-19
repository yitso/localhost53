package dataplane

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"time"

	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/yitso/localhost53/internal/config"
	"github.com/yitso/localhost53/internal/fakeip"
	"github.com/yitso/localhost53/internal/policy"
	"golang.org/x/sys/unix"
)

const tableName = "localhost53"

type ops = []expr.Any
type builder struct {
	conn    *nft.Conn
	table   *nft.Table
	cfg     *config.Config
	targets map[string]config.Egress
	sets    int
	err     error
}

func word(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }
func eq(v []byte) expr.Any { return &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: v} }
func bits(mask, xor uint32) expr.Any {
	return &expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: word(mask), Xor: word(xor)}
}

func ct(k expr.CtKey) expr.Any     { return &expr.Ct{Key: k, Register: 1} }
func meta(k expr.MetaKey) expr.Any { return &expr.Meta{Key: k, Register: 1} }
func iface(k expr.MetaKey, name string) ops {
	v := make([]byte, 16)
	copy(v, name)
	return ops{meta(k), eq(v)}
}

func ip(offset uint32) expr.Any {
	return &expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: 4}
}

func dst(a netip.Addr) ops              { return ops{ip(16), eq(a.AsSlice())} }
func verdict(kind expr.VerdictKind) ops { return ops{&expr.Verdict{Kind: kind}} }
func nat(kind expr.NATType, a netip.Addr) ops {
	return ops{&expr.Immediate{Register: 1, Data: a.AsSlice()}, &expr.NAT{Type: kind, Family: unix.NFPROTO_IPV4, RegAddrMin: 1}}
}

func (b *builder) chain(name string, typ nft.ChainType, hook *nft.ChainHook, priority int32) *nft.Chain {
	ch := &nft.Chain{Name: name, Table: b.table, Type: typ, Hooknum: hook}
	if hook != nil {
		ch.Priority = nft.ChainPriorityRef(nft.ChainPriority(priority))
	}
	return b.conn.AddChain(ch)
}

func (b *builder) add(ch *nft.Chain, items ...ops) {
	b.conn.AddRule(&nft.Rule{Table: b.table, Chain: ch, Exprs: slices.Concat(items...)})
}

func (b *builder) set(typ nft.SetDatatype, elems []nft.SetElement, interval bool) expr.Any {
	b.sets++
	s := &nft.Set{Table: b.table, Name: fmt.Sprintf("match_%d", b.sets), KeyType: typ, Interval: interval}
	if b.err == nil {
		b.err = b.conn.AddSet(s, elems)
	}
	return &expr.Lookup{SourceRegister: 1, SetID: s.ID, SetName: s.Name}
}

// Merge adjacent CIDRs before emitting half-open interval boundaries.
func (b *builder) networks(offset uint32, nets []netip.Prefix) ops {
	if len(nets) == 0 {
		return nil
	}
	ps := slices.Clone(nets)
	slices.SortFunc(ps, func(a, c netip.Prefix) int { return a.Addr().Compare(c.Addr()) })
	var elems []nft.SetElement
	var end uint64
	for i, p := range ps {
		start := uint64(binary.BigEndian.Uint32(p.Addr().AsSlice()))
		if i == 0 || start > end {
			if i > 0 {
				elems = append(elems, nft.SetElement{Key: binary.BigEndian.AppendUint32(nil, uint32(end)), IntervalEnd: true})
			}
			elems = append(elems, nft.SetElement{Key: p.Addr().AsSlice()})
		}
		end = max(end, start+1<<(32-p.Bits()))
	}
	if end < 1<<32 {
		elems = append(elems, nft.SetElement{Key: binary.BigEndian.AppendUint32(nil, uint32(end)), IntervalEnd: true})
	}
	return ops{ip(offset), b.set(nft.TypeIPAddr, elems, true)}
}

func (b *builder) transport(num uint8, ports []uint16) ops {
	if num == 0 {
		return nil
	}
	x := ops{meta(expr.MetaKeyL4PROTO), eq([]byte{num})}
	if len(ports) > 0 {
		var elems []nft.SetElement
		for _, p := range ports {
			elems = append(elems, nft.SetElement{Key: binary.BigEndian.AppendUint16(nil, p)})
		}
		x = append(x, &expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2}, b.set(nft.TypeInetService, elems, false))
	}
	return x
}

func (b *builder) steer(name string) ops {
	e, ok := b.targets[name]
	if !ok {
		return verdict(expr.VerdictDrop)
	}
	s := b.cfg.Server
	return ops{ct(expr.CtKeyMARK), bits(^s.Mask(), s.Mark(e)), &expr.Ct{Key: expr.CtKeyMARK, Register: 1, SourceRegister: true},
		meta(expr.MetaKeyMARK), bits(^s.Mask(), s.Mark(e)), &expr.Meta{Key: expr.MetaKeyMARK, Register: 1, SourceRegister: true},
		&expr.Verdict{Kind: expr.VerdictAccept}}
}

func (b *builder) compile(state fakeip.State, owner string) error {
	c := b.cfg
	s := c.Server
	b.chain("owner_"+owner, "", nil, 0)
	pre := b.chain("classify", nft.ChainTypeFilter, nft.ChainHookPrerouting, -151)
	route := b.chain("route", "", nil, 0)
	dn := b.chain("translate", nft.ChainTypeNAT, nft.ChainHookPrerouting, -101)
	sn := b.chain("source", nft.ChainTypeNAT, nft.ChainHookPostrouting, 99)
	fw := b.chain("guard", nft.ChainTypeFilter, nft.ChainHookForward, 10)
	in := b.chain("local", nft.ChainTypeFilter, nft.ChainHookInput, -1)
	lan := iface(expr.MetaKeyIIFNAME, s.LAN)
	orig := ops{ct(expr.CtKeyDIRECTION), eq([]byte{0})}
	drop := verdict(expr.VerdictDrop)
	accept := verdict(expr.VerdictAccept)
	clients := b.networks(12, s.Clients)
	b.add(pre, lan, orig, clients, ops{&expr.Verdict{Kind: expr.VerdictJump, Chain: route.Name}})
	// Restore the reserved bits only on original packets. Reply packets must
	// use reverse NAT and the normal connected route back to the LAN.
	for _, e := range c.Egress {
		mark := s.Mark(e)
		marked := ops{ct(expr.CtKeyMARK), bits(s.Mask(), 0), eq(word(mark))}
		out := iface(expr.MetaKeyOIFNAME, e.Interface)
		if live := b.targets[e.Name]; live.Name != e.Name {
			b.add(route, marked, drop)
			continue
		}
		b.add(route, marked, b.steer(e.Name))
		b.add(fw, lan, orig, clients, marked, out, accept)
		source := ops{&expr.Masq{}}
		if e.Source.IsValid() {
			source = nat(expr.NATTypeSourceNAT, e.Source)
		}
		b.add(sn, lan, orig, clients, marked, out, source)
	}
	b.add(fw, lan, ops{ct(expr.CtKeyDIRECTION), eq([]byte{1})}, accept)
	if c.Gateway.Enabled {
		b.add(fw, lan, drop)
	} else {
		b.add(fw, lan, ops{ct(expr.CtKeyMARK), bits(s.Mask(), 0), &expr.Cmp{Register: 1, Op: expr.CmpOpNeq, Data: word(0)}}, drop)
	}
	b.add(route, ops{ct(expr.CtKeyMARK), bits(s.Mask(), 0), &expr.Cmp{Register: 1, Op: expr.CmpOpNeq, Data: word(0)}}, drop)
	if c.DNS.VIP.Enabled {
		var pool []nft.SetElement
		p := c.DNS.VIP
		for a := p.Start; p.Contains(a); a = a.Next() {
			pool = append(pool, nft.SetElement{Key: a.AsSlice()})
		}
		vip := ops{ip(16), b.set(nft.TypeIPAddr, pool, false)}
		b.add(in, vip, drop)
		// After DNAT, no forwarded packet should still target a synthetic IP.
		// Include clients without a lease and flows with stale connection marks.
		if !p.LAN() {
			b.add(b.chain("routed_guard", nft.ChainTypeFilter, nft.ChainHookForward, 9), lan, orig, vip, drop)
		}
		// A DNAT target must never become access to the gateway itself.
		b.add(in, lan, orig, clients, ops{ct(expr.CtKeyMARK), bits(s.Mask(), 0), &expr.Cmp{Register: 1, Op: expr.CmpOpNeq, Data: word(0)}}, drop)
		for _, l := range state.Leases {
			if !l.Retired.IsZero() {
				continue
			}
			var sources []nft.SetElement
			for _, a := range l.Clients {
				sources = append(sources, nft.SetElement{Key: a.AsSlice()})
			}
			admitted := ops{ip(12), b.set(nft.TypeIPAddr, sources, false)}
			for _, ch := range l.Choices {
				b.add(route, dst(l.VIP), admitted, b.transport(ch.Protocol, ch.Ports), b.steer(ch.Egress))
			}
			b.add(dn, lan, clients, dst(l.VIP), ops{ct(expr.CtKeyMARK), bits(s.Mask(), 0), &expr.Cmp{Register: 1, Op: expr.CmpOpNeq, Data: word(0)}}, nat(expr.NATTypeDestNAT, l.Real))
		}
		b.add(route, vip, drop)
	}
	if !c.Gateway.Enabled {
		return b.err
	}
	b.add(route, b.networks(16, []netip.Prefix{s.Address.Masked()}), accept)
	b.add(route, ops{&expr.Fib{Register: 1, ResultADDRTYPE: true, FlagDADDR: true}, eq(word(unix.RTN_LOCAL))}, accept)
	b.add(route, b.networks(16, []netip.Prefix{netip.MustParsePrefix("224.0.0.0/3"), netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("0.0.0.0/8")}), accept)
	for _, r := range c.Rules {
		m := r.Match
		if m.HasDomain() {
			for _, o := range state.Seen {
				if time.Now().Before(o.Until) && policy.Matches(c, m, o.Client, o.Real, o.Names) {
					b.add(route, ops{ip(12), eq(o.Client.AsSlice())}, dst(o.Real), b.transport(m.Number(), m.Ports), b.steer(r.Egress))
				}
			}
			continue
		}
		var geo []netip.Prefix
		for _, cc := range m.GeoIP {
			geo = append(geo, c.Geo[cc]...)
		}
		b.add(route, b.networks(12, m.Source), b.networks(16, m.CIDR), b.networks(16, geo), b.transport(m.Number(), m.Ports), b.steer(r.Egress))
	}
	b.add(route, b.steer(c.Gateway.Default))
	return b.err
}

func ownedTable(conn *nft.Conn, owner string) (*nft.Table, error) {
	ts, err := conn.ListTablesOfFamily(nft.TableFamilyIPv4)
	if err != nil {
		return nil, err
	}
	for _, t := range ts {
		if t.Name == tableName {
			if _, err := conn.ListChain(t, "owner_"+owner); err != nil || owner == "" {
				return nil, fmt.Errorf("foreign nftables table %s", tableName)
			}
			return t, nil
		}
	}
	return nil, nil
}

func rules(c *config.Config, state fakeip.State, owner string, targets map[string]config.Egress) error {
	conn := new(nft.Conn)
	old, err := ownedTable(conn, owner)
	if err != nil {
		return err
	}
	if old != nil {
		conn.DelTable(old)
	}
	t := conn.CreateTable(&nft.Table{Name: tableName, Family: nft.TableFamilyIPv4})
	b := builder{conn: conn, table: t, cfg: c, targets: targets}
	if err := b.compile(state, owner); err != nil {
		return err
	}
	return conn.Flush()
}
