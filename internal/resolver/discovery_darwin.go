package resolver

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// scutil is a read-only view of dynamic DNS settings. Do not treat private
// supplemental domains or per-service VPN resolvers as general nameservers.
func discover(ctx context.Context, device string) []netip.AddrPort {
	cmd := exec.CommandContext(ctx, "/usr/sbin/scutil", "--dns")
	cmd.Env = []string{"LC_ALL=C", "TMPDIR=" + os.TempDir()}
	b, err := cmd.Output()
	if err != nil {
		return nil
	}
	return macServers(string(b), device)
}

func macServers(text, device string) []netip.AddrPort {
	var result []netip.AddrPort
	scoped, active, skip := false, false, false
	var link string
	var port uint16
	var servers []netip.Addr
	flush := func() {
		if !active || skip || port == 0 || port == 853 || port == 5353 || scoped != (device != "") || scoped && link != device {
			return
		}
		for _, ip := range servers {
			result = append(result, netip.AddrPortFrom(ip, port))
		}
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "DNS configuration") {
			flush()
			active = false
			scoped = line == "DNS configuration (for scoped queries)"
			if !scoped && line != "DNS configuration" {
				break
			}
			continue
		}
		if strings.HasPrefix(line, "resolver #") {
			flush()
			active, skip, link, port, servers = true, false, "", 53, nil
			continue
		}
		if !active {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch {
		case strings.HasPrefix(k, "nameserver["):
			if a, err := netip.ParseAddr(v); err == nil && a.Is4() && !a.IsLoopback() {
				servers = append(servers, a)
			}
		case k == "port":
			n, err := strconv.ParseUint(v, 10, 16)
			if err != nil {
				skip = true
			}
			port = uint16(n)
		case k == "if_index":
			_, name, _ := strings.Cut(v, "(")
			link = strings.TrimSuffix(name, ")")
		case k == "domain" || k == "options" && strings.Contains(v, "mdns") || k == "flags" && strings.Contains(v, "Supplemental"):
			skip = true
		}
	}
	if active {
		flush()
	}
	return result
}
