package libv2ray

import (
	"context"
	"errors"
	"fmt"
	"net"

	v2net "github.com/GFW-knocker/Xray-core/common/net"
	v2internet "github.com/GFW-knocker/Xray-core/transport/internet"
	"golang.org/x/sys/unix"
)

// dialTCPReset connects by sockopt's "tcpReset", which is a part of the core's own
// dialer. A failure is an error here: the usual connection is up to the caller.
//
// The core makes these sockets itself, so Protect can't be called for them. They
// are only used where the VPN doesn't take them anyway.
func (d *ProtectedDialer) dialTCPReset(ctx context.Context, dest v2net.Destination, reset *v2internet.TcpReset) (net.Conn, error) {
	server, prepared, err := d.resolveTCPReset(dest)
	if err != nil {
		return nil, err
	}
	if err := d.checkUnprotected(server); err != nil {
		return nil, err
	}
	conn, err := new(v2internet.DefaultSystemDialer).Dial(ctx, nil,
		v2net.TCPDestination(v2net.IPAddress(server.IP), v2net.Port(server.Port)),
		// the other options stay ignored, as in fdConn
		&v2internet.SocketConfig{TcpReset: &v2internet.TcpReset{
			Method:    reset.Method,
			Ttl:       reset.Ttl,
			KeepAlive: reset.KeepAlive,
			Strict:    true,
		}})
	if err != nil {
		if prepared {
			d.resetFails.Add(1) // the next one tries another address
		}
		return nil, err
	}
	return conn, nil
}

// resolveTCPReset returns an IPv4 address of dest, and whether it is one that
// PrepareDomain resolved. It leaves alone which of those the usual connections use:
// the next one there may be IPv6.
func (d *ProtectedDialer) resolveTCPReset(dest v2net.Destination) (server *net.TCPAddr, prepared bool, err error) {
	address := dest.NetAddr()
	if address == d.currentServer {
		if d.vServer == nil {
			<-d.resolveChan
			if d.vServer == nil {
				return nil, false, fmt.Errorf("fail to prepare domain %s", address)
			}
		}
		var ips []net.IP
		for _, ip := range d.vServer.IPs {
			if ip = ip.To4(); ip != nil {
				ips = append(ips, ip)
			}
		}
		if len(ips) == 0 {
			return nil, false, fmt.Errorf("tcpReset: only for IPv4, not %v", d.vServer.IPs)
		}
		return &net.TCPAddr{IP: ips[int(d.resetFails.Load()%uint32(len(ips)))], Port: d.vServer.Port}, true, nil
	}
	resolved, err := d.lookupAddr(address)
	if err != nil {
		return nil, false, err
	}
	for _, ip := range resolved.IPs {
		if ip = ip.To4(); ip != nil {
			return &net.TCPAddr{IP: ip, Port: resolved.Port}, false, nil
		}
	}
	return nil, false, fmt.Errorf("tcpReset: only for IPv4, not %s", address)
}

// checkUnprotected makes sure that a socket without Protect leaves from the same
// address as one with it. It doesn't when this app is inside its own VPN, and the
// connection would come back to the core.
func (d *ProtectedDialer) checkUnprotected(server *net.TCPAddr) error {
	leavesFrom := func(protect bool) (local [4]byte, err error) {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return local, err
		}
		defer unix.Close(fd)
		if protect && !d.Protect(fd) {
			return local, errors.New("fail to protect")
		}
		// sends nothing, only looks up the route
		if err := unix.Connect(fd, &unix.SockaddrInet4{Port: server.Port, Addr: [4]byte(server.IP.To4())}); err != nil {
			return local, err
		}
		name, err := unix.Getsockname(fd)
		if err != nil {
			return local, err
		}
		return name.(*unix.SockaddrInet4).Addr, nil
	}
	protected, err := leavesFrom(true)
	if err != nil {
		return fmt.Errorf("tcpReset: no route to %v: %w", server, err)
	}
	unprotected, err := leavesFrom(false)
	if err != nil {
		return fmt.Errorf("tcpReset: no route to %v: %w", server, err)
	}
	if protected != unprotected {
		return errors.New("tcpReset: not possible, for the VPN takes the connections of this app")
	}
	return nil
}
