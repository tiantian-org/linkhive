package stack

import (
	"context"
	"net"

	"github.com/tiantian-org/linkhive/client"
	"github.com/tiantian-org/linkhive/internal/ippool"
	"github.com/tiantian-org/linkhive/internal/zcdns"
)

type Stack interface {
	Run()
	SetupResolve(r zcdns.LocalServer)
	SetupIPPool(ipPool *ippool.IPPool[[]client.DomainResource])
	DialTCP(ctx context.Context, addr *net.TCPAddr) (net.Conn, error)
	DialUDP(ctx context.Context, addr *net.UDPAddr) (net.Conn, error)
}
