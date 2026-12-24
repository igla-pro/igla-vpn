#!/usr/bin/env python3
"""Apply experimental dedicated DNS outbound patch to pinned Xray checkout.
Regenerate protobuf Go sources after applying. Not production enabled."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
def edit(path, old, new):
    p=root/path
    s=p.read_text()
    if s.count(old)!=1:
        raise RuntimeError("Unexpected source: "+path)
    p.write_text(s.replace(old,new))
edit("proxy/dns/config.proto",'import "common/net/destination.proto";','import "common/net/destination.proto";\nimport "app/dns/config.proto";')
edit("proxy/dns/config.proto","rewrite_server = 3;","rewrite_server = 3;\n  xray.app.dns.Config dns_config = 4;")
edit("infra/conf/dns_proxy.go","type DNSOutboundConfig struct {",'type DNSOutboundConfig struct {\n DNSConfig *DNSConfig `json:"dnsConfig"`')
edit("infra/conf/dns_proxy.go","// todo: remove legacy\n\tif c.NonIPQuery",'''if c.DNSConfig != nil {
    cfg, err := c.DNSConfig.Build()
    if err != nil { return nil, err }
    config.DnsConfig = cfg
}
// todo: remove legacy
\tif c.NonIPQuery''')
edit("proxy/dns/dns.go",'"github.com/xtls/xray-core/common"','appdns "github.com/xtls/xray-core/app/dns"\n "github.com/xtls/xray-core/common"')
edit("proxy/dns/dns.go","return h.Init(config.(*Config), dnsClient, policyManager)",'''cfg := config.(*Config)
if cfg.DnsConfig != nil {
    if len(cfg.DnsConfig.NameServer) == 0 || cfg.DnsConfig.Script != "" {
        return errors.New("dedicated DNS requires explicit servers and no script")
    }
    client, err := appdns.New(ctx, cfg.DnsConfig)
    if err != nil { return err }
    if client.MayUseSystemResolver() { return errors.New("dedicated DNS cannot use system resolver") }
    dnsClient = client
}
return h.Init(cfg, dnsClient, policyManager)''')
