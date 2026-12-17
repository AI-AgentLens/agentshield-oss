package policy

import (
	"fmt"
	"strings"

	"github.com/AI-AgentLens/agentshield/internal/analyzer"
)

// trustedSource builds the trusted-download lowering (#4317) for p: the
// operator's network.trusted_hosts and the rules that set
// audit_on_trusted_source. It is never nil, because loopback is trusted with
// no configuration and the family's built-in checks need no pack rule. See
// analyzer/trusted_source.go for what it lowers and what keeps it scoped.
func trustedSource(p *Policy) *analyzer.TrustedSource {
	var entries, ids []string
	if p != nil {
		entries = p.Network.TrustedHosts
		for _, r := range p.Rules {
			if r.AuditOnTrustedSource {
				ids = append(ids, r.ID)
			}
		}
	}
	t, _ := analyzer.NewTrustedSource(entries, ids)
	return t
}

// trustedHostsWarnings are ConfigWarnings' lines about network.trusted_hosts
// (#4317): an entry that is not a host, a `*.host` wildcard or an IP address
// is ignored, and the operator should hear that it trusts nothing.
func trustedHostsWarnings(p *Policy) []string {
	if p == nil || len(p.Network.TrustedHosts) == 0 {
		return nil
	}
	_, invalid := analyzer.NewTrustedSource(p.Network.TrustedHosts, nil)
	if len(invalid) == 0 {
		return nil
	}
	quoted := make([]string, len(invalid))
	for i, e := range invalid {
		quoted[i] = fmt.Sprintf("%q", e)
	}
	return []string{fmt.Sprintf("network.trusted_hosts entries %s are not a host, *.host or IP address — ignored, so no download from them is treated as trusted", strings.Join(quoted, ", "))}
}
