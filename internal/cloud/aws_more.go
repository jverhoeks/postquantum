package cloud

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/jverhoeks/postquantum/internal/model"
	"github.com/jverhoeks/postquantum/internal/score"
)

const apigwPQ = "SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09"

// apiGatewayPolicy grades an API Gateway security policy name.
func apiGatewayPolicy(name, where, policy string, v2 bool) model.Score {
	n := strings.ToUpper(policy)
	var sc model.Score
	switch {
	case strings.Contains(n, "PQ"):
		return score.PolicyScore(name, "aws", where, policy, "", "")
	case policy == "" || n == "TLS_1_0" || strings.Contains(n, "TLS12_1_0"):
		if policy == "" {
			policy = "TLS_1_0 (default)"
		}
		sc = score.Finish(name, "aws", where, "old", 15, true, []string{"old"},
			[]string{"Security policy " + policy + " accepts TLS 1.0 and 1.1 and has no post-quantum key exchange."}, nil)
	case strings.Contains(n, "TLS13") || strings.Contains(n, "1_3"):
		sc = score.Finish(name, "aws", where, "elliptic", 65, false, []string{"elliptic"},
			[]string{"Security policy " + policy + " is TLS 1.3 without a post-quantum group."}, nil)
	default:
		sc = score.Finish(name, "aws", where, "elliptic", 60, false, []string{"elliptic"},
			[]string{"Security policy " + policy + " is classical TLS 1.2."}, nil)
	}
	if v2 {
		sc.Reasons = append(sc.Reasons, "HTTP and WebSocket APIs offer only TLS_1_0 and TLS_1_2. There is no post-quantum policy for them yet.")
		sc.Actions = append(sc.Actions, "Set the security policy to TLS_1_2. For post-quantum key exchange, front the API with a REST API custom domain or CloudFront.")
	} else {
		sc.Actions = append(sc.Actions, "Set the security policy to "+apigwPQ+".")
	}
	return sc
}

func apiGateway(ctx context.Context, a awsCtx) ([]model.CloudResource, []string) {
	var notes []string
	var out []model.CloudResource
	if body, err := a.call(ctx, "apigateway", "get-domain-names"); err != nil {
		notes = append(notes, errNote("apigateway", err))
	} else {
		var list struct {
			Items []struct {
				DomainName            string `json:"domainName"`
				SecurityPolicy        string `json:"securityPolicy"`
				EndpointAccessMode    string `json:"endpointAccessMode"`
				EndpointConfiguration struct {
					Types []string `json:"types"`
				} `json:"endpointConfiguration"`
			} `json:"items"`
		}
		if err := json.Unmarshal(body, &list); err != nil {
			notes = append(notes, "apigateway: "+err.Error())
		}
		for _, d := range list.Items {
			out = append(out, model.CloudResource{Kind: "apigateway-domain", ID: d.DomainName,
				Attrs: map[string]string{"security_policy": d.SecurityPolicy, "endpoint": strings.Join(d.EndpointConfiguration.Types, ","), "access_mode": d.EndpointAccessMode},
				Score: apiGatewayPolicy(d.DomainName, "apigateway domain", d.SecurityPolicy, false)})
		}
	}
	if body, err := a.call(ctx, "apigateway", "get-rest-apis"); err == nil {
		var list struct {
			Items []struct {
				ID             string `json:"id"`
				Name           string `json:"name"`
				SecurityPolicy string `json:"securityPolicy"`
			} `json:"items"`
		}
		if json.Unmarshal(body, &list) == nil {
			for _, r := range list.Items {
				// Older APIs report no policy on the API itself; the
				// custom domain carries it.
				if r.SecurityPolicy == "" {
					continue
				}
				out = append(out, model.CloudResource{Kind: "apigateway-rest-api", ID: r.Name + " (" + r.ID + ")",
					Attrs: map[string]string{"security_policy": r.SecurityPolicy},
					Score: apiGatewayPolicy(r.Name, "apigateway rest api "+r.ID, r.SecurityPolicy, false)})
			}
		}
	}
	if body, err := a.call(ctx, "apigatewayv2", "get-domain-names"); err != nil {
		notes = append(notes, errNote("apigatewayv2", err))
	} else {
		var list struct {
			Items []struct {
				DomainName               string
				DomainNameConfigurations []struct {
					SecurityPolicy string
					EndpointType   string
				}
			}
		}
		if err := json.Unmarshal(body, &list); err != nil {
			notes = append(notes, "apigatewayv2: "+err.Error())
		}
		for _, d := range list.Items {
			pol, ep := "", ""
			for _, c := range d.DomainNameConfigurations {
				pol, ep = c.SecurityPolicy, c.EndpointType
				if pol == "TLS_1_0" {
					break
				}
			}
			out = append(out, model.CloudResource{Kind: "apigatewayv2-domain", ID: d.DomainName,
				Attrs: map[string]string{"security_policy": pol, "endpoint": ep},
				Score: apiGatewayPolicy(d.DomainName, "apigatewayv2 domain", pol, true)})
		}
	}
	return limit("apigateway", out, &notes), notes
}

// version compares dotted numeric versions. Non-numeric parts end the
// comparison, so "8.4.mysql_aurora.4.0" reads as 8.4. ok is false when
// v has fewer numeric parts than need and they are equal so far.
func versionAtLeast(v, need string) (atLeast, ok bool) {
	a, b := nums(v), nums(need)
	for i := range b {
		if i >= len(a) {
			return false, false
		}
		if a[i] != b[i] {
			return a[i] > b[i], true
		}
	}
	return true, true
}

func nums(v string) []int {
	var out []int
	for _, p := range strings.Split(v, ".") {
		n, err := strconv.Atoi(p)
		if err != nil {
			break
		}
		out = append(out, n)
	}
	return out
}

type dbTarget struct {
	id, engine, version, paramGroup string
	cluster                         bool
}

func rdsClusters(ctx context.Context, a awsCtx) ([]model.CloudResource, []string) {
	var notes []string
	var targets []dbTarget
	if body, err := a.call(ctx, "rds", "describe-db-clusters"); err != nil {
		notes = append(notes, errNote("rds clusters", err))
	} else {
		var list struct {
			DBClusters []struct {
				DBClusterIdentifier     string
				Engine                  string
				EngineVersion           string
				DBClusterParameterGroup string
			}
		}
		if err := json.Unmarshal(body, &list); err != nil {
			notes = append(notes, "rds clusters: "+err.Error())
		}
		for _, c := range list.DBClusters {
			targets = append(targets, dbTarget{c.DBClusterIdentifier, c.Engine, c.EngineVersion, c.DBClusterParameterGroup, true})
		}
	}
	if body, err := a.call(ctx, "rds", "describe-db-instances"); err != nil {
		notes = append(notes, errNote("rds instances", err))
	} else {
		var list struct {
			DBInstances []struct {
				DBInstanceIdentifier string
				DBClusterIdentifier  string
				Engine               string
				EngineVersion        string
				DBParameterGroups    []struct{ DBParameterGroupName string }
			}
		}
		if err := json.Unmarshal(body, &list); err != nil {
			notes = append(notes, "rds instances: "+err.Error())
		}
		for _, i := range list.DBInstances {
			if i.DBClusterIdentifier != "" {
				continue // graded with its cluster
			}
			pg := ""
			if len(i.DBParameterGroups) > 0 {
				pg = i.DBParameterGroups[0].DBParameterGroupName
			}
			targets = append(targets, dbTarget{i.DBInstanceIdentifier, i.Engine, i.EngineVersion, pg, false})
		}
	}
	targets = limit("rds", targets, &notes)
	// ssl_groups is read once per parameter group.
	var mu sync.Mutex
	groups := map[string]string{}
	sslGroups := func(t dbTarget) (string, error) {
		key := fmt.Sprint(t.cluster) + "/" + t.paramGroup
		mu.Lock()
		v, ok := groups[key]
		mu.Unlock()
		if ok {
			return v, nil
		}
		args := []string{"rds", "describe-db-parameters", "--db-parameter-group-name", t.paramGroup}
		if t.cluster {
			args = []string{"rds", "describe-db-cluster-parameters", "--db-cluster-parameter-group-name", t.paramGroup}
		}
		args = append(args, "--query", "Parameters[?ParameterName=='ssl_groups']")
		b, err := a.call(ctx, args...)
		if err != nil {
			return "", err
		}
		var rows []struct{ ParameterValue string }
		_ = json.Unmarshal(b, &rows)
		if len(rows) > 0 {
			v = rows[0].ParameterValue
		}
		mu.Lock()
		groups[key] = v
		mu.Unlock()
		return v, nil
	}
	out := parallel(ctx, targets, func(t dbTarget) (model.CloudResource, bool) {
		attrs := map[string]string{"engine": t.engine, "engine_version": t.version, "parameter_group": t.paramGroup}
		var sc model.Score
		e := strings.ToLower(t.engine)
		switch {
		case e == "postgres" || e == "aurora-postgresql":
			pg := 0
			if n := nums(t.version); len(n) > 0 {
				pg = n[0]
			}
			if pg < 18 {
				sc = dbUpgrade(t, "PostgreSQL 18")
				break
			}
			v, err := sslGroups(t)
			attrs["ssl_groups"] = v
			switch {
			case err != nil:
				sc = score.Finish(t.id, "aws", t.engine, "elliptic", 55, false, []string{"elliptic"},
					[]string{"PostgreSQL 18 can negotiate hybrid ML-KEM, but ssl_groups in " + t.paramGroup + " could not be read."}, nil)
			case strings.Contains(strings.ToUpper(v), "MLKEM"):
				sc = score.Finish(t.id, "aws", t.engine, "pq-hybrid", 90, false, []string{"pq-hybrid"},
					[]string{"ssl_groups is " + v + ", so TLS 1.3 clients that offer ML-KEM get a hybrid key exchange. The server certificate is still classical."}, nil)
			default:
				if v == "" {
					v = "the default prime256v1:X25519"
				}
				sc = score.Finish(t.id, "aws", t.engine, "elliptic", 55, false, []string{"elliptic"},
					[]string{"PostgreSQL 18 can negotiate hybrid ML-KEM, but ssl_groups is " + v + "."},
					[]string{"Set ssl_groups = X25519MLKEM768:X25519:prime256v1 in parameter group " + t.paramGroup + ". Use a custom parameter group, not the default."})
			}
		case e == "aurora-mysql":
			sc = dbAuto(t, "8.4.8", "Aurora MySQL 8.4.8 and later negotiate hybrid ML-KEM on TLS 1.3 with no parameter.", 85)
		case e == "docdb":
			sc = dbAuto(t, "8.0.3", "DocumentDB 8.0.3 and later negotiate hybrid ML-KEM on TLS 1.3 with no parameter. CloudWatch shows TLSHandshakesPostQuantum.", 85)
		case e == "mysql":
			sc = dbAuto(t, "8.4.11", "AWS lists hybrid ML-KEM for RDS for MySQL 8.4.11 and later. Confirm it on a session before you rely on it.", 80)
		case e == "mariadb":
			sc = dbAuto(t, "12.3.3", "AWS lists hybrid ML-KEM for RDS for MariaDB 12.3.3 and later. Confirm it on a session before you rely on it.", 80)
		default:
			sc = score.Finish(t.id, "aws", t.engine, "elliptic", 50, false, []string{"elliptic"},
				[]string{"AWS has not announced post-quantum key exchange for " + t.engine + "."}, nil)
		}
		kind := "rds-instance"
		if t.cluster {
			kind = "rds-cluster"
		}
		return model.CloudResource{Kind: kind, ID: t.id, Attrs: attrs, Score: sc}, true
	})
	return out, notes
}

func dbAuto(t dbTarget, need, detail string, points int) model.Score {
	ok, known := versionAtLeast(t.version, need)
	if !known {
		return score.Finish(t.id, "aws", t.engine, "elliptic", 60, false, []string{"elliptic"},
			[]string{detail, "Engine version " + t.version + " does not show whether it is " + need + " or later."},
			[]string{"Check the release notes for engine version " + t.version + "."})
	}
	if !ok {
		return dbUpgrade(t, need)
	}
	return score.Finish(t.id, "aws", t.engine, "pq-hybrid", points, false, []string{"pq-hybrid"},
		[]string{detail, "The database certificate is still classical."}, nil)
}

func dbUpgrade(t dbTarget, need string) model.Score {
	return score.Finish(t.id, "aws", t.engine, "elliptic", 50, false, []string{"elliptic"},
		[]string{t.engine + " " + t.version + " has no post-quantum key exchange. " + need + " or later can negotiate hybrid ML-KEM."},
		[]string{"Plan an upgrade to " + need + " or later."})
}

func vpnConnections(ctx context.Context, a awsCtx) ([]model.CloudResource, []string) {
	body, err := a.call(ctx, "ec2", "describe-vpn-connections")
	if err != nil {
		return nil, []string{errNote("vpn", err)}
	}
	var list struct {
		VpnConnections []struct {
			VpnConnectionId string
			State           string
			Options         struct {
				TunnelOptions []vpnTunnel
			}
		}
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, []string{"vpn: " + err.Error()}
	}
	var notes []string
	var out []model.CloudResource
	for _, c := range list.VpnConnections {
		if c.State == "deleted" || c.State == "deleting" {
			continue
		}
		sc := VPNScore(c.VpnConnectionId, c.Options.TunnelOptions)
		out = append(out, model.CloudResource{Kind: "vpn-connection", ID: c.VpnConnectionId,
			Attrs: map[string]string{"state": c.State, "tunnels": fmt.Sprint(len(c.Options.TunnelOptions))}, Score: sc})
	}
	return limit("vpn", out, &notes), notes
}

type vpnKex struct {
	AdditionalKeyExchangeRound int
	KeyExchangeMethods         []struct{ Value json.Number }
	Requirement                string
}

type vpnTunnel struct {
	OutsideIpAddress             string
	IkeVersions                  []struct{ Value string }
	Phase1AdditionalKeyExchanges []vpnKex
	Phase2AdditionalKeyExchanges []vpnKex
}

// mlkem reports whether a round list offers ML-KEM (IANA 35, 36, 37), and
// whether every such round is required rather than optional.
func mlkem(rounds []vpnKex) (has, required bool) {
	required = true
	for _, r := range rounds {
		for _, m := range r.KeyExchangeMethods {
			switch m.Value.String() {
			case "35", "36", "37":
				has = true
				if !strings.EqualFold(r.Requirement, "required") {
					required = false
				}
			}
		}
	}
	return has, has && required
}

// VPNScore grades a Site-to-Site VPN connection from its tunnel options.
func VPNScore(id string, tunnels []vpnTunnel) model.Score {
	if len(tunnels) == 0 {
		return score.Finish(id, "aws", "site-to-site vpn", "elliptic", 50, false, []string{"elliptic"},
			[]string{"No tunnel options were returned. The defaults have no ML-KEM additional key exchange."},
			[]string{"Add an ML-KEM-768 additional key exchange (method 36) to phase 1 and phase 2 of both tunnels, and allow ikev2 only."})
	}
	pq, required, ikev1 := 0, 0, 0
	for _, t := range tunnels {
		v1 := len(t.IkeVersions) == 0
		for _, v := range t.IkeVersions {
			if v.Value == "ikev1" {
				v1 = true
			}
		}
		if v1 {
			ikev1++
		}
		p1, r1 := mlkem(t.Phase1AdditionalKeyExchanges)
		p2, r2 := mlkem(t.Phase2AdditionalKeyExchanges)
		if p1 && p2 {
			pq++
			if r1 && r2 {
				required++
			}
		}
	}
	n := len(tunnels)
	var reasons, actions []string
	points, family := 50, "elliptic"
	switch {
	case pq == n && required == n:
		points, family = 90, "pq-hybrid"
		reasons = append(reasons, "Every tunnel requires an ML-KEM additional key exchange in phase 1 and phase 2.")
	case pq == n:
		points, family = 80, "pq-hybrid"
		reasons = append(reasons, "Every tunnel offers an ML-KEM additional key exchange, but it is optional, so a classical-only peer still connects.")
		actions = append(actions, "Set the ML-KEM round Requirement to required once the customer gateway supports it.")
	case pq > 0:
		points = 55
		reasons = append(reasons, fmt.Sprintf("%d of %d tunnels have ML-KEM in both phases.", pq, n))
		actions = append(actions, "Add the same ML-KEM additional key exchange to the other tunnel.")
	default:
		reasons = append(reasons, "No tunnel has an ML-KEM additional key exchange. IKE uses classical Diffie-Hellman only.")
		actions = append(actions, "Add an ML-KEM-768 additional key exchange (method 36) to phase 1 and phase 2 of both tunnels.")
	}
	if ikev1 > 0 {
		reasons = append(reasons, fmt.Sprintf("%d tunnel(s) still allow IKEv1, which has no additional key exchange.", ikev1))
		actions = append(actions, "Allow ikev2 only on the tunnel options.")
		if points > 60 {
			points = 60
		}
	}
	return score.Finish(id, "aws", "site-to-site vpn", family, points, false, []string{family}, reasons, actions)
}

func transferServers(ctx context.Context, a awsCtx) ([]model.CloudResource, []string) {
	body, err := a.call(ctx, "transfer", "list-servers")
	if err != nil {
		return nil, []string{errNote("transfer", err)}
	}
	var list struct{ Servers []struct{ ServerId string } }
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, []string{"transfer: " + err.Error()}
	}
	var notes []string
	ids := make([]string, 0, len(list.Servers))
	for _, s := range list.Servers {
		ids = append(ids, s.ServerId)
	}
	ids = limit("transfer", ids, &notes)
	var mu sync.Mutex
	kexs := map[string][]string{}
	policyKex := func(p string) []string {
		mu.Lock()
		v, ok := kexs[p]
		mu.Unlock()
		if ok {
			return v
		}
		b, err := a.call(ctx, "transfer", "describe-security-policy", "--security-policy-name", p)
		if err == nil {
			var d struct{ SecurityPolicy struct{ SshKexs []string } }
			if json.Unmarshal(b, &d) == nil {
				v = d.SecurityPolicy.SshKexs
			}
		}
		mu.Lock()
		kexs[p] = v
		mu.Unlock()
		return v
	}
	out := parallel(ctx, ids, func(id string) (model.CloudResource, bool) {
		b, err := a.call(ctx, "transfer", "describe-server", "--server-id", id)
		if err != nil {
			return model.CloudResource{}, false
		}
		var d struct {
			Server struct {
				SecurityPolicyName string
				Protocols          []string
				EndpointType       string
				State              string
			}
		}
		if json.Unmarshal(b, &d) != nil {
			return model.CloudResource{}, false
		}
		s := d.Server
		sc := TransferScore(id, s.SecurityPolicyName, s.Protocols, policyKex(s.SecurityPolicyName))
		return model.CloudResource{Kind: "transfer-server", ID: id,
			Attrs: map[string]string{"security_policy": s.SecurityPolicyName, "protocols": strings.Join(s.Protocols, ","), "endpoint": s.EndpointType, "state": s.State},
			Score: sc}, true
	})
	notes = append(notes, missed("transfer", len(ids)-len(out))...)
	return out, notes
}

const transferPQ = "TransferSecurityPolicy-2025-03"

// TransferScore grades a Transfer Family server from its security policy.
// kexs is the policy's SshKexs list when it could be read.
func TransferScore(id, policy string, protocols, kexs []string) model.Score {
	where := "transfer family"
	sftp := len(protocols) == 0
	for _, p := range protocols {
		if strings.EqualFold(p, "SFTP") {
			sftp = true
		}
	}
	has := false
	for _, k := range kexs {
		if strings.Contains(strings.ToLower(k), "mlkem") {
			has = true
		}
	}
	if kexs == nil {
		has = strings.HasSuffix(policy, "2025-03") || strings.HasSuffix(policy, "AS2Restricted-2025-07")
	}
	switch {
	case strings.Contains(policy, "PQ-SSH") && strings.Contains(policy, "Experimental"):
		return score.Finish(id, "aws", where, "pq-hybrid", 55, false, []string{"pq-hybrid"},
			[]string{"Policy " + policy + " is a deprecated experimental post-quantum policy."},
			[]string{"Move to " + transferPQ + ", which offers mlkem768x25519-sha256."})
	case policy == "" || strings.HasSuffix(policy, "2018-11"):
		if policy == "" {
			policy = "TransferSecurityPolicy-2018-11 (default)"
		}
		return score.Finish(id, "aws", where, "old", 15, true, []string{"old"},
			[]string{"Policy " + policy + " allows diffie-hellman-group14-sha1, hmac-sha1, and ssh-rsa."},
			[]string{"Set the security policy to " + transferPQ + "."})
	case has && sftp:
		return score.Finish(id, "aws", where, "pq-hybrid", 90, false, []string{"pq-hybrid"},
			[]string{"Policy " + policy + " offers ML-KEM hybrid SSH key exchange for SFTP."}, nil)
	case !sftp:
		return score.Finish(id, "aws", where, "elliptic", 60, false, []string{"elliptic"},
			[]string{"This server runs " + strings.Join(protocols, ", ") + " only. AWS documents post-quantum key exchange for SFTP, not for FTPS or AS2."}, nil)
	default:
		return score.Finish(id, "aws", where, "elliptic", 60, false, []string{"elliptic"},
			[]string{"Policy " + policy + " has no post-quantum SSH key exchange."},
			[]string{"Set the security policy to " + transferPQ + "."})
	}
}

func openSearch(ctx context.Context, a awsCtx) ([]model.CloudResource, []string) {
	body, err := a.call(ctx, "opensearch", "list-domain-names")
	if err != nil {
		return nil, []string{errNote("opensearch", err)}
	}
	var list struct{ DomainNames []struct{ DomainName string } }
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, []string{"opensearch: " + err.Error()}
	}
	var notes []string
	var names []string
	for _, d := range list.DomainNames {
		names = append(names, d.DomainName)
	}
	names = limit("opensearch", names, &notes)
	out := parallel(ctx, names, func(n string) (model.CloudResource, bool) {
		b, err := a.call(ctx, "opensearch", "describe-domain", "--domain-name", n)
		if err != nil {
			return model.CloudResource{}, false
		}
		var d struct {
			DomainStatus struct {
				DomainEndpointOptions struct {
					TLSSecurityPolicy string
					EnforceHTTPS      bool
				}
			}
		}
		if json.Unmarshal(b, &d) != nil {
			return model.CloudResource{}, false
		}
		o := d.DomainStatus.DomainEndpointOptions
		return model.CloudResource{Kind: "opensearch-domain", ID: n,
			Attrs: map[string]string{"tls_policy": o.TLSSecurityPolicy, "enforce_https": fmt.Sprint(o.EnforceHTTPS)},
			Score: OpenSearchScore(n, o.TLSSecurityPolicy, o.EnforceHTTPS)}, true
	})
	notes = append(notes, missed("opensearch", len(names)-len(out))...)
	return out, notes
}

// OpenSearchScore grades a domain endpoint.
func OpenSearchScore(name, policy string, enforceHTTPS bool) model.Score {
	where := "opensearch domain"
	if !enforceHTTPS {
		return score.Finish(name, "aws", where, "old", 15, true, []string{"old"},
			[]string{"EnforceHTTPS is off, so the domain accepts plain HTTP."},
			[]string{"Turn on EnforceHTTPS and set the TLS policy to Policy-Min-TLS-1-2-PFS-2023-10 or a PQ policy."})
	}
	n := strings.ToUpper(policy)
	switch {
	case strings.Contains(n, "PQ"):
		return score.Finish(name, "aws", where, "pq-hybrid", 85, false, []string{"pq-hybrid"},
			[]string{"TLS policy " + policy + " is a post-quantum policy."}, nil)
	case policy == "" || strings.Contains(n, "TLS-1-0"):
		if policy == "" {
			policy = "Policy-Min-TLS-1-0-2019-07 (default)"
		}
		return score.Finish(name, "aws", where, "old", 15, true, []string{"old"},
			[]string{"TLS policy " + policy + " accepts TLS 1.0 and 1.1."},
			[]string{"Set the TLS policy to Policy-Min-TLS-1-2-PFS-2023-10 or later."})
	default:
		return score.Finish(name, "aws", where, "elliptic", 60, false, []string{"elliptic"},
			[]string{"TLS policy " + policy + " is classical TLS 1.2 or later with no post-quantum group."},
			[]string{"Watch for a non-FIPS PQ policy. Policy-Min-TLS-1-2-FIPS-PQ-2026-10 is in the API model."})
	}
}
