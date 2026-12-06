package cloud

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
)

// fakeAWS answers aws CLI calls from canned JSON keyed by the subcommand
// words before the first flag. It records every call.
type fakeAWS struct {
	mu    sync.Mutex
	resp  map[string]string
	errs  map[string]string
	calls [][]string
}

func (f *fakeAWS) run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, append([]string{name}, args...))
	var words []string
	for _, a := range args {
		if strings.HasPrefix(a, "--") {
			break
		}
		words = append(words, a)
	}
	key := strings.Join(words, " ")
	// A per-resource override, such as "s3api get-bucket-policy b1".
	for i, a := range args {
		if (a == "--bucket" || a == "--load-balancer-arn" || a == "--key-id" || a == "--certificate-arn" || a == "--server-id" || a == "--domain-name" || a == "--db-cluster-parameter-group-name" || a == "--db-parameter-group-name") && i+1 < len(args) {
			if v, ok := f.errs[key+" "+args[i+1]]; ok {
				return nil, errors.New(v)
			}
			if v, ok := f.resp[key+" "+args[i+1]]; ok {
				return []byte(v), nil
			}
		}
	}
	if v, ok := f.errs[key]; ok {
		return nil, errors.New(v)
	}
	if v, ok := f.resp[key]; ok {
		return []byte(v), nil
	}
	return nil, errors.New("An error occurred (AccessDenied) when calling " + key)
}

func withFake(t *testing.T, f *fakeAWS) {
	t.Helper()
	oldRun, oldLook := runCmd, lookPath
	runCmd = f.run
	lookPath = func(string) (string, error) { return "/usr/bin/aws", nil }
	t.Cleanup(func() { runCmd, lookPath = oldRun, oldLook })
}

const arnLB = "arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/app/web/abc"

func baseFake() *fakeAWS {
	return &fakeAWS{resp: map[string]string{
		"sts get-caller-identity":       `{"Account":"123456789012"}`,
		"elbv2 describe-load-balancers": `{"LoadBalancers":[{"LoadBalancerArn":"` + arnLB + `","LoadBalancerName":"web","Scheme":"internet-facing","Type":"application"}]}`,
		"elbv2 describe-listeners":      `{"Listeners":[{"Port":80,"Protocol":"HTTP"},{"Port":443,"Protocol":"HTTPS","SslPolicy":"ELBSecurityPolicy-2016-08"},{"Port":8443,"Protocol":"HTTPS","SslPolicy":"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"}]}`,
		"elb describe-load-balancers":   `{"LoadBalancerDescriptions":[{"LoadBalancerName":"legacy","Scheme":"internal","ListenerDescriptions":[{"Listener":{"Protocol":"HTTPS","LoadBalancerPort":443}},{"Listener":{"Protocol":"HTTP","LoadBalancerPort":80}}]}]}`,
		"acm list-certificates":         `{"CertificateSummaryList":[{"CertificateArn":"arn:aws:acm:eu-west-1:123456789012:certificate/x","DomainName":"www.example.com"}]}`,
		"acm describe-certificate":      `{"Certificate":{"KeyAlgorithm":"EC_prime256v1","Type":"AMAZON_ISSUED","NotAfter":"2027-06-01T00:00:00Z","InUseBy":["` + arnLB + `"]}}`,
		"acm-pca list-certificate-authorities": `{"CertificateAuthorities":[
			{"Arn":"arn:aws:acm-pca:eu-west-1:123456789012:certificate-authority/a","Status":"ACTIVE","Type":"ROOT","CertificateAuthorityConfiguration":{"KeyAlgorithm":"ML_DSA_65","SigningAlgorithm":"ML_DSA_65","Subject":{"CommonName":"pq-root"}}},
			{"Arn":"arn:aws:acm-pca:eu-west-1:123456789012:certificate-authority/b","Status":"ACTIVE","Type":"SUBORDINATE","CertificateAuthorityConfiguration":{"KeyAlgorithm":"RSA_2048","SigningAlgorithm":"SHA256WITHRSA","Subject":{"CommonName":"old-sub"}}},
			{"Arn":"arn:aws:acm-pca:eu-west-1:123456789012:certificate-authority/c","Status":"DELETED","CertificateAuthorityConfiguration":{"KeyAlgorithm":"RSA_2048"}}]}`,
		"kms list-keys":                      `{"Keys":[{"KeyId":"k1","KeyArn":"arn:aws:kms:eu-west-1:123456789012:key/k1"},{"KeyId":"k2","KeyArn":"arn:aws:kms:eu-west-1:123456789012:key/k2"},{"KeyId":"k3","KeyArn":"arn:aws:kms:eu-west-1:123456789012:key/k3"},{"KeyId":"k4","KeyArn":"arn:aws:kms:eu-west-1:123456789012:key/k4"}]}`,
		"kms list-aliases":                   `{"Aliases":[{"AliasName":"alias/signing","TargetKeyId":"k1"},{"AliasName":"alias/aws/s3","TargetKeyId":"k4"}]}`,
		"kms describe-key k1":                `{"KeyMetadata":{"KeySpec":"ML_DSA_65","KeyUsage":"SIGN_VERIFY","KeyManager":"CUSTOMER","KeyState":"Enabled"}}`,
		"kms describe-key k2":                `{"KeyMetadata":{"KeySpec":"RSA_2048","KeyUsage":"SIGN_VERIFY","KeyManager":"CUSTOMER","KeyState":"Enabled"}}`,
		"kms describe-key k3":                `{"KeyMetadata":{"KeySpec":"SYMMETRIC_DEFAULT","KeyUsage":"ENCRYPT_DECRYPT","KeyManager":"CUSTOMER","KeyState":"Enabled"}}`,
		"s3api list-buckets":                 `{"Buckets":[{"Name":"open-bucket","BucketRegion":"eu-west-1"},{"Name":"tls-bucket","BucketRegion":"eu-west-1"}]}`,
		"s3api get-bucket-policy tls-bucket": `{"Policy":"{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Deny\",\"Principal\":\"*\",\"Action\":\"s3:*\",\"Condition\":{\"Bool\":{\"aws:SecureTransport\":\"false\"}}},{\"Effect\":\"Deny\",\"Principal\":\"*\",\"Action\":\"s3:*\",\"Condition\":{\"NumericLessThan\":{\"s3:TlsVersion\":\"1.3\"}}}]}"}`,
		"cloudfront list-distributions":      `{"DistributionList":{"Items":[{"Id":"E1","DomainName":"d1.cloudfront.net","Enabled":true,"Aliases":{"Items":["cdn.example.com"]},"ViewerCertificate":{"MinimumProtocolVersion":"TLSv1.2_2021","CloudFrontDefaultCertificate":false},"Origins":{"Items":[{"Id":"o1","DomainName":"origin.example.com","CustomOriginConfig":{"OriginProtocolPolicy":"http-only","OriginSslProtocols":{"Items":["TLSv1.2"]}}}]}}]}}`,
	}, errs: map[string]string{
		"s3api get-bucket-policy open-bucket": "An error occurred (NoSuchBucketPolicy) when calling the GetBucketPolicy operation: The bucket policy does not exist",
	}}
}

func byID(t *testing.T, f *fakeAWS, opt AWSOptions) (map[string]int, map[string]bool, []string) {
	t.Helper()
	withFake(t, f)
	res, notes := AWS(context.Background(), opt)
	pts := map[string]int{}
	alarm := map[string]bool{}
	for _, r := range res {
		if r.Provider != "aws" || r.Region == "" {
			t.Errorf("%s: provider %q region %q", r.ID, r.Provider, r.Region)
		}
		pts[r.Kind+" "+r.ID] = r.Score.Points
		alarm[r.Kind+" "+r.ID] = r.Score.Alarm
	}
	return pts, alarm, notes
}

func TestAWSRegionInventory(t *testing.T) {
	f := baseFake()
	pts, alarm, notes := byID(t, f, AWSOptions{Region: "eu-west-1"})

	want := map[string]struct {
		points int
		alarm  bool
	}{
		"elbv2-listener web:443":          {15, true},
		"elbv2-listener web:8443":         {90, false},
		"elb-listener legacy:443":         {15, true},
		"acm-certificate www.example.com": {60, false},
		"acm-pca pq-root":                 {90, false},
		"acm-pca old-sub":                 {50, false},
		"kms-key alias/signing":           {90, false},
		"kms-key k2":                      {50, false},
		"s3-bucket open-bucket":           {45, false},
		"s3-bucket tls-bucket":            {85, false},
		"cloudfront cdn.example.com":      {40, false},
	}
	for k, w := range want {
		got, ok := pts[k]
		if !ok {
			t.Errorf("missing %s; have %v", k, pts)
			continue
		}
		if got != w.points || alarm[k] != w.alarm {
			t.Errorf("%s = %d alarm=%v, want %d alarm=%v", k, got, alarm[k], w.points, w.alarm)
		}
	}
	for _, k := range []string{"elbv2-listener web:80", "elb-listener legacy:80", "kms-key k3", "kms-key k4"} {
		if _, ok := pts[k]; ok {
			t.Errorf("%s should not be graded", k)
		}
	}
	joined := strings.Join(notes, "\n")
	if !strings.Contains(joined, "Region eu-west-1 (from --region)") {
		t.Errorf("region note missing: %s", joined)
	}
	if !strings.Contains(joined, "kms: 1 symmetric") {
		t.Errorf("kms skip note missing: %s", joined)
	}
	for _, c := range f.calls {
		if len(c) < 2 || c[1] == "configure" {
			continue
		}
		s := strings.Join(c, " ")
		if !strings.Contains(s, "--region eu-west-1") || !strings.Contains(s, "--output json") {
			t.Errorf("call without region/output: %s", s)
		}
		if strings.Contains(s, "--profile") {
			t.Errorf("profile passed without --profile: %s", s)
		}
	}
}

func TestAWSRegionFallback(t *testing.T) {
	f := baseFake()
	f.resp["configure get region"] = "ap-southeast-2\n"
	t.Setenv("AWS_REGION", "")
	t.Setenv("AWS_DEFAULT_REGION", "")
	_, _, notes := byID(t, f, AWSOptions{Profile: "audit", Services: []string{"s3"}})
	if !strings.Contains(notes[0], "Region ap-southeast-2 (from the AWS CLI config), profile audit") {
		t.Errorf("note = %q", notes[0])
	}
	for _, c := range f.calls {
		s := strings.Join(c, " ")
		if !strings.Contains(s, "--profile audit") {
			t.Errorf("call without profile: %s", s)
		}
		if strings.Contains(s, "elbv2") || strings.Contains(s, "kms") {
			t.Errorf("--services s3 still called %s", s)
		}
	}

	t.Setenv("AWS_REGION", "us-east-2")
	f2 := baseFake()
	_, _, notes = byID(t, f2, AWSOptions{Services: []string{"alb"}})
	if !strings.Contains(notes[0], "Region us-east-2 (from AWS_REGION)") {
		t.Errorf("note = %q", notes[0])
	}
}

func TestAWSNoRegion(t *testing.T) {
	t.Setenv("AWS_REGION", "")
	t.Setenv("AWS_DEFAULT_REGION", "")
	f := baseFake()
	f.errs["configure get region"] = "exit status 1"
	res, _, notes := func() (map[string]int, map[string]bool, []string) { return byID(t, f, AWSOptions{}) }()
	if len(res) != 0 || len(notes) != 1 || !strings.Contains(notes[0], "No AWS region") {
		t.Errorf("res=%v notes=%v", res, notes)
	}
}

func TestAWSDeniedServiceIsANote(t *testing.T) {
	f := baseFake()
	delete(f.resp, "kms list-keys")
	_, _, notes := byID(t, f, AWSOptions{Region: "eu-west-1", Services: []string{"kms"}})
	if !strings.Contains(strings.Join(notes, "\n"), "kms: skipped, these credentials cannot read it") {
		t.Errorf("notes = %v", notes)
	}
}

func TestS3PolicyTLS(t *testing.T) {
	cases := []struct {
		policy string
		tls    bool
		min    string
	}{
		{"", false, ""},
		{`{"Statement":{"Effect":"Deny","Condition":{"Bool":{"aws:SecureTransport":false}}}}`, true, ""},
		{`{"Statement":[{"Effect":"Allow","Condition":{"Bool":{"aws:SecureTransport":"false"}}}]}`, false, ""},
		{`{"Statement":[{"Effect":"Deny","Condition":{"NumericLessThan":{"s3:TlsVersion":["1.2"]}}}]}`, false, "1.2"},
		{`not json`, false, ""},
	}
	for _, c := range cases {
		tls, min := s3PolicyTLS(c.policy)
		if tls != c.tls || min != c.min {
			t.Errorf("%s: got %v %q, want %v %q", c.policy, tls, min, c.tls, c.min)
		}
	}
}

func TestCloudFrontDefaultCertIsOld(t *testing.T) {
	sc := CloudFrontScore("d1.cloudfront.net", "E1", "TLSv1.2_2021", true)
	if !sc.Alarm {
		t.Errorf("default certificate allows TLS 1.0; want alarm, got %+v", sc)
	}
}

func moreFake() *fakeAWS {
	f := baseFake()
	for k, v := range map[string]string{
		"apigateway get-domain-names":   `{"items":[{"domainName":"api.example.com","securityPolicy":"SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09","endpointConfiguration":{"types":["REGIONAL"]}},{"domainName":"old.example.com","securityPolicy":"TLS_1_0"}]}`,
		"apigateway get-rest-apis":      `{"items":[{"id":"a1","name":"orders"},{"id":"a2","name":"billing","securityPolicy":"TLS_1_2"}]}`,
		"apigatewayv2 get-domain-names": `{"Items":[{"DomainName":"ws.example.com","DomainNameConfigurations":[{"SecurityPolicy":"TLS_1_2","EndpointType":"REGIONAL"}]}]}`,
		"rds describe-db-clusters": `{"DBClusters":[
			{"DBClusterIdentifier":"pg18","Engine":"aurora-postgresql","EngineVersion":"18.1","DBClusterParameterGroup":"pq-pg"},
			{"DBClusterIdentifier":"pg18-default","Engine":"aurora-postgresql","EngineVersion":"18.1","DBClusterParameterGroup":"default.aurora-postgresql18"},
			{"DBClusterIdentifier":"my84","Engine":"aurora-mysql","EngineVersion":"8.4.8","DBClusterParameterGroup":"x"},
			{"DBClusterIdentifier":"my80","Engine":"aurora-mysql","EngineVersion":"8.0.mysql_aurora.3.08.0","DBClusterParameterGroup":"x"},
			{"DBClusterIdentifier":"docs","Engine":"docdb","EngineVersion":"8.0.3","DBClusterParameterGroup":"x"}]}`,
		"rds describe-db-instances": `{"DBInstances":[
			{"DBInstanceIdentifier":"pg18-1","DBClusterIdentifier":"pg18","Engine":"aurora-postgresql","EngineVersion":"18.1"},
			{"DBInstanceIdentifier":"pg16","Engine":"postgres","EngineVersion":"16.4","DBParameterGroups":[{"DBParameterGroupName":"default.postgres16"}]},
			{"DBInstanceIdentifier":"sql","Engine":"sqlserver-se","EngineVersion":"16.00","DBParameterGroups":[{"DBParameterGroupName":"default.sqlserver"}]}]}`,
		"rds describe-db-cluster-parameters": `[]`,
		"ec2 describe-vpn-connections": `{"VpnConnections":[
			{"VpnConnectionId":"vpn-pq","State":"available","Options":{"TunnelOptions":[
				{"IkeVersions":[{"Value":"ikev2"}],"Phase1AdditionalKeyExchanges":[{"AdditionalKeyExchangeRound":1,"KeyExchangeMethods":[{"Value":36}],"Requirement":"required"}],"Phase2AdditionalKeyExchanges":[{"AdditionalKeyExchangeRound":1,"KeyExchangeMethods":[{"Value":36}],"Requirement":"required"}]},
				{"IkeVersions":[{"Value":"ikev2"}],"Phase1AdditionalKeyExchanges":[{"AdditionalKeyExchangeRound":1,"KeyExchangeMethods":[{"Value":36}],"Requirement":"required"}],"Phase2AdditionalKeyExchanges":[{"AdditionalKeyExchangeRound":1,"KeyExchangeMethods":[{"Value":36}],"Requirement":"required"}]}]}},
			{"VpnConnectionId":"vpn-old","State":"available","Options":{"TunnelOptions":[{},{}]}},
			{"VpnConnectionId":"vpn-gone","State":"deleted"}]}`,
		"transfer list-servers":             `{"Servers":[{"ServerId":"s-pq"},{"ServerId":"s-old"},{"ServerId":"s-ftps"}]}`,
		"transfer describe-security-policy": `{"SecurityPolicy":{"SshKexs":["mlkem768x25519-sha256","curve25519-sha256"]}}`,
		"opensearch list-domain-names":      `{"DomainNames":[{"DomainName":"logs"},{"DomainName":"search"}]}`,
	} {
		f.resp[k] = v
	}
	f.resp["rds describe-db-cluster-parameters pq-pg"] = `[{"ParameterValue":"X25519MLKEM768:X25519"}]`
	f.resp["transfer describe-server s-pq"] = `{"Server":{"SecurityPolicyName":"TransferSecurityPolicy-2025-03","Protocols":["SFTP"]}}`
	f.resp["transfer describe-server s-old"] = `{"Server":{"SecurityPolicyName":"TransferSecurityPolicy-2018-11","Protocols":["SFTP"]}}`
	f.resp["transfer describe-server s-ftps"] = `{"Server":{"SecurityPolicyName":"TransferSecurityPolicy-2024-01","Protocols":["FTPS"]}}`
	f.resp["opensearch describe-domain logs"] = `{"DomainStatus":{"DomainEndpointOptions":{"TLSSecurityPolicy":"Policy-Min-TLS-1-0-2019-07","EnforceHTTPS":true}}}`
	f.resp["opensearch describe-domain search"] = `{"DomainStatus":{"DomainEndpointOptions":{"TLSSecurityPolicy":"Policy-Min-TLS-1-2-PFS-2023-10","EnforceHTTPS":true}}}`
	return f
}

func TestAWSMoreServices(t *testing.T) {
	f := moreFake()
	pts, alarm, notes := byID(t, f, AWSOptions{Region: "eu-west-1", Services: []string{"apigateway", "rds", "vpn", "transfer", "opensearch"}})
	want := map[string]struct {
		points int
		alarm  bool
	}{
		"apigateway-domain api.example.com":  {90, false},
		"apigateway-domain old.example.com":  {15, true},
		"apigateway-rest-api billing (a2)":   {60, false},
		"apigatewayv2-domain ws.example.com": {60, false},
		"rds-cluster pg18":                   {90, false},
		"rds-cluster pg18-default":           {55, false},
		"rds-cluster my84":                   {85, false},
		"rds-cluster my80":                   {50, false},
		"rds-cluster docs":                   {85, false},
		"rds-instance pg16":                  {50, false},
		"rds-instance sql":                   {50, false},
		"vpn-connection vpn-pq":              {90, false},
		"vpn-connection vpn-old":             {50, false},
		"transfer-server s-pq":               {90, false},
		"transfer-server s-old":              {15, true},
		"transfer-server s-ftps":             {60, false},
		"opensearch-domain logs":             {15, true},
		"opensearch-domain search":           {60, false},
	}
	for k, w := range want {
		got, ok := pts[k]
		if !ok {
			t.Errorf("missing %s; notes %v", k, notes)
			continue
		}
		if got != w.points || alarm[k] != w.alarm {
			t.Errorf("%s = %d alarm=%v, want %d alarm=%v", k, got, alarm[k], w.points, w.alarm)
		}
	}
	for _, k := range []string{"rds-instance pg18-1", "vpn-connection vpn-gone", "apigateway-rest-api orders (a1)"} {
		if _, ok := pts[k]; ok {
			t.Errorf("%s should not be graded", k)
		}
	}
}

func TestVersionAtLeast(t *testing.T) {
	cases := []struct {
		v, need   string
		ok, known bool
	}{
		{"8.4.8", "8.4.8", true, true},
		{"8.4.10", "8.4.8", true, true},
		{"8.4.7", "8.4.8", false, true},
		{"8.0.mysql_aurora.3.08.0", "8.4.8", false, true},
		{"8.4.mysql_aurora.4.0", "8.4.8", false, false},
		{"9.0", "8.4.8", true, true},
	}
	for _, c := range cases {
		ok, known := versionAtLeast(c.v, c.need)
		if ok != c.ok || known != c.known {
			t.Errorf("%s >= %s: got %v %v", c.v, c.need, ok, known)
		}
	}
}

func TestVPNOptionalAndIKEv1(t *testing.T) {
	var tun vpnTunnel
	if err := json.Unmarshal([]byte(`{"Phase1AdditionalKeyExchanges":[{"KeyExchangeMethods":[{"Value":37}],"Requirement":"optional"}],"Phase2AdditionalKeyExchanges":[{"KeyExchangeMethods":[{"Value":37}],"Requirement":"optional"}]}`), &tun); err != nil {
		t.Fatal(err)
	}
	sc := VPNScore("v", []vpnTunnel{tun, tun})
	// No IkeVersions means IKEv1 is allowed, which caps the grade.
	if sc.Points != 60 {
		t.Errorf("optional PQ with IKEv1 allowed = %d, want 60", sc.Points)
	}
	tun.IkeVersions = []struct{ Value string }{{"ikev2"}}
	if sc := VPNScore("v", []vpnTunnel{tun, tun}); sc.Points != 80 {
		t.Errorf("optional PQ, ikev2 only = %d, want 80", sc.Points)
	}
}
