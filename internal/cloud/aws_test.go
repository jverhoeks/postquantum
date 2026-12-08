package cloud

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	acmtypes "github.com/aws/aws-sdk-go-v2/service/acm/types"
	"github.com/aws/aws-sdk-go-v2/service/acmpca"
	pcatypes "github.com/aws/aws-sdk-go-v2/service/acmpca/types"
	"github.com/aws/aws-sdk-go-v2/service/apigateway"
	apigwtypes "github.com/aws/aws-sdk-go-v2/service/apigateway/types"
	"github.com/aws/aws-sdk-go-v2/service/apigatewayv2"
	apigw2types "github.com/aws/aws-sdk-go-v2/service/apigatewayv2/types"
	"github.com/aws/aws-sdk-go-v2/service/cloudfront"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudfront/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	elb "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancing"
	elbtypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancing/types"
	elbv2 "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbv2types "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/opensearch"
	ostypes "github.com/aws/aws-sdk-go-v2/service/opensearch/types"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/aws-sdk-go-v2/service/transfer"
	transfertypes "github.com/aws/aws-sdk-go-v2/service/transfer/types"
	"github.com/aws/smithy-go"
	"github.com/jverhoeks/postquantum/internal/model"
	"github.com/jverhoeks/postquantum/internal/score"
)

// The fakes answer the SDK calls from canned values. A missing value is an
// AccessDenied API error, the way a narrow IAM policy looks.

var errDenied = &smithy.GenericAPIError{Code: "AccessDenied", Message: "not authorized"}

// page picks page n of pages from a token; "" is page 0. next is the token
// for the following page, or nil on the last one.
func page[T any](pages [][]T, token *string) (items []T, next *string) {
	n, _ := strconv.Atoi(aws.ToString(token))
	if n >= len(pages) {
		return nil, nil
	}
	if n+1 < len(pages) {
		next = aws.String(strconv.Itoa(n + 1))
	}
	return pages[n], next
}

type fakeSTS struct{ err error }

func (f fakeSTS) GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &sts.GetCallerIdentityOutput{Account: aws.String("123456789012")}, nil
}

type fakeELBv2 struct {
	lbs       [][]elbv2types.LoadBalancer
	listeners map[string][]elbv2types.Listener
	mu        sync.Mutex
	lbCalls   int
}

func (f *fakeELBv2) DescribeLoadBalancers(_ context.Context, in *elbv2.DescribeLoadBalancersInput, _ ...func(*elbv2.Options)) (*elbv2.DescribeLoadBalancersOutput, error) {
	f.mu.Lock()
	f.lbCalls++
	f.mu.Unlock()
	if f.lbs == nil {
		return nil, errDenied
	}
	items, next := page(f.lbs, in.Marker)
	return &elbv2.DescribeLoadBalancersOutput{LoadBalancers: items, NextMarker: next}, nil
}

func (f *fakeELBv2) DescribeListeners(_ context.Context, in *elbv2.DescribeListenersInput, _ ...func(*elbv2.Options)) (*elbv2.DescribeListenersOutput, error) {
	l, ok := f.listeners[aws.ToString(in.LoadBalancerArn)]
	if !ok {
		return nil, errDenied
	}
	return &elbv2.DescribeListenersOutput{Listeners: l}, nil
}

type fakeELB struct {
	lbs []elbtypes.LoadBalancerDescription
}

func (f fakeELB) DescribeLoadBalancers(context.Context, *elb.DescribeLoadBalancersInput, ...func(*elb.Options)) (*elb.DescribeLoadBalancersOutput, error) {
	return &elb.DescribeLoadBalancersOutput{LoadBalancerDescriptions: f.lbs}, nil
}

type fakeACM struct {
	certs  []acmtypes.CertificateSummary
	detail map[string]*acmtypes.CertificateDetail
}

func (f fakeACM) ListCertificates(context.Context, *acm.ListCertificatesInput, ...func(*acm.Options)) (*acm.ListCertificatesOutput, error) {
	return &acm.ListCertificatesOutput{CertificateSummaryList: f.certs}, nil
}

func (f fakeACM) DescribeCertificate(_ context.Context, in *acm.DescribeCertificateInput, _ ...func(*acm.Options)) (*acm.DescribeCertificateOutput, error) {
	d, ok := f.detail[aws.ToString(in.CertificateArn)]
	if !ok {
		return nil, errDenied
	}
	return &acm.DescribeCertificateOutput{Certificate: d}, nil
}

type fakePCA struct {
	cas []pcatypes.CertificateAuthority
}

func (f fakePCA) ListCertificateAuthorities(context.Context, *acmpca.ListCertificateAuthoritiesInput, ...func(*acmpca.Options)) (*acmpca.ListCertificateAuthoritiesOutput, error) {
	return &acmpca.ListCertificateAuthoritiesOutput{CertificateAuthorities: f.cas}, nil
}

type fakeKMS struct {
	keys    []kmstypes.KeyListEntry
	aliases []kmstypes.AliasListEntry
	meta    map[string]*kmstypes.KeyMetadata
}

func (f fakeKMS) ListKeys(context.Context, *kms.ListKeysInput, ...func(*kms.Options)) (*kms.ListKeysOutput, error) {
	if f.keys == nil {
		return nil, errDenied
	}
	return &kms.ListKeysOutput{Keys: f.keys}, nil
}

func (f fakeKMS) ListAliases(context.Context, *kms.ListAliasesInput, ...func(*kms.Options)) (*kms.ListAliasesOutput, error) {
	return &kms.ListAliasesOutput{Aliases: f.aliases}, nil
}

func (f fakeKMS) DescribeKey(_ context.Context, in *kms.DescribeKeyInput, _ ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	m, ok := f.meta[aws.ToString(in.KeyId)]
	if !ok {
		return nil, errDenied
	}
	return &kms.DescribeKeyOutput{KeyMetadata: m}, nil
}

type fakeS3 struct {
	buckets  []string
	policies map[string]string
	errs     map[string]error
	mu       sync.Mutex
	regions  []string // BucketRegion of every ListBuckets call
}

func (f *fakeS3) ListBuckets(_ context.Context, in *s3.ListBucketsInput, _ ...func(*s3.Options)) (*s3.ListBucketsOutput, error) {
	f.mu.Lock()
	f.regions = append(f.regions, aws.ToString(in.BucketRegion))
	f.mu.Unlock()
	var out []s3types.Bucket
	for _, b := range f.buckets {
		out = append(out, s3types.Bucket{Name: aws.String(b), BucketRegion: in.BucketRegion})
	}
	return &s3.ListBucketsOutput{Buckets: out}, nil
}

func (f *fakeS3) GetBucketPolicy(_ context.Context, in *s3.GetBucketPolicyInput, _ ...func(*s3.Options)) (*s3.GetBucketPolicyOutput, error) {
	b := aws.ToString(in.Bucket)
	if err, ok := f.errs[b]; ok {
		return nil, err
	}
	p, ok := f.policies[b]
	if !ok {
		return nil, &smithy.GenericAPIError{Code: "NoSuchBucketPolicy", Message: "The bucket policy does not exist"}
	}
	return &s3.GetBucketPolicyOutput{Policy: aws.String(p)}, nil
}

type fakeCloudFront struct{ items []cftypes.DistributionSummary }

func (f fakeCloudFront) ListDistributions(context.Context, *cloudfront.ListDistributionsInput, ...func(*cloudfront.Options)) (*cloudfront.ListDistributionsOutput, error) {
	return &cloudfront.ListDistributionsOutput{DistributionList: &cftypes.DistributionList{Items: f.items}}, nil
}

type fakeAPIGW struct {
	domains [][]apigwtypes.DomainName
	apis    []apigwtypes.RestApi
}

func (f fakeAPIGW) GetDomainNames(_ context.Context, in *apigateway.GetDomainNamesInput, _ ...func(*apigateway.Options)) (*apigateway.GetDomainNamesOutput, error) {
	items, next := page(f.domains, in.Position)
	return &apigateway.GetDomainNamesOutput{Items: items, Position: next}, nil
}

func (f fakeAPIGW) GetRestApis(context.Context, *apigateway.GetRestApisInput, ...func(*apigateway.Options)) (*apigateway.GetRestApisOutput, error) {
	return &apigateway.GetRestApisOutput{Items: f.apis}, nil
}

type fakeAPIGW2 struct{ domains [][]apigw2types.DomainName }

func (f fakeAPIGW2) GetDomainNames(_ context.Context, in *apigatewayv2.GetDomainNamesInput, _ ...func(*apigatewayv2.Options)) (*apigatewayv2.GetDomainNamesOutput, error) {
	items, next := page(f.domains, in.NextToken)
	return &apigatewayv2.GetDomainNamesOutput{Items: items, NextToken: next}, nil
}

type fakeRDS struct {
	clusters  []rdstypes.DBCluster
	instances []rdstypes.DBInstance
	cparams   map[string][][]rdstypes.Parameter
	params    map[string][][]rdstypes.Parameter
}

func (f fakeRDS) DescribeDBClusters(context.Context, *rds.DescribeDBClustersInput, ...func(*rds.Options)) (*rds.DescribeDBClustersOutput, error) {
	return &rds.DescribeDBClustersOutput{DBClusters: f.clusters}, nil
}

func (f fakeRDS) DescribeDBInstances(context.Context, *rds.DescribeDBInstancesInput, ...func(*rds.Options)) (*rds.DescribeDBInstancesOutput, error) {
	return &rds.DescribeDBInstancesOutput{DBInstances: f.instances}, nil
}

func (f fakeRDS) DescribeDBClusterParameters(_ context.Context, in *rds.DescribeDBClusterParametersInput, _ ...func(*rds.Options)) (*rds.DescribeDBClusterParametersOutput, error) {
	items, next := page(f.cparams[aws.ToString(in.DBClusterParameterGroupName)], in.Marker)
	return &rds.DescribeDBClusterParametersOutput{Parameters: items, Marker: next}, nil
}

func (f fakeRDS) DescribeDBParameters(_ context.Context, in *rds.DescribeDBParametersInput, _ ...func(*rds.Options)) (*rds.DescribeDBParametersOutput, error) {
	items, next := page(f.params[aws.ToString(in.DBParameterGroupName)], in.Marker)
	return &rds.DescribeDBParametersOutput{Parameters: items, Marker: next}, nil
}

type fakeEC2 struct{ vpns []ec2types.VpnConnection }

func (f fakeEC2) DescribeVpnConnections(context.Context, *ec2.DescribeVpnConnectionsInput, ...func(*ec2.Options)) (*ec2.DescribeVpnConnectionsOutput, error) {
	return &ec2.DescribeVpnConnectionsOutput{VpnConnections: f.vpns}, nil
}

type fakeTransfer struct {
	servers  map[string]*transfertypes.DescribedServer
	order    []string
	policies map[string][]string
}

func (f fakeTransfer) ListServers(context.Context, *transfer.ListServersInput, ...func(*transfer.Options)) (*transfer.ListServersOutput, error) {
	var out []transfertypes.ListedServer
	for _, id := range f.order {
		out = append(out, transfertypes.ListedServer{ServerId: aws.String(id)})
	}
	return &transfer.ListServersOutput{Servers: out}, nil
}

func (f fakeTransfer) DescribeServer(_ context.Context, in *transfer.DescribeServerInput, _ ...func(*transfer.Options)) (*transfer.DescribeServerOutput, error) {
	s, ok := f.servers[aws.ToString(in.ServerId)]
	if !ok {
		return nil, errDenied
	}
	return &transfer.DescribeServerOutput{Server: s}, nil
}

func (f fakeTransfer) DescribeSecurityPolicy(_ context.Context, in *transfer.DescribeSecurityPolicyInput, _ ...func(*transfer.Options)) (*transfer.DescribeSecurityPolicyOutput, error) {
	k, ok := f.policies[aws.ToString(in.SecurityPolicyName)]
	if !ok {
		return nil, errDenied
	}
	return &transfer.DescribeSecurityPolicyOutput{SecurityPolicy: &transfertypes.DescribedSecurityPolicy{SshKexs: k}}, nil
}

type fakeOpenSearch struct {
	order   []string
	domains map[string]*ostypes.DomainEndpointOptions
}

func (f fakeOpenSearch) ListDomainNames(context.Context, *opensearch.ListDomainNamesInput, ...func(*opensearch.Options)) (*opensearch.ListDomainNamesOutput, error) {
	var out []ostypes.DomainInfo
	for _, n := range f.order {
		out = append(out, ostypes.DomainInfo{DomainName: aws.String(n)})
	}
	return &opensearch.ListDomainNamesOutput{DomainNames: out}, nil
}

func (f fakeOpenSearch) DescribeDomain(_ context.Context, in *opensearch.DescribeDomainInput, _ ...func(*opensearch.Options)) (*opensearch.DescribeDomainOutput, error) {
	o, ok := f.domains[aws.ToString(in.DomainName)]
	if !ok {
		return nil, errDenied
	}
	return &opensearch.DescribeDomainOutput{DomainStatus: &ostypes.DomainStatus{DomainEndpointOptions: o}}, nil
}

const arnLB = "arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/app/web/abc"
const arnLB2 = "arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/net/api/def"

func https(port int32, policy string) elbv2types.Listener {
	return elbv2types.Listener{Port: aws.Int32(port), Protocol: elbv2types.ProtocolEnumHttps, SslPolicy: aws.String(policy)}
}

func mlkemRound(req ec2types.AdditionalKeyExchangeRequirement, method int32) []ec2types.VpnAdditionalKeyExchange {
	return []ec2types.VpnAdditionalKeyExchange{{
		AdditionalKeyExchangeRound: aws.Int32(1),
		KeyExchangeMethods:         []ec2types.AdditionalKeyExchangeMethodsListValue{{Value: aws.Int32(method)}},
		Requirement:                req,
	}}
}

func ikev2() []ec2types.IKEVersionsListValue {
	return []ec2types.IKEVersionsListValue{{Value: aws.String("ikev2")}}
}

func caARN(s string) *string {
	return aws.String("arn:aws:acm-pca:eu-west-1:123456789012:certificate-authority/" + s)
}

func keyARN(s string) *string { return aws.String("arn:aws:kms:eu-west-1:123456789012:key/" + s) }

// fakeClients is a region with one or more resources of every kind.
func fakeClients() *awsClients {
	certARN := "arn:aws:acm:eu-west-1:123456789012:certificate/x"
	notAfter := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	tlsPolicy := `{"Version":"2012-10-17","Statement":[` +
		`{"Effect":"Deny","Principal":"*","Action":"s3:*","Condition":{"Bool":{"aws:SecureTransport":"false"}}},` +
		`{"Effect":"Deny","Principal":"*","Action":"s3:*","Condition":{"NumericLessThan":{"s3:TlsVersion":"1.3"}}}]}`
	ssl := func(v string) []rdstypes.Parameter {
		return []rdstypes.Parameter{{ParameterName: aws.String("ssl_groups"), ParameterValue: aws.String(v)}}
	}
	other := []rdstypes.Parameter{{ParameterName: aws.String("rds.force_ssl"), ParameterValue: aws.String("1")}}
	return &awsClients{
		region: "eu-west-1",
		sts:    fakeSTS{},
		elbv2: &fakeELBv2{
			// Two pages, so the paginator has to follow NextMarker.
			lbs: [][]elbv2types.LoadBalancer{
				{{LoadBalancerArn: aws.String(arnLB), LoadBalancerName: aws.String("web"), Scheme: "internet-facing", Type: "application"}},
				{{LoadBalancerArn: aws.String(arnLB2), LoadBalancerName: aws.String("api"), Scheme: "internal", Type: "network"}},
			},
			listeners: map[string][]elbv2types.Listener{
				arnLB: {
					{Port: aws.Int32(80), Protocol: elbv2types.ProtocolEnumHttp},
					https(443, "ELBSecurityPolicy-2016-08"),
					https(8443, "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"),
				},
				arnLB2: {{Port: aws.Int32(443), Protocol: elbv2types.ProtocolEnumTls, SslPolicy: aws.String("ELBSecurityPolicy-TLS13-1-2-2021-06")}},
			},
		},
		elb: fakeELB{lbs: []elbtypes.LoadBalancerDescription{{
			LoadBalancerName: aws.String("legacy"), Scheme: aws.String("internal"),
			ListenerDescriptions: []elbtypes.ListenerDescription{
				{Listener: &elbtypes.Listener{Protocol: aws.String("HTTPS"), LoadBalancerPort: 443}},
				{Listener: &elbtypes.Listener{Protocol: aws.String("HTTP"), LoadBalancerPort: 80}},
			},
		}}},
		acm: fakeACM{
			certs: []acmtypes.CertificateSummary{{CertificateArn: aws.String(certARN), DomainName: aws.String("www.example.com")}},
			detail: map[string]*acmtypes.CertificateDetail{certARN: {
				KeyAlgorithm: acmtypes.KeyAlgorithm("EC_prime256v1"), Type: acmtypes.CertificateTypeAmazonIssued,
				NotAfter: &notAfter, InUseBy: []string{arnLB},
			}},
		},
		pca: fakePCA{cas: []pcatypes.CertificateAuthority{
			{Arn: caARN("a"), Status: "ACTIVE", Type: "ROOT", CertificateAuthorityConfiguration: &pcatypes.CertificateAuthorityConfiguration{
				KeyAlgorithm: "ML_DSA_65", SigningAlgorithm: "ML_DSA_65", Subject: &pcatypes.ASN1Subject{CommonName: aws.String("pq-root")}}},
			{Arn: caARN("b"), Status: "ACTIVE", Type: "SUBORDINATE", CertificateAuthorityConfiguration: &pcatypes.CertificateAuthorityConfiguration{
				KeyAlgorithm: "RSA_2048", SigningAlgorithm: "SHA256WITHRSA", Subject: &pcatypes.ASN1Subject{CommonName: aws.String("old-sub")}}},
			{Arn: caARN("c"), Status: pcatypes.CertificateAuthorityStatusDeleted, CertificateAuthorityConfiguration: &pcatypes.CertificateAuthorityConfiguration{KeyAlgorithm: "RSA_2048"}},
		}},
		kms: fakeKMS{
			keys: []kmstypes.KeyListEntry{
				{KeyId: aws.String("k1"), KeyArn: keyARN("k1")}, {KeyId: aws.String("k2"), KeyArn: keyARN("k2")},
				{KeyId: aws.String("k3"), KeyArn: keyARN("k3")}, {KeyId: aws.String("k4"), KeyArn: keyARN("k4")},
			},
			aliases: []kmstypes.AliasListEntry{
				{AliasName: aws.String("alias/signing"), TargetKeyId: aws.String("k1")},
				{AliasName: aws.String("alias/aws/s3"), TargetKeyId: aws.String("k4")},
			},
			meta: map[string]*kmstypes.KeyMetadata{
				"k1": {KeySpec: "ML_DSA_65", KeyUsage: "SIGN_VERIFY", KeyManager: "CUSTOMER", KeyState: "Enabled"},
				"k2": {KeySpec: "RSA_2048", KeyUsage: "SIGN_VERIFY", KeyManager: "CUSTOMER", KeyState: "Enabled"},
				"k3": {KeySpec: "SYMMETRIC_DEFAULT", KeyUsage: "ENCRYPT_DECRYPT", KeyManager: "CUSTOMER", KeyState: "Enabled"},
			},
		},
		s3: &fakeS3{
			buckets:  []string{"open-bucket", "tls-bucket", "locked-bucket"},
			policies: map[string]string{"tls-bucket": tlsPolicy},
			errs:     map[string]error{"locked-bucket": errDenied},
		},
		cloudfront: fakeCloudFront{items: []cftypes.DistributionSummary{{
			Id: aws.String("E1"), DomainName: aws.String("d1.cloudfront.net"), Enabled: aws.Bool(true),
			Aliases:           &cftypes.Aliases{Items: []string{"cdn.example.com"}},
			ViewerCertificate: &cftypes.ViewerCertificate{MinimumProtocolVersion: "TLSv1.2_2021", CloudFrontDefaultCertificate: aws.Bool(false)},
			Origins: &cftypes.Origins{Items: []cftypes.Origin{{Id: aws.String("o1"), DomainName: aws.String("origin.example.com"),
				CustomOriginConfig: &cftypes.CustomOriginConfig{OriginProtocolPolicy: cftypes.OriginProtocolPolicyHttpOnly,
					OriginSslProtocols: &cftypes.OriginSslProtocols{Items: []cftypes.SslProtocol{cftypes.SslProtocolTLSv12}}}}}},
		}}},
		apigw: fakeAPIGW{
			domains: [][]apigwtypes.DomainName{
				{{DomainName: aws.String("api.example.com"), SecurityPolicy: "SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09",
					EndpointConfiguration: &apigwtypes.EndpointConfiguration{Types: []apigwtypes.EndpointType{"REGIONAL"}}}},
				{{DomainName: aws.String("old.example.com"), SecurityPolicy: "TLS_1_0"}},
			},
			apis: []apigwtypes.RestApi{
				{Id: aws.String("a1"), Name: aws.String("orders")},
				{Id: aws.String("a2"), Name: aws.String("billing"), SecurityPolicy: "TLS_1_2"},
			},
		},
		apigw2: fakeAPIGW2{domains: [][]apigw2types.DomainName{
			{{DomainName: aws.String("ws.example.com"), DomainNameConfigurations: []apigw2types.DomainNameConfiguration{{SecurityPolicy: "TLS_1_2", EndpointType: "REGIONAL"}}}},
			{{DomainName: aws.String("ws-old.example.com"), DomainNameConfigurations: []apigw2types.DomainNameConfiguration{{SecurityPolicy: "TLS_1_0", EndpointType: "REGIONAL"}}}},
		}},
		rds: fakeRDS{
			clusters: []rdstypes.DBCluster{
				{DBClusterIdentifier: aws.String("pg18"), Engine: aws.String("aurora-postgresql"), EngineVersion: aws.String("18.1"), DBClusterParameterGroup: aws.String("pq-pg")},
				{DBClusterIdentifier: aws.String("pg18-default"), Engine: aws.String("aurora-postgresql"), EngineVersion: aws.String("18.1"), DBClusterParameterGroup: aws.String("default.aurora-postgresql18")},
				{DBClusterIdentifier: aws.String("my84"), Engine: aws.String("aurora-mysql"), EngineVersion: aws.String("8.4.8"), DBClusterParameterGroup: aws.String("x")},
				{DBClusterIdentifier: aws.String("my80"), Engine: aws.String("aurora-mysql"), EngineVersion: aws.String("8.0.mysql_aurora.3.08.0"), DBClusterParameterGroup: aws.String("x")},
				{DBClusterIdentifier: aws.String("docs"), Engine: aws.String("docdb"), EngineVersion: aws.String("8.0.3"), DBClusterParameterGroup: aws.String("x")},
			},
			instances: []rdstypes.DBInstance{
				{DBInstanceIdentifier: aws.String("pg18-1"), DBClusterIdentifier: aws.String("pg18"), Engine: aws.String("aurora-postgresql"), EngineVersion: aws.String("18.1")},
				{DBInstanceIdentifier: aws.String("pg16"), Engine: aws.String("postgres"), EngineVersion: aws.String("16.4"),
					DBParameterGroups: []rdstypes.DBParameterGroupStatus{{DBParameterGroupName: aws.String("default.postgres16")}}},
				{DBInstanceIdentifier: aws.String("pg18-solo"), Engine: aws.String("postgres"), EngineVersion: aws.String("18.2"),
					DBParameterGroups: []rdstypes.DBParameterGroupStatus{{DBParameterGroupName: aws.String("solo")}}},
				{DBInstanceIdentifier: aws.String("sql"), Engine: aws.String("sqlserver-se"), EngineVersion: aws.String("16.00"),
					DBParameterGroups: []rdstypes.DBParameterGroupStatus{{DBParameterGroupName: aws.String("default.sqlserver")}}},
			},
			// ssl_groups is on the second page, so the reader has to page.
			cparams: map[string][][]rdstypes.Parameter{"pq-pg": {other, ssl("X25519MLKEM768:X25519")}},
			params:  map[string][][]rdstypes.Parameter{"solo": {other, ssl("X25519MLKEM768:prime256v1")}},
		},
		ec2: fakeEC2{vpns: []ec2types.VpnConnection{
			{VpnConnectionId: aws.String("vpn-pq"), State: ec2types.VpnStateAvailable, Options: &ec2types.VpnConnectionOptions{TunnelOptions: []ec2types.TunnelOption{
				{IkeVersions: ikev2(), Phase1AdditionalKeyExchanges: mlkemRound("required", 36), Phase2AdditionalKeyExchanges: mlkemRound("required", 36)},
				{IkeVersions: ikev2(), Phase1AdditionalKeyExchanges: mlkemRound("required", 36), Phase2AdditionalKeyExchanges: mlkemRound("required", 36)},
			}}},
			{VpnConnectionId: aws.String("vpn-old"), State: ec2types.VpnStateAvailable, Options: &ec2types.VpnConnectionOptions{TunnelOptions: []ec2types.TunnelOption{{}, {}}}},
			{VpnConnectionId: aws.String("vpn-gone"), State: ec2types.VpnStateDeleted},
		}},
		transfer: fakeTransfer{
			order: []string{"s-pq", "s-old", "s-ftps"},
			servers: map[string]*transfertypes.DescribedServer{
				"s-pq":   {SecurityPolicyName: aws.String("TransferSecurityPolicy-2025-03"), Protocols: []transfertypes.Protocol{"SFTP"}},
				"s-old":  {SecurityPolicyName: aws.String("TransferSecurityPolicy-2018-11"), Protocols: []transfertypes.Protocol{"SFTP"}},
				"s-ftps": {SecurityPolicyName: aws.String("TransferSecurityPolicy-2024-01"), Protocols: []transfertypes.Protocol{"FTPS"}},
			},
			policies: map[string][]string{
				"TransferSecurityPolicy-2025-03": {"mlkem768x25519-sha256", "curve25519-sha256"},
				"TransferSecurityPolicy-2018-11": {"diffie-hellman-group14-sha1"},
				"TransferSecurityPolicy-2024-01": {"curve25519-sha256"},
			},
		},
		opensearch: fakeOpenSearch{
			order: []string{"logs", "search", "hidden"},
			domains: map[string]*ostypes.DomainEndpointOptions{
				"logs":   {TLSSecurityPolicy: "Policy-Min-TLS-1-0-2019-07", EnforceHTTPS: aws.Bool(true)},
				"search": {TLSSecurityPolicy: "Policy-Min-TLS-1-2-PFS-2023-10", EnforceHTTPS: aws.Bool(true)},
			},
		},
	}
}

func withClients(t *testing.T, c *awsClients, from string, err error) {
	t.Helper()
	old := newAWSClients
	newAWSClients = func(context.Context, AWSOptions) (*awsClients, string, error) { return c, from, err }
	t.Cleanup(func() { newAWSClients = old })
}

func byID(t *testing.T, c *awsClients, from string, opt AWSOptions) (map[string]int, map[string]bool, []string) {
	t.Helper()
	withClients(t, c, from, nil)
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

type want map[string]struct {
	points int
	alarm  bool
}

func check(t *testing.T, pts map[string]int, alarm map[string]bool, notes []string, w want, absent []string) {
	t.Helper()
	for k, w := range w {
		got, ok := pts[k]
		if !ok {
			t.Errorf("missing %s; have %v; notes %v", k, pts, notes)
			continue
		}
		if got != w.points || alarm[k] != w.alarm {
			t.Errorf("%s = %d alarm=%v, want %d alarm=%v", k, got, alarm[k], w.points, w.alarm)
		}
	}
	for _, k := range absent {
		if _, ok := pts[k]; ok {
			t.Errorf("%s should not be graded", k)
		}
	}
}

func TestAWSRegionInventory(t *testing.T) {
	c := fakeClients()
	pts, alarm, notes := byID(t, c, "from --region", AWSOptions{Region: "eu-west-1",
		Services: []string{"elbv2", "elb", "acm", "acm-pca", "kms", "s3", "cloudfront"}})
	check(t, pts, alarm, notes, want{
		"elbv2-listener web:443":          {15, true},
		"elbv2-listener web:8443":         {90, false},
		"elbv2-listener api:443":          {60, false}, // from the second page
		"elb-listener legacy:443":         {15, true},
		"acm-certificate www.example.com": {35, true},
		"acm-pca pq-root":                 {90, false},
		"acm-pca old-sub":                 {50, false},
		"kms-key alias/signing":           {90, false},
		"kms-key k2":                      {50, false},
		"s3-bucket open-bucket":           {45, false},
		"s3-bucket tls-bucket":            {85, false},
		"s3-bucket locked-bucket":         {40, false},
		"cloudfront cdn.example.com":      {40, false},
	}, []string{"elbv2-listener web:80", "elb-listener legacy:80", "kms-key k3", "kms-key k4"})

	joined := strings.Join(notes, "\n")
	for _, s := range []string{"Region eu-west-1 (from --region)", "kms: 1 symmetric", "s3: 1 bucket policies could not be read"} {
		if !strings.Contains(joined, s) {
			t.Errorf("note %q missing: %s", s, joined)
		}
	}
	if f := c.elbv2.(*fakeELBv2); f.lbCalls != 2 {
		t.Errorf("elbv2 DescribeLoadBalancers called %d times, want 2 pages", f.lbCalls)
	}
	for _, r := range c.s3.(*fakeS3).regions {
		if r != "eu-west-1" {
			t.Errorf("ListBuckets BucketRegion = %q, want eu-west-1", r)
		}
	}
}

func TestAWSServicesFilterAndProfileNote(t *testing.T) {
	c := fakeClients()
	pts, _, notes := byID(t, c, "from the AWS config file", AWSOptions{Profile: "audit", Services: []string{"s3"}})
	if !strings.Contains(notes[0], "Region eu-west-1 (from the AWS config file), profile audit") {
		t.Errorf("note = %q", notes[0])
	}
	for k := range pts {
		if !strings.HasPrefix(k, "s3-bucket ") {
			t.Errorf("--services s3 graded %s", k)
		}
	}
	if n := c.elbv2.(*fakeELBv2).lbCalls; n != 0 {
		t.Errorf("--services s3 still called elbv2 %d times", n)
	}
}

func TestAWSNoRegion(t *testing.T) {
	withClients(t, &awsClients{}, "", nil)
	res, notes := AWS(context.Background(), AWSOptions{})
	if len(res) != 0 || len(notes) != 1 || !strings.Contains(notes[0], "No AWS region") {
		t.Errorf("res=%v notes=%v", res, notes)
	}
}

func TestAWSConfigAndCredentialErrors(t *testing.T) {
	withClients(t, nil, "", errors.New("failed to get shared config profile, nope"))
	if _, notes := AWS(context.Background(), AWSOptions{Profile: "nope"}); len(notes) != 1 || !strings.Contains(notes[0], "could not be loaded") {
		t.Errorf("notes = %v", notes)
	}
	c := fakeClients()
	c.sts = fakeSTS{err: errors.New("no EC2 IMDS role found")}
	withClients(t, c, "from --region", nil)
	if _, notes := AWS(context.Background(), AWSOptions{Region: "eu-west-1"}); len(notes) != 1 || !strings.Contains(notes[0], "credentials are not usable") {
		t.Errorf("notes = %v", notes)
	}
}

func TestAWSDeniedServiceIsANote(t *testing.T) {
	c := fakeClients()
	c.kms = fakeKMS{}
	_, _, notes := byID(t, c, "from --region", AWSOptions{Region: "eu-west-1", Services: []string{"kms"}})
	if !strings.Contains(strings.Join(notes, "\n"), "kms: skipped, these credentials cannot read it") {
		t.Errorf("notes = %v", notes)
	}
}

func TestErrNote(t *testing.T) {
	cases := map[string]error{
		"skipped, these credentials cannot read it": &smithy.GenericAPIError{Code: "UnauthorizedOperation"},
		"not enabled":         &smithy.GenericAPIError{Code: "OptInRequired"},
		"no endpoint":         fmt.Errorf("send request: %w", &net.DNSError{Err: "no such host", Name: "kms.example.com"}),
		"kms: something else": errors.New("something else"),
	}
	for wantSub, err := range cases {
		if got := errNote("kms", err); !strings.Contains(got, wantSub) {
			t.Errorf("errNote(%v) = %q, want %q", err, got, wantSub)
		}
	}
}

func TestRegionFromFlagOrEnv(t *testing.T) {
	t.Setenv("AWS_REGION", "")
	t.Setenv("AWS_DEFAULT_REGION", "us-west-2")
	if r, from := regionFromFlagOrEnv(AWSOptions{}); r != "us-west-2" || from != "from AWS_DEFAULT_REGION" {
		t.Errorf("got %q %q", r, from)
	}
	t.Setenv("AWS_REGION", "us-east-2")
	if r, from := regionFromFlagOrEnv(AWSOptions{}); r != "us-east-2" || from != "from AWS_REGION" {
		t.Errorf("got %q %q", r, from)
	}
	if r, from := regionFromFlagOrEnv(AWSOptions{Region: "eu-west-1"}); r != "eu-west-1" || from != "from --region" {
		t.Errorf("got %q %q", r, from)
	}
}

// awsOffline points the SDK at temp config files and clears the variables
// that would reach a real account.
func awsOffline(t *testing.T, config string) {
	t.Helper()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config")
	creds := filepath.Join(dir, "credentials")
	if err := os.WriteFile(cfg, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(creds, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_CONFIG_FILE", cfg)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", creds)
	for _, k := range []string{"AWS_REGION", "AWS_DEFAULT_REGION", "AWS_PROFILE", "AWS_DEFAULT_PROFILE",
		"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE"} {
		t.Setenv(k, "")
	}
}

func TestLoadAWSConfigFromProfile(t *testing.T) {
	awsOffline(t, "[profile audit]\nregion = ap-southeast-2\n")
	cfg, from, err := loadAWSConfig(context.Background(), AWSOptions{Profile: "audit"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Region != "ap-southeast-2" || from != "from the AWS config file" {
		t.Errorf("region %q %q", cfg.Region, from)
	}
	cfg, from, err = loadAWSConfig(context.Background(), AWSOptions{Profile: "audit", Region: "eu-west-1"})
	if err != nil || cfg.Region != "eu-west-1" || from != "from --region" {
		t.Errorf("flag should win: %q %q %v", cfg.Region, from, err)
	}
	if _, _, err := loadAWSConfig(context.Background(), AWSOptions{Profile: "missing"}); err == nil {
		t.Error("an unknown profile should be an error")
	}
	c, _, err := loadAWSClients(context.Background(), AWSOptions{})
	if err != nil || c.region != "" {
		t.Errorf("no region anywhere: %+v %v", c, err)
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

func TestAWSMoreServices(t *testing.T) {
	pts, alarm, notes := byID(t, fakeClients(), "from --region", AWSOptions{Region: "eu-west-1", Services: []string{"apigateway", "rds", "vpn", "transfer", "opensearch"}})
	check(t, pts, alarm, notes, want{
		"apigateway-domain api.example.com":      {90, false},
		"apigateway-domain old.example.com":      {15, true}, // second page
		"apigateway-rest-api billing (a2)":       {60, false},
		"apigatewayv2-domain ws.example.com":     {60, false},
		"apigatewayv2-domain ws-old.example.com": {15, true}, // second page
		"rds-cluster pg18":                       {90, false},
		"rds-cluster pg18-default":               {55, false},
		"rds-cluster my84":                       {85, false},
		"rds-cluster my80":                       {50, false},
		"rds-cluster docs":                       {85, false},
		"rds-instance pg16":                      {50, false},
		"rds-instance pg18-solo":                 {90, false},
		"rds-instance sql":                       {50, false},
		"vpn-connection vpn-pq":                  {90, false},
		"vpn-connection vpn-old":                 {50, false},
		"transfer-server s-pq":                   {90, false},
		"transfer-server s-old":                  {15, true},
		"transfer-server s-ftps":                 {60, false},
		"opensearch-domain logs":                 {15, true},
		"opensearch-domain search":               {60, false},
	}, []string{"rds-instance pg18-1", "vpn-connection vpn-gone", "apigateway-rest-api orders (a1)", "opensearch-domain hidden"})
	if !strings.Contains(strings.Join(notes, "\n"), "opensearch: 1 resources could not be described") {
		t.Errorf("missed note: %v", notes)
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
	tun := ec2types.TunnelOption{
		Phase1AdditionalKeyExchanges: mlkemRound("optional", 37),
		Phase2AdditionalKeyExchanges: mlkemRound("optional", 37),
	}
	// No IkeVersions means IKEv1 is allowed, which caps the grade.
	if sc := VPNScore("v", []ec2types.TunnelOption{tun, tun}); sc.Points != 60 {
		t.Errorf("optional PQ with IKEv1 allowed = %d, want 60", sc.Points)
	}
	tun.IkeVersions = ikev2()
	if sc := VPNScore("v", []ec2types.TunnelOption{tun, tun}); sc.Points != 80 {
		t.Errorf("optional PQ, ikev2 only = %d, want 80", sc.Points)
	}
}

func TestACMCertAction(t *testing.T) {
	rsa := score.PolicyScore("a", "aws", "arn", "", "RSA_2048", "")
	cases := []struct {
		typ  acmtypes.CertificateType
		sc   model.Score
		want string
	}{
		{acmtypes.CertificateTypeAmazonIssued, rsa, "Nothing to change now"},
		{acmtypes.CertificateTypePrivate, rsa, "ML-DSA private CA"},
		{acmtypes.CertificateTypeImported, rsa, "imports only RSA and ECDSA"},
		{acmtypes.CertificateTypeImported, score.PolicyScore("a", "aws", "arn", "", "RSA_1024", ""), "too short"},
		{acmtypes.CertificateTypeAmazonIssued, score.PolicyScore("a", "aws", "arn", "", "EC_prime256v1", ""), "P-384"},
		{acmtypes.CertificateTypePrivate, score.PolicyScore("a", "aws", "arn", "", "EC_prime256v1", ""), "ML-DSA CA"},
		{acmtypes.CertificateTypePrivate, score.PolicyScore("a", "aws", "arn", "", "ML_DSA_65", ""), ""},
	}
	for _, c := range cases {
		got := acmCertAction(c.typ, c.sc)
		if c.want == "" && got != "" || !strings.Contains(got, c.want) {
			t.Errorf("%s %s: got %q, want %q", c.typ, c.sc.Family, got, c.want)
		}
		if strings.Contains(got, "CA keys") {
			t.Errorf("certificate advice talks about CA keys: %q", got)
		}
	}
}
