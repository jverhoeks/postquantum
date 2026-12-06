package cloud

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	"github.com/aws/aws-sdk-go-v2/service/acmpca"
	"github.com/aws/aws-sdk-go-v2/service/apigateway"
	"github.com/aws/aws-sdk-go-v2/service/apigatewayv2"
	"github.com/aws/aws-sdk-go-v2/service/cloudfront"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	elb "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancing"
	elbv2 "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/opensearch"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/aws-sdk-go-v2/service/transfer"
	"github.com/aws/smithy-go"
)

// The interfaces below are the read-only calls pqcheck makes. The SDK
// clients satisfy them; tests use fakes.

type stsAPI interface {
	GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error)
}

type elbv2API interface {
	elbv2.DescribeLoadBalancersAPIClient
	elbv2.DescribeListenersAPIClient
}

type elbAPI interface {
	elb.DescribeLoadBalancersAPIClient
}

type acmAPI interface {
	acm.ListCertificatesAPIClient
	DescribeCertificate(context.Context, *acm.DescribeCertificateInput, ...func(*acm.Options)) (*acm.DescribeCertificateOutput, error)
}

type pcaAPI interface {
	acmpca.ListCertificateAuthoritiesAPIClient
}

type kmsAPI interface {
	kms.ListKeysAPIClient
	kms.ListAliasesAPIClient
	DescribeKey(context.Context, *kms.DescribeKeyInput, ...func(*kms.Options)) (*kms.DescribeKeyOutput, error)
}

type s3API interface {
	s3.ListBucketsAPIClient
	GetBucketPolicy(context.Context, *s3.GetBucketPolicyInput, ...func(*s3.Options)) (*s3.GetBucketPolicyOutput, error)
}

type cloudfrontAPI interface {
	cloudfront.ListDistributionsAPIClient
}

type apigwAPI interface {
	apigateway.GetDomainNamesAPIClient
	apigateway.GetRestApisAPIClient
}

type apigw2API interface {
	GetDomainNames(context.Context, *apigatewayv2.GetDomainNamesInput, ...func(*apigatewayv2.Options)) (*apigatewayv2.GetDomainNamesOutput, error)
}

type rdsAPI interface {
	rds.DescribeDBClustersAPIClient
	rds.DescribeDBInstancesAPIClient
	rds.DescribeDBParametersAPIClient
	rds.DescribeDBClusterParametersAPIClient
}

type ec2API interface {
	DescribeVpnConnections(context.Context, *ec2.DescribeVpnConnectionsInput, ...func(*ec2.Options)) (*ec2.DescribeVpnConnectionsOutput, error)
}

type transferAPI interface {
	transfer.ListServersAPIClient
	DescribeServer(context.Context, *transfer.DescribeServerInput, ...func(*transfer.Options)) (*transfer.DescribeServerOutput, error)
	DescribeSecurityPolicy(context.Context, *transfer.DescribeSecurityPolicyInput, ...func(*transfer.Options)) (*transfer.DescribeSecurityPolicyOutput, error)
}

type opensearchAPI interface {
	ListDomainNames(context.Context, *opensearch.ListDomainNamesInput, ...func(*opensearch.Options)) (*opensearch.ListDomainNamesOutput, error)
	DescribeDomain(context.Context, *opensearch.DescribeDomainInput, ...func(*opensearch.Options)) (*opensearch.DescribeDomainOutput, error)
}

// awsClients holds one client per service, all in the selected region.
type awsClients struct {
	region     string
	sts        stsAPI
	elbv2      elbv2API
	elb        elbAPI
	acm        acmAPI
	pca        pcaAPI
	kms        kmsAPI
	s3         s3API
	cloudfront cloudfrontAPI
	apigw      apigwAPI
	apigw2     apigw2API
	rds        rdsAPI
	ec2        ec2API
	transfer   transferAPI
	opensearch opensearchAPI
}

// newAWSClients loads the SDK configuration. Tests replace it.
var newAWSClients = loadAWSClients

// regionFromFlagOrEnv follows the AWS CLI order for the parts the SDK does
// not cover: the flag, then AWS_REGION, then AWS_DEFAULT_REGION.
func regionFromFlagOrEnv(opt AWSOptions) (string, string) {
	if opt.Region != "" {
		return opt.Region, "from --region"
	}
	for _, k := range []string{"AWS_REGION", "AWS_DEFAULT_REGION"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v, "from " + k
		}
	}
	return "", ""
}

// loadAWSConfig reads credentials and region the way the AWS CLI does:
// environment, shared config and credentials files, SSO, and instance roles.
// It makes no network call.
func loadAWSConfig(ctx context.Context, opt AWSOptions) (aws.Config, string, error) {
	region, from := regionFromFlagOrEnv(opt)
	opts := []func(*config.LoadOptions) error{
		config.WithHTTPClient(awshttp.NewBuildableClient().WithTimeout(30 * time.Second)),
		config.WithRetryMaxAttempts(4),
		config.WithAssumeRoleCredentialOptions(func(o *stscreds.AssumeRoleOptions) {
			// A role that needs MFA asks on the terminal, like the CLI.
			o.TokenProvider = stscreds.StdinTokenProvider
		}),
	}
	if region != "" {
		opts = append(opts, config.WithRegion(region))
	}
	if opt.Profile != "" {
		opts = append(opts, config.WithSharedConfigProfile(opt.Profile))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return cfg, "", err
	}
	if region == "" && cfg.Region != "" {
		from = "from the AWS config file"
	}
	return cfg, from, nil
}

func loadAWSClients(ctx context.Context, opt AWSOptions) (*awsClients, string, error) {
	cfg, from, err := loadAWSConfig(ctx, opt)
	if err != nil {
		return nil, "", err
	}
	if cfg.Region == "" {
		return &awsClients{}, "", nil
	}
	return &awsClients{
		region:     cfg.Region,
		sts:        sts.NewFromConfig(cfg),
		elbv2:      elbv2.NewFromConfig(cfg),
		elb:        elb.NewFromConfig(cfg),
		acm:        acm.NewFromConfig(cfg),
		pca:        acmpca.NewFromConfig(cfg),
		kms:        kms.NewFromConfig(cfg),
		s3:         s3.NewFromConfig(cfg),
		cloudfront: cloudfront.NewFromConfig(cfg),
		apigw:      apigateway.NewFromConfig(cfg),
		apigw2:     apigatewayv2.NewFromConfig(cfg),
		rds:        rds.NewFromConfig(cfg),
		ec2:        ec2.NewFromConfig(cfg),
		transfer:   transfer.NewFromConfig(cfg),
		opensearch: opensearch.NewFromConfig(cfg),
	}, from, nil
}

// errCode is the AWS error code, or "" when err is not an API error.
func errCode(err error) string {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		return ae.ErrorCode()
	}
	return ""
}

// errNote turns an SDK error into one short note for a service.
func errNote(service string, err error) string {
	switch errCode(err) {
	case "AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "UnauthorizedAccess",
		"AuthorizationError", "UnauthorizedException", "Forbidden":
		return service + ": skipped, these credentials cannot read it (access denied)."
	case "SubscriptionRequiredException", "OptInRequired":
		return service + ": skipped, the service is not enabled for this account."
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return service + ": skipped, the service has no endpoint in this region."
	}
	return service + ": " + clip(redact(err.Error()), 200)
}
