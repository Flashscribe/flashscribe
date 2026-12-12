package flashscribe_test

import (
	"bytes"
	"context"
	"io"
	"os"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/minio"

	flashscribe "github.com/flashscribe/flashscribe/testcontainers/go"
)

func image() string {
	if v := os.Getenv("FLASHSCRIBE_IMAGE"); v != "" {
		return v
	}
	return flashscribe.DefaultImage
}

func TestBucketsAndObjects(t *testing.T) {
	ctx := context.Background()
	ctr, err := flashscribe.Run(ctx, image(),
		flashscribe.WithUsername("tc-user"), flashscribe.WithPassword("tc-secret-key"),
		flashscribe.WithBuckets("uploads", "logs"), flashscribe.WithVersionedBuckets("history"))
	testcontainers.CleanupContainer(t, ctr)
	if err != nil {
		t.Fatal(err)
	}
	if ctr.Username != "tc-user" || ctr.Password != "tc-secret-key" {
		t.Fatalf("credentials %q %q", ctr.Username, ctr.Password)
	}
	url, err := ctr.EndpointURL(ctx)
	if err != nil {
		t.Fatal(err)
	}
	client := s3.New(s3.Options{
		BaseEndpoint: aws.String(url),
		Region:       "us-east-1",
		Credentials:  credentials.NewStaticCredentialsProvider(ctr.Username, ctr.Password, ""),
		UsePathStyle: true,
	})

	buckets, err := client.ListBuckets(ctx, &s3.ListBucketsInput{})
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, b := range buckets.Buckets {
		have[aws.ToString(b.Name)] = true
	}
	for _, want := range []string{"uploads", "logs", "history"} {
		if !have[want] {
			t.Errorf("bucket %s missing", want)
		}
	}

	if _, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String("uploads"), Key: aws.String("a/b.txt"), Body: bytes.NewReader([]byte("hello")),
	}); err != nil {
		t.Fatal(err)
	}
	got, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String("uploads"), Key: aws.String("a/b.txt")})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(got.Body)
	if string(body) != "hello" {
		t.Fatalf("body %q", body)
	}

	v, err := client.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{Bucket: aws.String("history")})
	if err != nil {
		t.Fatal(err)
	}
	if v.Status != types.BucketVersioningStatusEnabled {
		t.Fatalf("versioning %q", v.Status)
	}
}

func TestConnectionStringIsHostPort(t *testing.T) {
	ctx := context.Background()
	ctr, err := flashscribe.Run(ctx, image())
	testcontainers.CleanupContainer(t, ctr)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := ctr.ConnectionString(ctx)
	if err != nil {
		t.Fatal(err)
	}
	url, _ := ctr.EndpointURL(ctx)
	if "http://"+cs != url {
		t.Fatalf("%q vs %q", cs, url)
	}
}

func TestShortPasswordIsRefused(t *testing.T) {
	ctr, err := flashscribe.Run(context.Background(), image(), flashscribe.WithPassword("short"))
	testcontainers.CleanupContainer(t, ctr)
	if err == nil {
		t.Fatal("a 5-character password was accepted")
	}
}

// README: "Using the MinIO modules instead".
func TestTheMinIOModuleRunsThisImage(t *testing.T) {
	ctx := context.Background()
	ctr, err := minio.Run(ctx, image())
	testcontainers.CleanupContainer(t, ctr)
	if err != nil {
		t.Fatal(err)
	}
	url, err := ctr.PortEndpoint(ctx, "9000/tcp", "http")
	if err != nil {
		t.Fatal(err)
	}
	client := s3.New(s3.Options{
		BaseEndpoint: aws.String(url), Region: "us-east-1", UsePathStyle: true,
		Credentials: credentials.NewStaticCredentialsProvider(ctr.Username, ctr.Password, ""),
	})
	if _, err := client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String("from-minio-module")}); err != nil {
		t.Fatal(err)
	}
}
