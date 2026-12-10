// Package flashscribe is a Testcontainers module for Flashscribe, an
// S3-compatible object store.
//
//	ctr, err := flashscribe.Run(ctx, "ghcr.io/flashscribe/flashscribe:latest",
//		flashscribe.WithBuckets("uploads"))
//	defer testcontainers.CleanupContainer(t, ctr)
//	url, err := ctr.EndpointURL(ctx) // http://host:port
//
// The names follow the testcontainers-go MinIO module (Run, WithUsername,
// WithPassword, ConnectionString, Username, Password), so moving a test
// from MinIO is a change of import and image.
package flashscribe

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"
	"github.com/testcontainers/testcontainers-go/wait"
)

const (
	// DefaultImage is the image published by the Flashscribe project.
	DefaultImage = "ghcr.io/flashscribe/flashscribe:latest"

	defaultUser     = "flashscribe"
	defaultPassword = "flashscribe-secret"
	port            = "9000/tcp"
	userEnv         = "FLASHSCRIBE_ROOT_USER"
	passwordEnv     = "FLASHSCRIBE_ROOT_PASSWORD"
	// The alias fsc uses inside the container to create buckets.
	alias = "tc"
)

// Container is a running Flashscribe server.
type Container struct {
	testcontainers.Container
	Username string
	Password string
}

// WithUsername sets the root access key.
func WithUsername(username string) testcontainers.CustomizeRequestOption {
	return func(req *testcontainers.GenericContainerRequest) error {
		req.Env[userEnv] = username
		return nil
	}
}

// WithPassword sets the root secret key (at least 8 characters).
func WithPassword(password string) testcontainers.CustomizeRequestOption {
	return func(req *testcontainers.GenericContainerRequest) error {
		req.Env[passwordEnv] = password
		return nil
	}
}

// WithBuckets creates the buckets once the server is ready.
func WithBuckets(names ...string) testcontainers.CustomizeRequestOption {
	return withBuckets(false, names)
}

// WithVersionedBuckets creates the buckets with versioning on.
func WithVersionedBuckets(names ...string) testcontainers.CustomizeRequestOption {
	return withBuckets(true, names)
}

func withBuckets(versioning bool, names []string) testcontainers.CustomizeRequestOption {
	hook := func(ctx context.Context, c testcontainers.Container) error {
		for _, name := range names {
			cmd := []string{"fsc", "mb", "-p", alias + "/" + name}
			if versioning {
				cmd = append(cmd, "--with-versioning")
			}
			code, out, err := c.Exec(ctx, cmd, tcexec.Multiplexed())
			if err != nil {
				return fmt.Errorf("create bucket %s: %w", name, err)
			}
			if code != 0 {
				msg, _ := io.ReadAll(out)
				return fmt.Errorf("create bucket %s: %s", name, msg)
			}
		}
		return nil
	}
	return testcontainers.WithAdditionalLifecycleHooks(testcontainers.ContainerLifecycleHooks{
		PostReadies: []testcontainers.ContainerHook{hook},
	})
}

// Run starts a Flashscribe container from img with one drive.
func Run(ctx context.Context, img string, opts ...testcontainers.ContainerCustomizer) (*Container, error) {
	moduleOpts := []testcontainers.ContainerCustomizer{
		testcontainers.WithExposedPorts(port),
		testcontainers.WithWaitStrategy(wait.ForHTTP("/health/ready").WithPort(port)),
		testcontainers.WithEnv(map[string]string{userEnv: defaultUser, passwordEnv: defaultPassword}),
		testcontainers.WithCmd("server", "/data"),
	}
	moduleOpts = append(moduleOpts, opts...)
	var user, password string
	moduleOpts = append(moduleOpts, testcontainers.CustomizeRequestOption(
		func(req *testcontainers.GenericContainerRequest) error {
			user, password = req.Env[userEnv], req.Env[passwordEnv]
			if user == "" || len(password) < 8 {
				return errors.New("flashscribe: the username must be set and the password at least 8 characters")
			}
			req.Env["MC_HOST_"+alias] = fmt.Sprintf("http://%s:%s@127.0.0.1:9000", user, password)
			return nil
		}))

	ctr, err := testcontainers.Run(ctx, img, moduleOpts...)
	var c *Container
	if ctr != nil {
		c = &Container{Container: ctr, Username: user, Password: password}
	}
	if err != nil {
		return c, fmt.Errorf("run flashscribe: %w", err)
	}
	return c, nil
}

// ConnectionString is the S3 endpoint as host:port, as in the MinIO module.
func (c *Container) ConnectionString(ctx context.Context) (string, error) {
	return c.PortEndpoint(ctx, port, "")
}

// EndpointURL is the S3 endpoint as http://host:port, for SDKs.
func (c *Container) EndpointURL(ctx context.Context) (string, error) {
	return c.PortEndpoint(ctx, port, "http")
}
