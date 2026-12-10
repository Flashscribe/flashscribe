package io.github.flashscribe.flashscribe.testcontainers;

import com.github.dockerjava.api.command.InspectContainerResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.utility.DockerImageName;

/**
 * A Flashscribe S3 server with one drive.
 *
 * <pre>{@code
 * try (FlashscribeContainer s3 = new FlashscribeContainer(FlashscribeContainer.DEFAULT_IMAGE)
 *         .withBuckets("uploads")) {
 *     s3.start();
 *     URI endpoint = URI.create(s3.getS3URL());
 * }
 * }</pre>
 *
 * <p>The names follow Testcontainers' {@code MinIOContainer} ({@code withUserName}, {@code
 * withPassword}, {@code getS3URL}, {@code getUserName}, {@code getPassword}), so moving a test
 * from MinIO is a change of class and image.
 */
public class FlashscribeContainer extends GenericContainer<FlashscribeContainer> {

    /** The image published by the Flashscribe project. */
    public static final String DEFAULT_IMAGE = "ghcr.io/flashscribe/flashscribe:latest";

    private static final int S3_PORT = 9000;
    private static final String DEFAULT_USER = "flashscribe";
    private static final String DEFAULT_PASSWORD = "flashscribe-secret";
    /** The alias fsc uses inside the container to create buckets. */
    private static final String ALIAS = "tc";

    private String userName = DEFAULT_USER;
    private String password = DEFAULT_PASSWORD;
    private final List<String> buckets = new ArrayList<>();
    private final List<String> versionedBuckets = new ArrayList<>();

    public FlashscribeContainer(String dockerImageName) {
        this(DockerImageName.parse(dockerImageName));
    }

    public FlashscribeContainer(DockerImageName dockerImageName) {
        super(dockerImageName);
        withExposedPorts(S3_PORT);
        withCommand("server", "/data");
        waitingFor(Wait.forHttp("/health/ready").forPort(S3_PORT).withStartupTimeout(Duration.ofSeconds(60)));
    }

    /** Sets the root access key. */
    public FlashscribeContainer withUserName(String userName) {
        if (userName == null || userName.isEmpty()) {
            throw new IllegalArgumentException("The Flashscribe user name must not be empty");
        }
        this.userName = userName;
        return this;
    }

    /** Sets the root secret key (at least 8 characters). */
    public FlashscribeContainer withPassword(String password) {
        if (password == null || password.length() < 8) {
            throw new IllegalArgumentException("The Flashscribe password must be at least 8 characters");
        }
        this.password = password;
        return this;
    }

    /** Creates the buckets once the server is ready. */
    public FlashscribeContainer withBuckets(String... names) {
        buckets.addAll(List.of(names));
        return this;
    }

    /** Creates the buckets with versioning on. */
    public FlashscribeContainer withVersionedBuckets(String... names) {
        versionedBuckets.addAll(List.of(names));
        return this;
    }

    @Override
    protected void configure() {
        addEnv("FLASHSCRIBE_ROOT_USER", userName);
        addEnv("FLASHSCRIBE_ROOT_PASSWORD", password);
        addEnv("MC_HOST_" + ALIAS, "http://" + userName + ":" + password + "@127.0.0.1:" + S3_PORT);
    }

    @Override
    protected void containerIsStarted(InspectContainerResponse containerInfo) {
        for (String b : buckets) {
            makeBucket(b, false);
        }
        for (String b : versionedBuckets) {
            makeBucket(b, true);
        }
    }

    private void makeBucket(String name, boolean versioning) {
        List<String> cmd = new ArrayList<>(List.of("fsc", "mb", "-p", ALIAS + "/" + name));
        if (versioning) {
            cmd.add("--with-versioning");
        }
        try {
            ExecResult r = execInContainer(cmd.toArray(new String[0]));
            if (r.getExitCode() != 0) {
                throw new IllegalStateException("creating bucket " + name + ": " + r.getStderr() + r.getStdout());
            }
        } catch (java.io.IOException e) {
            throw new IllegalStateException("creating bucket " + name, e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("creating bucket " + name, e);
        }
    }

    /** The S3 endpoint, {@code http://host:port}. */
    public String getS3URL() {
        return String.format("http://%s:%s", getHost(), getMappedPort(S3_PORT));
    }

    public String getUserName() {
        return userName;
    }

    public String getPassword() {
        return password;
    }
}
