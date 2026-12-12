package io.github.flashscribe.flashscribe.testcontainers;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.testcontainers.containers.MinIOContainer;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.Bucket;
import software.amazon.awssdk.services.s3.model.BucketVersioningStatus;

@Testcontainers
class FlashscribeContainerTest {

    static String image() {
        String v = System.getenv("FLASHSCRIBE_IMAGE");
        return v == null || v.isEmpty() ? FlashscribeContainer.DEFAULT_IMAGE : v;
    }

    @Container
    static FlashscribeContainer s3 = new FlashscribeContainer(image())
            .withUserName("tc-user")
            .withPassword("tc-secret-key")
            .withBuckets("uploads", "logs")
            .withVersionedBuckets("history");

    static S3Client client() {
        return S3Client.builder()
                .endpointOverride(URI.create(s3.getS3URL()))
                .region(Region.US_EAST_1)
                .forcePathStyle(true)
                .credentialsProvider(StaticCredentialsProvider.create(
                        AwsBasicCredentials.create(s3.getUserName(), s3.getPassword())))
                .build();
    }

    @Test
    void bucketsExistAndObjectsRoundTrip() {
        try (S3Client c = client()) {
            Set<String> names = c.listBuckets().buckets().stream().map(Bucket::name).collect(Collectors.toSet());
            assertTrue(names.containsAll(Set.of("uploads", "logs", "history")), names.toString());
            c.putObject(b -> b.bucket("uploads").key("a/b.txt"), RequestBody.fromString("hello"));
            assertEquals("hello", c.getObjectAsBytes(b -> b.bucket("uploads").key("a/b.txt")).asUtf8String());
        }
    }

    @Test
    void versionedBucket() {
        try (S3Client c = client()) {
            assertEquals(BucketVersioningStatus.ENABLED, c.getBucketVersioning(b -> b.bucket("history")).status());
        }
    }

    @Test
    void shortPasswordIsRefused() {
        try (FlashscribeContainer c = new FlashscribeContainer(image())) {
            assertThrows(IllegalArgumentException.class, () -> c.withPassword("short"));
        }
    }

    /** README: "Using the MinIO modules instead". */
    @Test
    void theMinIOModuleRunsThisImage() {
        DockerImageName img = DockerImageName.parse(image()).asCompatibleSubstituteFor("minio/minio");
        // No credentials: MinIOContainer then relies on the default
        // minioadmin:minioadmin, which Flashscribe shares.
        try (MinIOContainer m = new MinIOContainer(img)) {
            m.start();
            try (S3Client c = S3Client.builder()
                    .endpointOverride(URI.create(m.getS3URL()))
                    .region(Region.US_EAST_1)
                    .forcePathStyle(true)
                    .credentialsProvider(StaticCredentialsProvider.create(
                            AwsBasicCredentials.create(m.getUserName(), m.getPassword())))
                    .build()) {
                c.createBucket(b -> b.bucket("from-minio-module"));
                c.putObject(b -> b.bucket("from-minio-module").key("k"), RequestBody.fromString("v"));
                assertEquals("v", c.getObjectAsBytes(b -> b.bucket("from-minio-module").key("k")).asUtf8String());
            }
        }
    }
}
