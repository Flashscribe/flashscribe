/**
 * Testcontainers module for Flashscribe.
 *
 *   const s3 = await new FlashscribeContainer(DEFAULT_IMAGE).withBuckets("uploads").start();
 *   const client = new S3Client({ endpoint: s3.getConnectionUrl(), forcePathStyle: true, ... });
 *
 * The names follow @testcontainers/minio (withUsername, withPassword,
 * getConnectionUrl, getUsername, getPassword), so moving a test from MinIO
 * is a change of class and image.
 */
import { AbstractStartedContainer, GenericContainer, type StartedTestContainer, Wait } from "testcontainers";

/** The image published by the Flashscribe project. */
export const DEFAULT_IMAGE = "ghcr.io/flashscribe/flashscribe:latest";

const S3_PORT = 9000;
/** The alias fsc uses inside the container to create buckets. */
const ALIAS = "tc";

export class FlashscribeContainer extends GenericContainer {
  private username = "flashscribe";
  private password = "flashscribe-secret";
  private readonly buckets: { name: string; versioning: boolean }[] = [];

  constructor(image: string = DEFAULT_IMAGE) {
    super(image);
    this.withExposedPorts(S3_PORT);
    this.withWaitStrategy(Wait.forHttp("/health/ready", S3_PORT));
    this.withCommand(["server", "/data"]);
  }

  /** Sets the root access key. */
  public withUsername(username: string): this {
    if (!username) throw new Error("The Flashscribe username must not be empty");
    this.username = username;
    return this;
  }

  /** Sets the root secret key (at least 8 characters). */
  public withPassword(password: string): this {
    if (password.length < 8) throw new Error("The Flashscribe password must be at least 8 characters");
    this.password = password;
    return this;
  }

  /** Creates the buckets once the server is ready. */
  public withBuckets(...names: string[]): this {
    this.buckets.push(...names.map((name) => ({ name, versioning: false })));
    return this;
  }

  /** Creates the buckets with versioning on. */
  public withVersionedBuckets(...names: string[]): this {
    this.buckets.push(...names.map((name) => ({ name, versioning: true })));
    return this;
  }

  public override async start(): Promise<StartedFlashscribeContainer> {
    this.withEnvironment({
      FLASHSCRIBE_ROOT_USER: this.username,
      FLASHSCRIBE_ROOT_PASSWORD: this.password,
      [`MC_HOST_${ALIAS}`]: `http://${this.username}:${this.password}@127.0.0.1:${S3_PORT}`,
    });
    const started = await super.start();
    try {
      for (const b of this.buckets) {
        const cmd = ["fsc", "mb", "-p", `${ALIAS}/${b.name}`, ...(b.versioning ? ["--with-versioning"] : [])];
        const r = await started.exec(cmd);
        if (r.exitCode !== 0) throw new Error(`creating bucket ${b.name}: ${r.output.trim()}`);
      }
    } catch (e) {
      await started.stop();
      throw e;
    }
    return new StartedFlashscribeContainer(started, this.username, this.password);
  }
}

export class StartedFlashscribeContainer extends AbstractStartedContainer {
  constructor(
    startedTestContainer: StartedTestContainer,
    private readonly username: string,
    private readonly password: string,
  ) {
    super(startedTestContainer);
  }

  public getPort(): number {
    return this.startedTestContainer.getMappedPort(S3_PORT);
  }

  public getUsername(): string {
    return this.username;
  }

  public getPassword(): string {
    return this.password;
  }

  /** The S3 endpoint, `http://host:port`. */
  public getConnectionUrl(): string {
    return `http://${this.getHost()}:${this.getPort()}`;
  }
}
