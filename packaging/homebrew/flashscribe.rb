# Homebrew formula template. The release workflow fills in VERSION and the
# SHA256 values (see .github/workflows/release.yml) and publishes the result
# to a tap; this copy is the source of truth for its shape.
class Flashscribe < Formula
  desc "S3-compatible object storage, MinIO-compatible, with a built-in console"
  homepage "https://github.com/flashscribe/flashscribe"
  version "VERSION"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/flashscribe/flashscribe/releases/download/vVERSION/flashscribe-aarch64-apple-darwin.tar.gz"
      sha256 "SHA256_AARCH64_APPLE_DARWIN"
    end
    on_intel do
      url "https://github.com/flashscribe/flashscribe/releases/download/vVERSION/flashscribe-x86_64-apple-darwin.tar.gz"
      sha256 "SHA256_X86_64_APPLE_DARWIN"
    end
  end
  on_linux do
    on_arm do
      url "https://github.com/flashscribe/flashscribe/releases/download/vVERSION/flashscribe-aarch64-unknown-linux-musl.tar.gz"
      sha256 "SHA256_AARCH64_UNKNOWN_LINUX_MUSL"
    end
    on_intel do
      url "https://github.com/flashscribe/flashscribe/releases/download/vVERSION/flashscribe-x86_64-unknown-linux-musl.tar.gz"
      sha256 "SHA256_X86_64_UNKNOWN_LINUX_MUSL"
    end
  end

  def install
    bin.install "flashscribe", "fsc"
  end

  service do
    run [opt_bin/"flashscribe", "server"]
    environment_variables FLASHSCRIBE_VOLUMES: var/"flashscribe"
    keep_alive true
    log_path var/"log/flashscribe.log"
    error_log_path var/"log/flashscribe.log"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/flashscribe version")
    assert_match version.to_s, shell_output("#{bin}/fsc --version")
  end
end
